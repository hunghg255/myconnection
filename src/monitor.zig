//! What a Linux server is doing, read from /proc by one shell loop over an SSH
//! exec channel: the script that prints it, the parser of each sample, and the
//! rates and history worked out between two samples. No UI, no network.
const std = @import("std");

/// Prints a sample every two seconds, each section headed `@@name`, until the
/// channel closes. `LC_ALL=C` keeps `df` and the numbers in one format.
pub const script =
    \\export LC_ALL=C
    \\[ -r /proc/stat ] || { echo '@@unsupported'; exit 1; }
    \\echo '@@info'; uname -sr 2>/dev/null; hostname 2>/dev/null; grep -c '^processor' /proc/cpuinfo 2>/dev/null
    \\while :; do
    \\echo '@@stat'; head -n 1 /proc/stat
    \\echo '@@mem'; grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo
    \\echo '@@net'; tail -n +3 /proc/net/dev
    \\echo '@@load'; cat /proc/loadavg
    \\echo '@@up'; cat /proc/uptime
    \\echo '@@disk'; df -Pk / 2>/dev/null | tail -n 1
    \\echo '@@end'
    \\sleep 2
    \\done
;

/// One reading of the counters, as /proc gives them.
pub const Sample = struct {
    /// Jiffies, all CPUs together.
    cpu_total: u64 = 0,
    cpu_idle: u64 = 0,
    mem_total_kb: u64 = 0,
    mem_avail_kb: u64 = 0,
    swap_total_kb: u64 = 0,
    swap_free_kb: u64 = 0,
    /// Bytes since boot, every interface but loopback.
    net_rx: u64 = 0,
    net_tx: u64 = 0,
    load: [3]f64 = .{ 0, 0, 0 },
    uptime_s: f64 = 0,
    disk_total_kb: u64 = 0,
    disk_used_kb: u64 = 0,
};

/// What the server says about itself once: in its own buffers.
pub const Info = struct {
    kernel: [96]u8 = undefined,
    kernel_len: usize = 0,
    hostname: [96]u8 = undefined,
    hostname_len: usize = 0,
    cores: u32 = 0,

    pub fn kernelText(i: *const Info) []const u8 {
        return i.kernel[0..i.kernel_len];
    }

    pub fn hostnameText(i: *const Info) []const u8 {
        return i.hostname[0..i.hostname_len];
    }
};

fn copyInto(buf: []u8, s: []const u8) usize {
    const n = @min(buf.len, s.len);
    @memcpy(buf[0..n], s[0..n]);
    return n;
}

fn int(s: []const u8) u64 {
    return std.fmt.parseInt(u64, std.mem.trim(u8, s, " \t\r"), 10) catch 0;
}

fn float(s: []const u8) f64 {
    return std.fmt.parseFloat(f64, std.mem.trim(u8, s, " \t\r")) catch 0;
}

/// Reads the `@@info` section.
pub fn parseInfo(text: []const u8) Info {
    var info: Info = .{};
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    if (lines.next()) |l| info.kernel_len = copyInto(&info.kernel, std.mem.trim(u8, l, " \r"));
    if (lines.next()) |l| info.hostname_len = copyInto(&info.hostname, std.mem.trim(u8, l, " \r"));
    if (lines.next()) |l| info.cores = @intCast(@min(int(l), std.math.maxInt(u32)));
    return info;
}

/// Reads one sample: the text between `@@stat` and `@@end`. Sections it can't
/// read stay zero.
pub fn parseSample(text: []const u8) Sample {
    var s: Sample = .{};
    var section: []const u8 = "";
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.startsWith(u8, line, "@@")) {
            section = line[2..];
            continue;
        }
        if (std.mem.eql(u8, section, "stat")) {
            // cpu  user nice system idle iowait irq softirq steal ...
            var it = std.mem.tokenizeScalar(u8, line, ' ');
            if (!std.mem.eql(u8, it.next() orelse "", "cpu")) continue;
            var i: usize = 0;
            while (it.next()) |f| : (i += 1) {
                // guest and guest_nice are counted in user and nice already.
                if (i >= 8) break;
                const v = int(f);
                s.cpu_total += v;
                if (i == 3 or i == 4) s.cpu_idle += v;
            }
        } else if (std.mem.eql(u8, section, "mem")) {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            var it = std.mem.tokenizeScalar(u8, line[colon + 1 ..], ' ');
            const v = int(it.next() orelse "");
            const key = line[0..colon];
            if (std.mem.eql(u8, key, "MemTotal")) s.mem_total_kb = v;
            if (std.mem.eql(u8, key, "MemAvailable")) s.mem_avail_kb = v;
            if (std.mem.eql(u8, key, "SwapTotal")) s.swap_total_kb = v;
            if (std.mem.eql(u8, key, "SwapFree")) s.swap_free_kb = v;
        } else if (std.mem.eql(u8, section, "net")) {
            // "  eth0: rx_bytes packets ... (8 fields) tx_bytes ..."
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const name = std.mem.trim(u8, line[0..colon], " ");
            if (std.mem.eql(u8, name, "lo")) continue;
            var it = std.mem.tokenizeScalar(u8, line[colon + 1 ..], ' ');
            var i: usize = 0;
            while (it.next()) |f| : (i += 1) {
                if (i == 0) s.net_rx += int(f);
                if (i == 8) {
                    s.net_tx += int(f);
                    break;
                }
            }
        } else if (std.mem.eql(u8, section, "load")) {
            var it = std.mem.tokenizeScalar(u8, line, ' ');
            for (&s.load) |*l| l.* = float(it.next() orelse "");
        } else if (std.mem.eql(u8, section, "up")) {
            var it = std.mem.tokenizeScalar(u8, line, ' ');
            s.uptime_s = float(it.next() orelse "");
        } else if (std.mem.eql(u8, section, "disk")) {
            // Filesystem 1024-blocks Used Available Capacity Mounted-on
            var it = std.mem.tokenizeScalar(u8, line, ' ');
            _ = it.next();
            const total = int(it.next() orelse "");
            const used = int(it.next() orelse "");
            if (total > 0) {
                s.disk_total_kb = total;
                s.disk_used_kb = used;
            }
        }
    }
    return s;
}

/// How many samples the charts show: two minutes, at one every two seconds.
pub const history_len = 60;

/// The figures the view shows, and their recent history.
pub const Stats = struct {
    info: Info = .{},
    last: ?Sample = null,
    samples: u64 = 0,
    /// 0 to 100.
    cpu: f64 = 0,
    /// Bytes a second.
    rx_rate: f64 = 0,
    tx_rate: f64 = 0,
    /// Oldest first; NaN where there was no sample yet.
    cpu_hist: [history_len]f64 = @splat(std.math.nan(f64)),
    mem_hist: [history_len]f64 = @splat(std.math.nan(f64)),
    rx_hist: [history_len]f64 = @splat(std.math.nan(f64)),
    tx_hist: [history_len]f64 = @splat(std.math.nan(f64)),

    pub fn memPercent(st: *const Stats) f64 {
        const s = st.last orelse return 0;
        if (s.mem_total_kb == 0) return 0;
        return 100 * @as(f64, @floatFromInt(s.mem_total_kb -| s.mem_avail_kb)) / @as(f64, @floatFromInt(s.mem_total_kb));
    }

    pub fn diskPercent(st: *const Stats) f64 {
        const s = st.last orelse return 0;
        if (s.disk_total_kb == 0) return 0;
        return 100 * @as(f64, @floatFromInt(s.disk_used_kb)) / @as(f64, @floatFromInt(s.disk_total_kb));
    }

    fn push(hist: *[history_len]f64, v: f64) void {
        std.mem.copyForwards(f64, hist[0 .. history_len - 1], hist[1..]);
        hist[history_len - 1] = v;
    }

    /// Takes a new sample: rates come from the change since the one before,
    /// over the server's own clock.
    pub fn add(st: *Stats, s: Sample) void {
        if (st.last) |p| {
            const dt = s.uptime_s - p.uptime_s;
            const busy_total = s.cpu_total -| p.cpu_total;
            const idle = s.cpu_idle -| p.cpu_idle;
            if (busy_total > 0) st.cpu = 100 * @as(f64, @floatFromInt(busy_total -| idle)) / @as(f64, @floatFromInt(busy_total));
            if (dt > 0) {
                // A counter that went back (an interface gone) is no traffic.
                st.rx_rate = @as(f64, @floatFromInt(s.net_rx -| p.net_rx)) / dt;
                st.tx_rate = @as(f64, @floatFromInt(s.net_tx -| p.net_tx)) / dt;
            }
            push(&st.cpu_hist, st.cpu);
            push(&st.rx_hist, st.rx_rate);
            push(&st.tx_hist, st.tx_rate);
        }
        st.last = s;
        st.samples += 1;
        push(&st.mem_hist, st.memPercent());
    }
};

/// Splits what the channel sends into sections: feed it bytes, and it calls
/// back with each `@@info` and each sample as they complete.
pub const Splitter = struct {
    buf: [16 << 10]u8 = undefined,
    len: usize = 0,

    pub const Event = union(enum) { info: Info, sample: Sample, unsupported };

    /// The next complete event in what was fed, if any.
    pub fn next(sp: *Splitter) ?Event {
        const text = sp.buf[0..sp.len];
        if (std.mem.indexOf(u8, text, "@@unsupported")) |_| {
            sp.len = 0;
            return .unsupported;
        }
        if (std.mem.indexOf(u8, text, "@@info\n")) |at| {
            const from = at + "@@info\n".len;
            const end = std.mem.indexOfPos(u8, text, from, "@@stat") orelse return null;
            const info = parseInfo(text[from..end]);
            sp.consume(end);
            return .{ .info = info };
        }
        const start = std.mem.indexOf(u8, text, "@@stat") orelse return null;
        const end = std.mem.indexOfPos(u8, text, start, "@@end") orelse {
            if (start > 0) sp.consume(start);
            return null;
        };
        const sample = parseSample(text[start..end]);
        sp.consume(end + "@@end".len);
        return .{ .sample = sample };
    }

    fn consume(sp: *Splitter, n: usize) void {
        std.mem.copyForwards(u8, sp.buf[0 .. sp.len - n], sp.buf[n..sp.len]);
        sp.len -= n;
    }

    /// Room to read into. When it's full of something that never ends, it
    /// starts over rather than stall.
    pub fn space(sp: *Splitter) []u8 {
        if (sp.len == sp.buf.len) sp.len = 0;
        return sp.buf[sp.len..];
    }

    pub fn advance(sp: *Splitter, n: usize) void {
        sp.len += n;
    }
};

/// "1.5 KB/s"-style, for rates; in `buf`.
pub fn formatRate(buf: []u8, bytes_per_s: f64) []const u8 {
    const units = [_][]const u8{ "B/s", "KB/s", "MB/s", "GB/s" };
    var v = bytes_per_s;
    var u: usize = 0;
    while (v >= 1024 and u + 1 < units.len) : (u += 1) v /= 1024;
    if (u == 0) return std.fmt.bufPrint(buf, "{d:.0} {s}", .{ v, units[u] }) catch "";
    return std.fmt.bufPrint(buf, "{d:.1} {s}", .{ v, units[u] }) catch "";
}

/// "3d 4h", "5h 12m", "7m"; in `buf`.
pub fn formatUptime(buf: []u8, seconds: f64) []const u8 {
    const s: u64 = @intFromFloat(@max(0, seconds));
    const d = s / 86400;
    const h = (s % 86400) / 3600;
    const m = (s % 3600) / 60;
    if (d > 0) return std.fmt.bufPrint(buf, "{d}d {d}h", .{ d, h }) catch "";
    if (h > 0) return std.fmt.bufPrint(buf, "{d}h {d}m", .{ h, m }) catch "";
    return std.fmt.bufPrint(buf, "{d}m", .{m}) catch "";
}

const sample_text =
    \\@@stat
    \\cpu  100 0 50 800 50 0 0 0 0 0
    \\@@mem
    \\MemTotal:        2000000 kB
    \\MemAvailable:     500000 kB
    \\SwapTotal:       1000000 kB
    \\SwapFree:         900000 kB
    \\@@net
    \\    lo: 999999 1 0 0 0 0 0 0 999999 1 0 0 0 0 0 0
    \\  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
    \\@@load
    \\0.50 0.40 0.30 1/200 1234
    \\@@up
    \\100.00 350.00
    \\@@disk
    \\/dev/vda1 41152736 10288184 30864552 26% /
    \\
;

test "a sample is read section by section, without loopback" {
    const s = parseSample(sample_text);
    try std.testing.expectEqual(1000, s.cpu_total);
    try std.testing.expectEqual(850, s.cpu_idle);
    try std.testing.expectEqual(2000000, s.mem_total_kb);
    try std.testing.expectEqual(500000, s.mem_avail_kb);
    try std.testing.expectEqual(1000, s.net_rx);
    try std.testing.expectEqual(2000, s.net_tx);
    try std.testing.expectEqual(0.5, s.load[0]);
    try std.testing.expectEqual(100.0, s.uptime_s);
    try std.testing.expectEqual(41152736, s.disk_total_kb);
}

test "rates come from two samples over the server's clock" {
    var st: Stats = .{};
    st.add(parseSample(sample_text));
    try std.testing.expectApproxEqAbs(75.0, st.memPercent(), 0.01);
    var next = parseSample(sample_text);
    next.cpu_total += 100;
    next.cpu_idle += 25;
    next.net_rx += 4096;
    next.uptime_s += 2;
    st.add(next);
    try std.testing.expectApproxEqAbs(75.0, st.cpu, 0.01);
    try std.testing.expectApproxEqAbs(2048.0, st.rx_rate, 0.01);
    try std.testing.expectEqual(75.0, st.cpu_hist[history_len - 1]);
    try std.testing.expect(std.math.isNan(st.cpu_hist[0]));
}

test "the splitter finds the info and samples in pieces" {
    var sp: Splitter = .{};
    const all = "@@info\nLinux 6.1.0\nweb-1\n4\n" ++ sample_text ++ "@@end\n" ++ "@@stat\ncpu 1";
    // Fed in two pieces, cut in the middle of a sample.
    const cut = 30;
    @memcpy(sp.space()[0..cut], all[0..cut]);
    sp.advance(cut);
    try std.testing.expect(sp.next() == null);
    @memcpy(sp.space()[0 .. all.len - cut], all[cut..]);
    sp.advance(all.len - cut);
    const info = sp.next().?.info;
    try std.testing.expectEqualStrings("Linux 6.1.0", info.kernelText());
    try std.testing.expectEqualStrings("web-1", info.hostnameText());
    try std.testing.expectEqual(4, info.cores);
    try std.testing.expectEqual(2000000, sp.next().?.sample.mem_total_kb);
    try std.testing.expect(sp.next() == null);
}

test "rates and uptimes read as people write them" {
    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("512 B/s", formatRate(&buf, 512));
    try std.testing.expectEqualStrings("1.5 KB/s", formatRate(&buf, 1536));
    try std.testing.expectEqualStrings("3d 4h", formatUptime(&buf, 3 * 86400 + 4 * 3600 + 5));
    try std.testing.expectEqualStrings("7m", formatUptime(&buf, 420));
}
