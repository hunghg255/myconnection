//! The Monitor tab: the server's CPU, memory, disk and network beside its shell,
//! as figures and two minutes of history. One exec channel runs
//! `monitor.script`; a thread reads it, and the main thread only draws. It
//! starts the first time the tab is shown, so a host nobody watches is asked
//! nothing.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const ssh = @import("ssh");
const monitor = @import("monitor.zig");
const format = @import("format.zig");
const wake = @import("wake.zig");
const threads = @import("threads.zig");
const Io = std.Io;

const cpu_color: ui.Color = .hex(0x3b82f6);

pub const State = enum { idle, starting, running, unsupported, failed };

pub const MonitorTab = struct {
    gpa: std.mem.Allocator,
    io: Io,
    conn: *ssh.Conn,
    thread: ?std.Thread = null,
    lock: Io.Mutex = .init,
    /// Under `lock`, all four.
    state: State = .idle,
    stats: monitor.Stats = .{},
    ch: ?*ssh.Channel = null,
    closing: bool = false,

    pub fn create(gpa: std.mem.Allocator, io: Io, conn: *ssh.Conn) !*MonitorTab {
        const self = try gpa.create(MonitorTab);
        self.* = .{ .gpa = gpa, .io = io, .conn = conn };
        return self;
    }

    /// Starts reading, unless it already does. Main thread.
    pub fn start(self: *MonitorTab) void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.state == .starting or self.state == .running or self.state == .unsupported) return;
        if (self.thread) |t| {
            self.lock.unlock(self.io);
            t.join();
            self.lock.lockUncancelable(self.io);
            self.thread = null;
        }
        self.state = .starting;
        self.stats = .{};
        self.thread = std.Thread.spawn(.{ .stack_size = threads.stack(256 << 10) }, loop, .{self}) catch {
            self.state = .failed;
            return;
        };
    }

    /// Stops and frees it. The connection must have been shut down first, or
    /// be alive: never destroyed.
    pub fn destroy(self: *MonitorTab) void {
        self.lock.lockUncancelable(self.io);
        self.closing = true;
        const ch = self.ch;
        self.lock.unlock(self.io);
        if (ch) |x| x.shutdownRead();
        if (self.thread) |t| t.join();
        self.gpa.destroy(self);
    }

    fn setState(self: *MonitorTab, s: State) void {
        self.lock.lockUncancelable(self.io);
        self.state = s;
        self.lock.unlock(self.io);
        wake.post();
    }

    fn loop(self: *MonitorTab) void {
        const ch = self.conn.openSession() catch return self.setState(.failed);
        self.lock.lockUncancelable(self.io);
        const closing = self.closing;
        if (!closing) self.ch = ch;
        self.lock.unlock(self.io);
        defer {
            self.lock.lockUncancelable(self.io);
            self.ch = null;
            self.lock.unlock(self.io);
            ch.close();
        }
        if (closing) return;
        ch.exec(monitor.script) catch return self.setState(.failed);

        var sp: monitor.Splitter = .{};
        while (true) {
            const room = sp.space();
            const n = ch.read(room) catch 0;
            if (n == 0) break;
            sp.advance(n);
            while (sp.next()) |ev| {
                self.lock.lockUncancelable(self.io);
                switch (ev) {
                    .info => |i| self.stats.info = i,
                    .sample => |s| {
                        self.stats.add(s);
                        self.state = .running;
                    },
                    .unsupported => self.state = .unsupported,
                }
                self.lock.unlock(self.io);
                wake.post();
            }
        }
        self.lock.lockUncancelable(self.io);
        if (self.state != .unsupported) self.state = .failed;
        self.lock.unlock(self.io);
        wake.post();
    }

    /// Its figures so far, into `out`, and how it's doing.
    pub fn read(self: *MonitorTab, out: *monitor.Stats) State {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        out.* = self.stats;
        return self.state;
    }

    /// Fills its parent. Main thread.
    pub fn view(self: *MonitorTab, c: *ui.Context) void {
        self.start();
        self.lock.lockUncancelable(self.io);
        const state = self.state;
        const st = c.alloc().create(monitor.Stats) catch {
            self.lock.unlock(self.io);
            return;
        };
        st.* = self.stats;
        self.lock.unlock(self.io);

        const th = c.theme;
        switch (state) {
            .idle, .starting => return message(c, null, "Reading the server's counters…"),
            .unsupported => return message(c, "info.circle", "The monitor reads /proc, which this server doesn't have. It works with Linux servers."),
            .failed => if (st.samples == 0) {
                message(c, "exclamationmark.triangle", "The server didn't let the monitor run a command.");
                ui.row(c, .{ .width = .fill, .justify = .center });
                if (ui.button(c, "Try Again", .{ .size = 12, .icon = "arrow.clockwise" }).clicked) self.start();
                ui.end(c);
                return;
            },
            .running => if (st.samples < 2) return message(c, null, "Reading the server's counters…"),
        }

        ui.scroll(c, .{ .width = .fill, .height = .fill, .padding = .all(14), .gap = 12 });
        defer ui.end(c);
        header(c, st, state == .failed);
        const s = st.last.?;
        ui.row(c, .{ .width = .fill, .gap = 10, .align_items = .stretch });
        var b1: [32]u8 = undefined;
        card(c, "cpu", "CPU", c.print("{d:.0}%", .{st.cpu}), c.print("load {d:.2} {d:.2} {d:.2}", .{ s.load[0], s.load[1], s.load[2] }), st.cpu / 100, cpu_color);
        card(c, "memorychip", "Memory", c.print("{d:.0}%", .{st.memPercent()}), c.print("{s} of {s}", .{
            format.size(c.alloc(), (s.mem_total_kb -| s.mem_avail_kb) * 1024),
            format.size(c.alloc(), s.mem_total_kb * 1024),
        }), st.memPercent() / 100, .hex(0x8b5cf6));
        card(c, "internaldrive", "Disk /", c.print("{d:.0}%", .{st.diskPercent()}), c.print("{s} of {s}", .{
            format.size(c.alloc(), s.disk_used_kb * 1024),
            format.size(c.alloc(), s.disk_total_kb * 1024),
        }), st.diskPercent() / 100, if (st.diskPercent() > 90) th.danger else .hex(0xf97316));
        var b2: [32]u8 = undefined;
        card(c, "network", "Network", c.print("↓ {s}", .{monitor.formatRate(&b1, st.rx_rate)}), c.print("↑ {s}", .{monitor.formatRate(&b2, st.tx_rate)}), -1, .hex(0x22c55e));
        ui.end(c);

        if (s.swap_total_kb > 0) {
            const used = s.swap_total_kb -| s.swap_free_kb;
            ui.text(c, c.print("Swap: {s} of {s}", .{ format.size(c.alloc(), used * 1024), format.size(c.alloc(), s.swap_total_kb * 1024) }), .{ .size = 11, .color = th.muted });
        }

        ui.row(c, .{ .width = .fill, .gap = 10, .align_items = .stretch });
        chartCard(c, "CPU and memory, %", .line, &.{
            .{ .name = "CPU", .values = &st.cpu_hist, .color = cpu_color },
            .{ .name = "Memory", .values = &st.mem_hist, .color = .hex(0x8b5cf6) },
        }, 0, 100);
        // In KB/s, so the axis reads as small numbers.
        const rx = c.alloc().alloc(f64, monitor.history_len) catch return;
        const tx = c.alloc().alloc(f64, monitor.history_len) catch return;
        for (rx, tx, st.rx_hist, st.tx_hist) |*r, *t, a, b| {
            r.* = a / 1024;
            t.* = b / 1024;
        }
        chartCard(c, "Network, KB/s", .area, &.{
            .{ .name = "Down", .values = rx, .color = .hex(0x22c55e) },
            .{ .name = "Up", .values = tx, .color = .hex(0xf97316) },
        }, 0, null);
        ui.end(c);
    }

    fn message(c: *ui.Context, icon: ?[]const u8, text: []const u8) void {
        ui.column(c, .{ .width = .fill, .height = .fill, .align_items = .center, .justify = .center, .gap = 10, .padding = .all(24) });
        defer ui.end(c);
        if (icon) |i| ui.icon(c, i, .{ .size = 24, .color = c.theme.muted }) else ui.spinner(c, .{ .size = 20 });
        ui.text(c, text, .{ .size = 13, .color = c.theme.muted, .wrap = text.len > 60 });
    }

    fn header(c: *ui.Context, st: *const monitor.Stats, stopped: bool) void {
        const th = c.theme;
        const s = st.last.?;
        ui.row(c, .{ .width = .fill, .gap = 8, .align_items = .center });
        defer ui.end(c);
        ui.icon(c, "waveform.path.ecg", .{ .size = 15, .color = if (stopped) th.muted else th.success });
        const name = st.info.hostnameText();
        ui.text(c, if (name.len > 0) name else "Server", .{ .size = 15, .weight = .semibold });
        const kernel = st.info.kernelText();
        if (kernel.len > 0) ui.text(c, kernel, .{ .size = 12, .color = th.muted });
        ui.spacer(c);
        var ub: [32]u8 = undefined;
        if (st.info.cores > 0) ui.badge(c, c.print("{d} cores", .{st.info.cores}), th.accent);
        ui.badge(c, c.print("up {s}", .{monitor.formatUptime(&ub, s.uptime_s)}), th.success);
        if (stopped) ui.badge(c, "stopped", th.danger);
    }

    /// A figure with its caption; a bar under it unless `fraction` < 0.
    fn card(c: *ui.Context, icon: []const u8, title: []const u8, value: []const u8, detail: []const u8, fraction: f64, color: ui.Color) void {
        const th = c.theme;
        ui.keyed(c, title);
        ui.column(c, .{ .width = .fill, .grow = 1, .padding = .all(12), .gap = 6, .radius = 10, .background = th.surface, .border = th.border, .clip = true });
        defer ui.end(c);
        ui.row(c, .{ .gap = 6, .align_items = .center });
        ui.icon(c, icon, .{ .size = 13, .color = color });
        ui.text(c, title, .{ .size = 12, .color = th.muted, .weight = .medium });
        ui.end(c);
        ui.text(c, value, .{ .size = 22, .weight = .semibold });
        ui.text(c, detail, .{ .size = 11, .color = th.muted });
        if (fraction >= 0) ui.progress(c, @floatCast(std.math.clamp(fraction, 0, 1)), .fill);
    }

    const ChartKind = enum { line, area };

    fn chartCard(c: *ui.Context, title: []const u8, kind: ChartKind, series: []const ui.chart.Series, min: ?f64, max: ?f64) void {
        const th = c.theme;
        ui.keyed(c, title);
        ui.column(c, .{ .width = .fill, .grow = 1, .padding = .all(12), .gap = 6, .radius = 10, .background = th.surface, .border = th.border, .clip = true });
        defer ui.end(c);
        ui.text(c, title, .{ .size = 12, .color = th.muted, .weight = .medium });
        const opts: ui.chart.Options = .{ .height = 180, .min = min, .max = max, .ticks = 4, .decimals = 1, .curve = .monotone, .line_width = 1.5, .key = title };
        _ = switch (kind) {
            .line => ui.chart.lineChart(c, series, opts),
            .area => ui.chart.areaChart(c, series, opts),
        };
    }
};
