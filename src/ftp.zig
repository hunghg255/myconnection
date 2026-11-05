//! A plain FTP client (RFC 959, with EPSV, MLSD and UTF-8). FTP sends the
//! password and the files in the clear: the UI says so.
const std = @import("std");
const types = @import("remote_types.zig");
const Entry = types.Entry;
const Progress = types.Progress;
const Io = std.Io;
const net = Io.net;

pub const Options = struct {
    host: []const u8,
    port: u16 = 21,
    user: []const u8,
    password: []const u8,
};

pub const Error = error{ AuthFailed, FtpRefused, FtpProtocol, NoSuchFile, Cancelled };

pub const Ftp = struct {
    gpa: std.mem.Allocator,
    io: Io,
    host: []u8,
    port: u16,
    user: []u8,
    password: []u8,
    stream: net.Stream = undefined,
    connected: bool = false,
    /// Set by whoever closes it, before cancelling the task it runs in: from
    /// then on it neither reconnects nor says goodbye on the socket.
    stopping: std.atomic.Value(bool) = .init(false),
    rbuf: [8 << 10]u8 = undefined,
    wbuf: [4 << 10]u8 = undefined,
    reader: net.Stream.Reader = undefined,
    writer: net.Stream.Writer = undefined,
    mlsd: bool = false,
    feat_mlsd: bool = false,
    /// `LIST -a` shows dotfiles on Unix; others take "-a" for a file name.
    unix: bool = false,
    /// The last reply's text.
    last: [256]u8 = undefined,
    last_len: usize = 0,

    /// Connects and logs in. Keeps its own copy of what it needs to reconnect:
    /// servers hang up on connections idle for a few minutes.
    pub fn connect(gpa: std.mem.Allocator, io: Io, opts: Options) !*Ftp {
        const f = try gpa.create(Ftp);
        errdefer gpa.destroy(f);
        f.* = .{ .gpa = gpa, .io = io, .host = undefined, .port = opts.port, .user = undefined, .password = undefined };
        f.host = try gpa.dupe(u8, opts.host);
        errdefer gpa.free(f.host);
        f.user = try gpa.dupe(u8, opts.user);
        errdefer gpa.free(f.user);
        f.password = try gpa.dupe(u8, opts.password);
        errdefer {
            std.crypto.secureZero(u8, f.password);
            gpa.free(f.password);
        }
        try f.login();
        return f;
    }

    pub fn deinit(f: *Ftp) void {
        if (f.connected) {
            if (!f.stopping.load(.acquire)) f.command("QUIT") catch {};
            f.disconnect();
        }
        std.crypto.secureZero(u8, f.password);
        f.gpa.free(f.password);
        f.gpa.free(f.user);
        f.gpa.free(f.host);
        f.gpa.destroy(f);
    }

    fn disconnect(f: *Ftp) void {
        f.connected = false;
        f.stream.close(f.io);
    }

    fn login(f: *Ftp) !void {
        const name = try net.HostName.init(f.host);
        f.stream = try name.connect(f.io, f.port, .{ .mode = .stream });
        f.reader = f.stream.reader(f.io, &f.rbuf);
        f.writer = f.stream.writer(f.io, &f.wbuf);
        f.connected = true;
        errdefer f.disconnect();
        if (hasLineBreak(f.user) or hasLineBreak(f.password)) return error.AuthFailed;
        const hello = try f.readReply();
        if (hello / 100 != 2) return error.FtpRefused;
        const user = try f.commandFmt("USER {s}", .{f.user});
        if (user == 331 or user == 332) {
            const pass = try f.commandFmt("PASS {s}", .{f.password});
            if (pass / 100 != 2) return error.AuthFailed;
        } else if (user / 100 != 2) return error.AuthFailed;
        _ = try f.commandFmt("OPTS UTF8 ON", .{});
        if (try f.commandFmt("TYPE I", .{}) / 100 != 2) return error.FtpRefused;
        f.feat_mlsd = false;
        f.mlsd = false;
        if (try f.commandFmt("FEAT", .{}) / 100 == 2) f.mlsd = f.feat_mlsd;
        f.unix = false;
        if (try f.commandFmt("SYST", .{}) / 100 == 2) f.unix = std.ascii.findIgnoreCase(f.errorText(), "UNIX") != null;
    }

    pub fn errorText(f: *const Ftp) []const u8 {
        return f.last[0..f.last_len];
    }

    /// The code of the reply that comes, multi-line or not. Keeps its text.
    fn readReply(f: *Ftp) !u16 {
        const r = &f.reader.interface;
        const first = (r.takeDelimiter('\n') catch return error.ConnectionClosed) orelse return error.ConnectionClosed;
        if (first.len < 3) return error.FtpProtocol;
        const code = std.fmt.parseInt(u16, first[0..3], 10) catch return error.FtpProtocol;
        f.setLast(first);
        if (first.len > 3 and first[3] == '-') {
            var tag: [4]u8 = undefined;
            @memcpy(tag[0..3], first[0..3]);
            tag[3] = ' ';
            while (true) {
                const l = (r.takeDelimiter('\n') catch return error.ConnectionClosed) orelse return error.ConnectionClosed;
                if (std.ascii.findIgnoreCase(l, "MLST") != null) f.feat_mlsd = true;
                if (std.mem.startsWith(u8, l, &tag)) break;
            }
        }
        return code;
    }

    fn setLast(f: *Ftp, line: []const u8) void {
        const t = std.mem.trim(u8, line, " \r\n");
        const n = @min(t.len, f.last.len);
        @memcpy(f.last[0..n], t[0..n]);
        f.last_len = n;
    }

    fn commandFmt(f: *Ftp, comptime fmt: []const u8, args: anytype) !u16 {
        const w = &f.writer.interface;
        w.print(fmt ++ "\r\n", args) catch return error.ConnectionClosed;
        w.flush() catch return error.ConnectionClosed;
        return f.readReply();
    }

    fn command(f: *Ftp, line: []const u8) !void {
        _ = try f.commandFmt("{s}", .{line});
    }

    /// Logs in again if the server hung up on an idle connection, which they
    /// do after a few minutes, or if a cancelled transfer dropped it. Before
    /// each operation rather than a retry after it: a retried transfer would
    /// report its bytes twice.
    fn ready(f: *Ftp) !void {
        if (f.stopping.load(.acquire)) return error.Cancelled;
        if (f.connected) {
            if (f.commandFmt("NOOP", .{})) |code| {
                if (code != 421) return;
            } else |err| {
                if (err != error.ConnectionClosed) return err;
            }
            f.disconnect();
        }
        try f.login();
    }

    /// The directory the login starts in, in `a`.
    pub fn pwd(f: *Ftp, a: std.mem.Allocator) ![]u8 {
        try f.ready();
        if (try f.commandFmt("PWD", .{}) != 257) return error.FtpRefused;
        const t = f.errorText();
        const start = std.mem.indexOfScalar(u8, t, '"') orelse return error.FtpProtocol;
        const end = std.mem.lastIndexOfScalar(u8, t, '"') orelse return error.FtpProtocol;
        if (end <= start) return error.FtpProtocol;
        return a.dupe(u8, t[start + 1 .. end]);
    }

    fn expectDone(_: *Ftp, code: u16) !void {
        if (code / 100 == 2) return;
        return if (code == 550) error.NoSuchFile else error.FtpRefused;
    }

    pub fn mkdir(f: *Ftp, path: []const u8) !void {
        return f.pathCommand("MKD", path);
    }

    pub fn rmdir(f: *Ftp, path: []const u8) !void {
        return f.pathCommand("RMD", path);
    }

    pub fn remove(f: *Ftp, path: []const u8) !void {
        return f.pathCommand("DELE", path);
    }

    fn pathCommand(f: *Ftp, verb: []const u8, path: []const u8) !void {
        if (hasLineBreak(path)) return error.FtpRefused;
        try f.ready();
        return f.expectDone(try f.commandFmt("{s} {s}", .{ verb, path }));
    }

    pub fn rename(f: *Ftp, from: []const u8, to: []const u8) !void {
        if (hasLineBreak(from) or hasLineBreak(to)) return error.FtpRefused;
        try f.ready();
        if (try f.commandFmt("RNFR {s}", .{from}) != 350) return error.NoSuchFile;
        return f.expectDone(try f.commandFmt("RNTO {s}", .{to}));
    }

    /// Opens a passive data connection. The address is always the one we
    /// logged in to: a server could otherwise point us at another machine, and
    /// servers behind NAT often report one that can't be reached anyway.
    fn openData(f: *Ftp) !net.Stream {
        var port: u16 = 0;
        const epsv = try f.commandFmt("EPSV", .{});
        if (epsv == 229) {
            port = try parseEpsv(f.errorText());
        } else {
            if (try f.commandFmt("PASV", .{}) != 227) return error.FtpRefused;
            port = try parsePasv(f.errorText());
        }
        const name = try net.HostName.init(f.host);
        return name.connect(f.io, port, .{ .mode = .stream });
    }

    /// Whether `path` is a directory one can enter.
    pub fn isDir(f: *Ftp, path: []const u8) !bool {
        if (hasLineBreak(path)) return error.FtpRefused;
        try f.ready();
        return try f.commandFmt("CWD {s}", .{path}) / 100 == 2;
    }

    /// The entries of a directory, in `a`.
    pub fn list(f: *Ftp, a: std.mem.Allocator, path: []const u8) ![]Entry {
        if (hasLineBreak(path)) return error.FtpRefused;
        try f.ready();
        // A path after LIST is read differently by each server; CWD isn't.
        try f.expectDone(try f.commandFmt("CWD {s}", .{path}));
        const data = try f.openData();
        var data_closed = false;
        defer if (!data_closed) data.close(f.io);
        const verb: []const u8 = if (f.mlsd) "MLSD" else if (f.unix) "LIST -a" else "LIST";
        const start = try f.commandFmt("{s}", .{verb});
        if (start / 100 != 1 and start / 100 != 2) return if (start == 550) error.NoSuchFile else error.FtpRefused;
        var text: std.ArrayList(u8) = .empty;
        defer text.deinit(f.gpa);
        var rb: [4 << 10]u8 = undefined;
        var piece: [8 << 10]u8 = undefined;
        var dr = data.reader(f.io, &rb);
        while (true) {
            const n = dr.interface.readSliceShort(&piece) catch return error.ConnectionClosed;
            if (n == 0) break;
            try text.appendSlice(f.gpa, piece[0..n]);
        }
        data.close(f.io);
        data_closed = true;
        if (start / 100 == 1) try f.expectDone(try f.readReply());
        var out: std.ArrayList(Entry) = .empty;
        errdefer out.deinit(a);
        var lines = std.mem.splitScalar(u8, text.items, '\n');
        while (lines.next()) |raw| {
            const line = std.mem.trimEnd(u8, raw, "\r");
            if (line.len == 0) continue;
            const parsed = (if (f.mlsd) parseMlsd(line) else parseList(line)) orelse continue;
            if (std.mem.eql(u8, parsed.name, ".") or std.mem.eql(u8, parsed.name, "..")) continue;
            var e = parsed;
            e.name = try a.dupe(u8, parsed.name);
            try out.append(a, e);
        }
        return out.toOwnedSlice(a);
    }

    /// Copies the remote file at `path` into `file`.
    pub fn download(f: *Ftp, path: []const u8, file: Io.File, progress: Progress) !void {
        if (hasLineBreak(path)) return error.FtpRefused;
        try f.ready();
        const data = try f.openData();
        var data_closed = false;
        defer if (!data_closed) data.close(f.io);
        const start = try f.commandFmt("RETR {s}", .{path});
        if (start / 100 != 1) return if (start == 550) error.NoSuchFile else error.FtpRefused;
        const buf = try f.gpa.alloc(u8, 64 << 10);
        defer f.gpa.free(buf);
        var rb: [4 << 10]u8 = undefined;
        var dr = data.reader(f.io, &rb);
        var off: u64 = 0;
        while (true) {
            progress.check() catch |e| {
                // The only way to stop a RETR short of ABOR: the connection.
                f.dropAfterAbort(data);
                data_closed = true;
                return e;
            };
            const n = dr.interface.readSliceShort(buf) catch return error.ConnectionClosed;
            if (n == 0) break;
            try file.writePositionalAll(f.io, buf[0..n], off);
            off += n;
            progress.add(n);
        }
        data.close(f.io);
        data_closed = true;
        try f.expectDone(try f.readReply());
    }

    fn dropAfterAbort(f: *Ftp, data: net.Stream) void {
        data.close(f.io);
        f.disconnect();
    }

    /// Copies `file` to the remote `path`, replacing what's there.
    pub fn upload(f: *Ftp, file: Io.File, path: []const u8, progress: Progress) !void {
        if (hasLineBreak(path)) return error.FtpRefused;
        try f.ready();
        const data = try f.openData();
        var data_closed = false;
        defer if (!data_closed) data.close(f.io);
        const start = try f.commandFmt("STOR {s}", .{path});
        if (start / 100 != 1) return if (start == 550) error.NoSuchFile else error.FtpRefused;
        const buf = try f.gpa.alloc(u8, 64 << 10);
        defer f.gpa.free(buf);
        var wb: [4 << 10]u8 = undefined;
        var dw = data.writer(f.io, &wb);
        var off: u64 = 0;
        while (true) {
            progress.check() catch |e| {
                f.dropAfterAbort(data);
                data_closed = true;
                return e;
            };
            const n = try file.readPositional(f.io, &.{buf}, off);
            if (n == 0) break;
            dw.interface.writeAll(buf[0..n]) catch return error.ConnectionClosed;
            off += n;
            progress.add(n);
        }
        dw.interface.flush() catch return error.ConnectionClosed;
        data.close(f.io);
        data_closed = true;
        try f.expectDone(try f.readReply());
    }
};

/// A line break in a path would run the rest as a command of its own.
fn hasLineBreak(s: []const u8) bool {
    return std.mem.indexOfAny(u8, s, "\r\n") != null;
}

/// `229 Entering Extended Passive Mode (|||6446|)`.
fn parseEpsv(reply: []const u8) !u16 {
    const open = std.mem.indexOfScalar(u8, reply, '(') orelse return error.FtpProtocol;
    const close = std.mem.indexOfScalarPos(u8, reply, open, ')') orelse return error.FtpProtocol;
    const inner = reply[open + 1 .. close];
    if (inner.len < 5) return error.FtpProtocol;
    const d = inner[0];
    if (inner[1] != d or inner[2] != d or inner[inner.len - 1] != d) return error.FtpProtocol;
    return std.fmt.parseInt(u16, inner[3 .. inner.len - 1], 10) catch error.FtpProtocol;
}

/// `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)`.
fn parsePasv(reply: []const u8) !u16 {
    var i: usize = 4;
    while (i < reply.len and !std.ascii.isDigit(reply[i])) i += 1;
    var end = i;
    while (end < reply.len and (std.ascii.isDigit(reply[end]) or reply[end] == ',')) end += 1;
    var it = std.mem.splitScalar(u8, reply[i..end], ',');
    var v: [6]u16 = undefined;
    for (&v) |*x| x.* = std.fmt.parseInt(u8, it.next() orelse return error.FtpProtocol, 10) catch return error.FtpProtocol;
    return v[4] * 256 + v[5];
}

/// `type=file;size=12;modify=20260105120000; name`.
pub fn parseMlsd(line: []const u8) ?Entry {
    const sep = std.mem.indexOfScalar(u8, line, ' ') orelse return null;
    var e: Entry = .{ .name = line[sep + 1 ..] };
    var facts = std.mem.splitScalar(u8, line[0..sep], ';');
    while (facts.next()) |fact| {
        const eq = std.mem.indexOfScalar(u8, fact, '=') orelse continue;
        const key = fact[0..eq];
        const value = fact[eq + 1 ..];
        if (std.ascii.eqlIgnoreCase(key, "type")) {
            if (std.ascii.eqlIgnoreCase(value, "cdir") or std.ascii.eqlIgnoreCase(value, "pdir")) return null;
            e.is_dir = std.ascii.eqlIgnoreCase(value, "dir");
        } else if (std.ascii.eqlIgnoreCase(key, "size")) {
            e.size = std.fmt.parseInt(u64, value, 10) catch 0;
        } else if (std.ascii.eqlIgnoreCase(key, "modify")) {
            e.mtime = parseStamp(value);
        } else if (std.ascii.eqlIgnoreCase(key, "unix.mode")) {
            e.mode = std.fmt.parseInt(u32, value, 8) catch 0;
        }
    }
    return e;
}

fn parseStamp(s: []const u8) i64 {
    if (s.len < 14) return 0;
    const year = std.fmt.parseInt(u16, s[0..4], 10) catch return 0;
    const month = std.fmt.parseInt(u8, s[4..6], 10) catch return 0;
    const day = std.fmt.parseInt(u8, s[6..8], 10) catch return 0;
    const hour = std.fmt.parseInt(i64, s[8..10], 10) catch return 0;
    const minute = std.fmt.parseInt(i64, s[10..12], 10) catch return 0;
    const second = std.fmt.parseInt(i64, s[12..14], 10) catch return 0;
    if (month < 1 or month > 12 or day < 1 or day > 31) return 0;
    return daysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second;
}

/// Days since the epoch of a date in the Gregorian calendar.
fn daysFromCivil(year: i64, month: i64, day: i64) i64 {
    const y = if (month <= 2) year - 1 else year;
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const mp = @mod(month + 9, 12);
    const doy = @divFloor(153 * mp + 2, 5) + day - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

/// A line of LIST: Unix's `ls -l`, or IIS's DOS format.
pub fn parseList(line: []const u8) ?Entry {
    if (line.len > 0 and std.ascii.isDigit(line[0])) return parseDos(line);
    if (std.mem.startsWith(u8, line, "total ")) return null;
    var fields: [8][]const u8 = undefined;
    var it = std.mem.tokenizeAny(u8, line, " \t");
    for (&fields) |*x| x.* = it.next() orelse return null;
    const perms = fields[0];
    if (perms.len < 10) return null;
    var name = std.mem.trimStart(u8, it.rest(), " \t");
    if (name.len == 0) return null;
    var e: Entry = .{ .name = name };
    e.is_dir = perms[0] == 'd';
    e.is_link = perms[0] == 'l';
    if (e.is_link) {
        if (std.mem.indexOf(u8, name, " -> ")) |i| name = name[0..i];
        e.name = name;
    }
    e.size = std.fmt.parseInt(u64, fields[4], 10) catch 0;
    e.mode = modeOf(perms);
    return e;
}

fn modeOf(perms: []const u8) u32 {
    var m: u32 = 0;
    for (perms[1..10]) |c| m = (m << 1) | @intFromBool(c != '-');
    return m;
}

/// `01-05-26  12:00PM  <DIR>  name` or `01-05-26  12:00PM  1234  name`.
fn parseDos(line: []const u8) ?Entry {
    var it = std.mem.tokenizeAny(u8, line, " \t");
    _ = it.next() orelse return null;
    _ = it.next() orelse return null;
    const size = it.next() orelse return null;
    const name = std.mem.trimStart(u8, it.rest(), " \t");
    if (name.len == 0) return null;
    var e: Entry = .{ .name = name };
    if (std.mem.eql(u8, size, "<DIR>")) {
        e.is_dir = true;
    } else {
        e.size = std.fmt.parseInt(u64, size, 10) catch return null;
    }
    return e;
}

test "passive replies" {
    try std.testing.expectEqual(6446, try parseEpsv("229 Entering Extended Passive Mode (|||6446|)"));
    try std.testing.expectEqual(21100, try parsePasv("227 Entering Passive Mode (127,0,0,1,82,108)."));
    try std.testing.expectError(error.FtpProtocol, parseEpsv("229 nope"));
}

test "MLSD lines" {
    const f = parseMlsd("type=file;size=12;modify=20260105120000;UNIX.mode=0644; my file.txt").?;
    try std.testing.expectEqualStrings("my file.txt", f.name);
    try std.testing.expectEqual(12, f.size);
    try std.testing.expect(!f.is_dir);
    try std.testing.expectEqual(0o644, f.mode);
    try std.testing.expectEqual(1767614400, f.mtime);
    const d = parseMlsd("type=dir;modify=20260105120000; sub").?;
    try std.testing.expect(d.is_dir);
    try std.testing.expect(parseMlsd("type=cdir; .") == null);
}

test "LIST lines, Unix and DOS" {
    const f = parseList("-rw-r--r--    1 1000     1000         1234 Jan 05 12:00 my file.txt").?;
    try std.testing.expectEqualStrings("my file.txt", f.name);
    try std.testing.expectEqual(1234, f.size);
    try std.testing.expectEqual(0o644, f.mode);
    const l = parseList("lrwxrwxrwx    1 0        0              4 Jan 05 12:00 link -> /etc").?;
    try std.testing.expectEqualStrings("link", l.name);
    try std.testing.expect(l.is_link);
    const d = parseList("drwxr-xr-x    2 0        0           4096 Jan 05  2025 sub").?;
    try std.testing.expect(d.is_dir);
    try std.testing.expect(parseList("total 12") == null);
    const dos = parseList("01-05-26  12:00PM       <DIR>          sub dir").?;
    try std.testing.expect(dos.is_dir);
    try std.testing.expectEqualStrings("sub dir", dos.name);
    const dos2 = parseList("01-05-26  12:00PM                 1234 a.txt").?;
    try std.testing.expectEqual(1234, dos2.size);
}
