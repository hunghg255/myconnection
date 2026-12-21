//! A terminal's output written to a text file as it comes, without the
//! escape sequences: what the screen showed, line by line. A line a program
//! redrew (a progress bar, the shell editing its prompt) is kept as it was
//! last drawn.
const std = @import("std");
const format = @import("format.zig");

pub const folder_name = "myconnection-logs";

/// Escape sequences out, lines whole: fed the raw bytes, in pieces.
pub const Plain = struct {
    state: enum { text, esc, esc_one, csi, string, string_esc } = .text,
    line: [4096]u8 = undefined,
    len: usize = 0,
    /// A carriage return came: what follows overwrites the line unless it's
    /// a line feed.
    cr: bool = false,

    /// Appends the finished lines in `bytes` to `out`.
    pub fn feed(p: *Plain, gpa: std.mem.Allocator, bytes: []const u8, out: *std.ArrayList(u8)) !void {
        for (bytes) |b| switch (p.state) {
            .text => switch (b) {
                0x1b => p.state = .esc,
                '\n' => {
                    try out.appendSlice(gpa, std.mem.trimEnd(u8, p.line[0..p.len], " "));
                    try out.append(gpa, '\n');
                    p.len = 0;
                    p.cr = false;
                },
                '\r' => p.cr = true,
                0x08 => {
                    // Back over one character, all of its UTF-8 bytes.
                    while (p.len > 0) {
                        p.len -= 1;
                        if (p.line[p.len] & 0xC0 != 0x80) break;
                    }
                },
                '\t', 0x20...0x7e, 0x80...0xff => {
                    if (p.cr) {
                        p.len = 0;
                        p.cr = false;
                    }
                    if (p.len == p.line.len) {
                        try out.appendSlice(gpa, &p.line);
                        try out.append(gpa, '\n');
                        p.len = 0;
                    }
                    p.line[p.len] = b;
                    p.len += 1;
                },
                else => {},
            },
            .esc => p.state = switch (b) {
                '[' => .csi,
                ']', 'P', 'X', '^', '_' => .string,
                // Charset choices take one more byte.
                '(', ')', '*', '+', '-', '.', '/', '#', '%', ' ' => .esc_one,
                else => .text,
            },
            .esc_one => p.state = .text,
            // Parameters, then a final byte.
            .csi => if (b >= 0x40 and b <= 0x7e) {
                p.state = .text;
            },
            // Ends with BEL or ESC \.
            .string => p.state = switch (b) {
                0x07 => .text,
                0x1b => .string_esc,
                else => .string,
            },
            .string_esc => p.state = if (b == '\\') .text else .string,
        };
    }

    /// The line not yet ended, as it is.
    pub fn rest(p: *Plain, gpa: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
        if (p.len == 0) return;
        try out.appendSlice(gpa, std.mem.trimEnd(u8, p.line[0..p.len], " "));
        try out.append(gpa, '\n');
        p.len = 0;
    }
};

/// A log being written: the reader thread writes, the main thread starts
/// and stops it.
pub const Log = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    file: std.Io.File,
    /// Keeps the file's position from write to write.
    writer: std.Io.File.Writer,
    wbuf: [8192]u8 = undefined,
    path: []u8,
    plain: Plain = .{},
    out: std.ArrayList(u8) = .empty,
    /// Writing failed (a full disk): it stops.
    failed: bool = false,

    /// A new file in `dir` (made if missing) named for `name` and the time.
    pub fn create(gpa: std.mem.Allocator, io: std.Io, dir: []const u8, name: []const u8, header: []const u8) !*Log {
        const cwd = std.Io.Dir.cwd();
        cwd.createDirPath(io, dir) catch |e| switch (e) {
            error.PathAlreadyExists => {},
            else => return e,
        };
        const now = std.Io.Timestamp.now(io, .real).toSeconds();
        var stamp_buf: [32]u8 = undefined;
        const stamp = stampOf(&stamp_buf, now + format.localOffsetSeconds());
        var clean_buf: [64]u8 = undefined;
        const clean = safeName(&clean_buf, name);
        var n: usize = 1;
        while (true) : (n += 1) {
            const path = if (n == 1)
                try std.fmt.allocPrint(gpa, "{s}{c}{s} {s}.log", .{ dir, std.fs.path.sep, clean, stamp })
            else
                try std.fmt.allocPrint(gpa, "{s}{c}{s} {s} ({d}).log", .{ dir, std.fs.path.sep, clean, stamp, n });
            errdefer gpa.free(path);
            const perms: std.Io.File.Permissions = if (@import("builtin").os.tag == .windows) .default_file else .fromMode(0o600);
            const file = cwd.createFile(io, path, .{ .exclusive = true, .permissions = perms }) catch |e| switch (e) {
                error.PathAlreadyExists => {
                    gpa.free(path);
                    if (n < 100) continue;
                    return e;
                },
                else => return e,
            };
            const l = try gpa.create(Log);
            l.* = .{ .gpa = gpa, .io = io, .file = file, .writer = undefined, .path = path };
            l.writer = file.writerStreaming(io, &l.wbuf);
            l.writeAll(header);
            return l;
        }
    }

    pub fn write(l: *Log, bytes: []const u8) void {
        if (l.failed) return;
        l.out.clearRetainingCapacity();
        l.plain.feed(l.gpa, bytes, &l.out) catch return;
        l.writeAll(l.out.items);
    }

    fn writeAll(l: *Log, bytes: []const u8) void {
        if (bytes.len == 0 or l.failed) return;
        l.writer.interface.writeAll(bytes) catch {
            l.failed = true;
            return;
        };
        l.writer.interface.flush() catch {
            l.failed = true;
        };
    }

    /// Writes what's left and closes the file.
    pub fn destroy(l: *Log) void {
        l.out.clearRetainingCapacity();
        l.plain.rest(l.gpa, &l.out) catch {};
        l.writeAll(l.out.items);
        l.out.deinit(l.gpa);
        l.file.close(l.io);
        l.gpa.free(l.path);
        l.gpa.destroy(l);
    }
};

/// `2026-01-05 120000`, seconds already in local time.
fn stampOf(buf: []u8, seconds: i64) []const u8 {
    const es: std.time.epoch.EpochSeconds = .{ .secs = @intCast(@max(0, seconds)) };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.bufPrint(buf, "{d}-{d:0>2}-{d:0>2} {d:0>2}{d:0>2}{d:0>2}", .{ yd.year, md.month.numeric(), md.day_index + 1, ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute() }) catch "";
}

/// `name` with what a file name can't hold made `_`.
fn safeName(buf: []u8, name: []const u8) []const u8 {
    const n = @min(buf.len, name.len);
    for (name[0..n], 0..) |ch, i| buf[i] = switch (ch) {
        '/', '\\', ':', '*', '?', '"', '<', '>', '|', 0...0x1f => '_',
        else => ch,
    };
    const out = std.mem.trim(u8, buf[0..n], " .");
    return if (out.len == 0) "session" else out;
}

test "escape sequences go, lines a program redrew keep their last look" {
    const gpa = std.testing.allocator;
    var p: Plain = .{};
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try p.feed(gpa, "\x1b]0;title\x07\x1b[1;32muser@vm\x1b[0m:~$ ls\r\n", &out);
    // Split mid-sequence.
    try p.feed(gpa, "a.txt  \x1b[01;3", &out);
    try p.feed(gpa, "4mdir\x1b[0m\r\n", &out);
    try p.feed(gpa, " 10%\r 50%\r100%\r\n", &out);
    try p.feed(gpa, "typo\x08\x08po\x1b(B ok\r\nhalf", &out);
    try std.testing.expectEqualStrings("user@vm:~$ ls\na.txt  dir\n100%\ntypo ok\n", out.items);
    try p.rest(gpa, &out);
    try std.testing.expectEqualStrings("user@vm:~$ ls\na.txt  dir\n100%\ntypo ok\nhalf\n", out.items);
}

test "file names lose what a file system refuses" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("root@web_ 1", safeName(&buf, "root@web/ 1"));
    try std.testing.expectEqualStrings("session", safeName(&buf, ".."));
}
