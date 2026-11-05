//! SCP: the old rcp protocol, spoken with the `scp` program on the server over
//! an exec channel. Files and whole directory trees, both ways.
const std = @import("std");
const ssh = @import("ssh");
const types = @import("remote_types.zig");
const Progress = types.Progress;
const Io = std.Io;
const Dir = Io.Dir;

pub const Error = error{ ScpRefused, ScpProtocol, UnsafeName, Cancelled };

/// What went wrong, in the server's words: text in the caller's buffer.
pub const Failure = struct {
    buf: [256]u8 = undefined,
    len: usize = 0,

    pub fn text(f: *const Failure) []const u8 {
        return f.buf[0..f.len];
    }

    fn set(f: *Failure, s: []const u8) void {
        const t = std.mem.trim(u8, s, " \r\n");
        const n = @min(t.len, f.buf.len);
        @memcpy(f.buf[0..n], t[0..n]);
        f.len = n;
    }
};

/// A byte at a time on top of a channel: the protocol's lines are short and
/// sit right before file data that has to be read in bulk.
const Stream = struct {
    ch: *ssh.Channel,
    failure: *Failure,

    fn byte(s: Stream) !u8 {
        var b: [1]u8 = undefined;
        try s.ch.readAll(&b);
        return b[0];
    }

    fn line(s: Stream, out: []u8) ![]u8 {
        var n: usize = 0;
        while (true) {
            const b = try s.byte();
            if (b == '\n') return out[0..n];
            if (n == out.len) return error.ScpProtocol;
            out[n] = b;
            n += 1;
        }
    }

    /// The acknowledgment that follows each message: 0, or 1 and 2 with text.
    fn ack(s: Stream) !void {
        const b = try s.byte();
        if (b == 0) return;
        if (b != 1 and b != 2) return error.ScpProtocol;
        var text: [512]u8 = undefined;
        s.failure.set(s.line(&text) catch "");
        return error.ScpRefused;
    }
};

fn exec(a: std.mem.Allocator, ch: *ssh.Channel, flags: []const u8, path: []const u8) !void {
    const quoted = try types.shellQuote(a, path);
    defer a.free(quoted);
    const command = try std.mem.concat(a, u8, &.{ "scp ", flags, " ", quoted });
    defer a.free(command);
    try ch.exec(command);
}

/// Uploads the local file or directory `local` to become the remote `remote`.
pub fn upload(gpa: std.mem.Allocator, io: Io, conn: *ssh.Conn, local: []const u8, remote: []const u8, progress: Progress, failure: *Failure) !void {
    const st = try Dir.cwd().statFile(io, local, .{});
    const ch = try conn.openSession();
    defer ch.close();
    const s: Stream = .{ .ch = ch, .failure = failure };
    errdefer if (failure.len == 0) failure.set(ch.stderrText());
    if (st.kind == .directory) {
        // A directory arrives by its name, so the target is its parent. The
        // remote may name it otherwise only by renaming afterwards.
        try exec(gpa, ch, "-r -t", types.parent(remote));
        try s.ack();
        try sendDir(gpa, io, s, local, types.baseName(remote), progress);
    } else {
        try exec(gpa, ch, "-t", remote);
        try s.ack();
        try sendFile(gpa, io, s, local, types.baseName(remote), progress);
    }
    try ch.sendEof();
    if (ch.waitExit()) |status| if (status != 0) return error.ScpRefused;
}

fn sendFile(gpa: std.mem.Allocator, io: Io, s: Stream, local: []const u8, name: []const u8, progress: Progress) !void {
    const file = try Dir.cwd().openFile(io, local, .{});
    defer file.close(io);
    const size = try file.length(io);
    var head: [512]u8 = undefined;
    try s.ch.write(try std.fmt.bufPrint(&head, "C0644 {d} {s}\n", .{ size, name }));
    try s.ack();
    const buf = try gpa.alloc(u8, 32 << 10);
    defer gpa.free(buf);
    var off: u64 = 0;
    while (off < size) {
        try progress.check();
        const want: usize = @min(size - off, buf.len);
        const n = try file.readPositional(io, &.{buf[0..want]}, off);
        if (n == 0) return error.FileShrank;
        try s.ch.write(buf[0..n]);
        off += n;
        progress.add(n);
    }
    try s.ch.write(&.{0});
    try s.ack();
}

fn sendDir(gpa: std.mem.Allocator, io: Io, s: Stream, local: []const u8, name: []const u8, progress: Progress) anyerror!void {
    var head: [512]u8 = undefined;
    try s.ch.write(try std.fmt.bufPrint(&head, "D0755 0 {s}\n", .{name}));
    try s.ack();
    var dir = try Dir.cwd().openDir(io, local, .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        const child = try std.fs.path.join(gpa, &.{ local, e.name });
        defer gpa.free(child);
        switch (e.kind) {
            .directory => try sendDir(gpa, io, s, child, e.name, progress),
            .file => try sendFile(gpa, io, s, child, e.name, progress),
            else => {},
        }
    }
    try s.ch.write("E\n");
    try s.ack();
}

/// Downloads the remote file or directory `remote` to become the local `local`.
pub fn download(gpa: std.mem.Allocator, io: Io, conn: *ssh.Conn, remote: []const u8, local: []const u8, progress: Progress, failure: *Failure) !void {
    const ch = try conn.openSession();
    defer ch.close();
    const s: Stream = .{ .ch = ch, .failure = failure };
    errdefer if (failure.len == 0) failure.set(ch.stderrText());
    try exec(gpa, ch, "-r -f", remote);
    try ch.write(&.{0});
    var stack: std.ArrayList([]u8) = .empty;
    defer {
        for (stack.items) |p| gpa.free(p);
        stack.deinit(gpa);
    }
    var line_buf: [1024]u8 = undefined;
    var top = true;
    while (true) {
        try progress.check();
        const kind = s.byte() catch |e| {
            // The end of the stream ends the transfer, when something came.
            if (e == error.ChannelClosed and !top and stack.items.len == 0) break;
            return e;
        };
        switch (kind) {
            1, 2 => {
                var text: [512]u8 = undefined;
                const words = s.line(&text) catch "";
                // 1 is a warning: scp goes on to the next item by itself, and
                // waits for no reply. Before anything came, nothing else will.
                if (kind == 1 and !top) {
                    progress.skipped(if (std.mem.startsWith(u8, words, "scp: ")) words["scp: ".len..] else words);
                    continue;
                }
                failure.set(words);
                return error.ScpRefused;
            },
            'E' => {
                _ = try s.line(&line_buf);
                const p = stack.pop() orelse return error.ScpProtocol;
                gpa.free(p);
                try ch.write(&.{0});
            },
            'T' => {
                _ = try s.line(&line_buf);
                try ch.write(&.{0});
            },
            'C', 'D' => {
                const l = try s.line(&line_buf);
                const m = try parseHeader(l);
                // The first entry takes the name asked for; what is inside it
                // comes from the server, which mustn't choose where it goes.
                const target = if (top) try gpa.dupe(u8, local) else blk: {
                    if (!types.isSafeName(m.name)) return error.UnsafeName;
                    const parent = if (stack.items.len > 0) stack.items[stack.items.len - 1] else return error.ScpProtocol;
                    break :blk try std.fs.path.join(gpa, &.{ parent, m.name });
                };
                top = false;
                if (kind == 'D') {
                    errdefer gpa.free(target);
                    try Dir.cwd().createDirPath(io, target);
                    try stack.append(gpa, target);
                    try ch.write(&.{0});
                } else {
                    defer gpa.free(target);
                    try ch.write(&.{0});
                    try receiveFile(gpa, io, s, target, m.size, progress);
                    try s.ack();
                    try ch.write(&.{0});
                }
            },
            else => return error.ScpProtocol,
        }
    }
}

const Header = struct { size: u64, name: []const u8 };

/// `0644 1234 name`, what follows a C or D.
fn parseHeader(line: []const u8) !Header {
    var it = std.mem.splitScalar(u8, line, ' ');
    const mode = it.next() orelse return error.ScpProtocol;
    if (mode.len != 4) return error.ScpProtocol;
    const size_s = it.next() orelse return error.ScpProtocol;
    const size = std.fmt.parseInt(u64, size_s, 10) catch return error.ScpProtocol;
    const name = it.rest();
    if (name.len == 0) return error.ScpProtocol;
    return .{ .size = size, .name = name };
}

fn receiveFile(gpa: std.mem.Allocator, io: Io, s: Stream, target: []const u8, size: u64, progress: Progress) !void {
    const part = try std.mem.concat(gpa, u8, &.{ target, ".part" });
    defer gpa.free(part);
    const cwd = Dir.cwd();
    const file = try cwd.createFile(io, part, .{});
    var ok = false;
    defer if (!ok) cwd.deleteFile(io, part) catch {};
    {
        defer file.close(io);
        const buf = try gpa.alloc(u8, 64 << 10);
        defer gpa.free(buf);
        var off: u64 = 0;
        while (off < size) {
            try progress.check();
            const want: usize = @min(size - off, buf.len);
            const n = try s.ch.read(buf[0..want]);
            if (n == 0) return error.ChannelClosed;
            try file.writePositionalAll(io, buf[0..n], off);
            off += n;
            progress.add(n);
        }
    }
    try cwd.rename(part, cwd, target, io);
    ok = true;
}

test "scp's headers" {
    const h = try parseHeader("0644 1234 my file.txt");
    try std.testing.expectEqual(1234, h.size);
    try std.testing.expectEqualStrings("my file.txt", h.name);
    try std.testing.expectError(error.ScpProtocol, parseHeader("0644 12"));
    try std.testing.expectError(error.ScpProtocol, parseHeader("x 12 a"));
}
