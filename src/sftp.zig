//! An SFTP v3 client (draft-ietf-secsh-filexfer-02, what OpenSSH speaks) over
//! an SSH channel. Transfers keep many requests in flight, so a distant server
//! isn't slowed to one chunk per round trip.
const std = @import("std");
const ssh = @import("ssh");
const wire = @import("ssh").wire;
const types = @import("remote_types.zig");
const Entry = types.Entry;
const Progress = types.Progress;
const Io = std.Io;

const fxp = struct {
    const init = 1;
    const version = 2;
    const open = 3;
    const close = 4;
    const read = 5;
    const write = 6;
    const lstat = 7;
    const opendir = 11;
    const readdir = 12;
    const remove = 13;
    const mkdir = 14;
    const rmdir = 15;
    const realpath = 16;
    const stat = 17;
    const rename = 18;
    const status = 101;
    const handle = 102;
    const data = 103;
    const name = 104;
    const attrs = 105;
};

const fx_ok = 0;
const fx_eof = 1;
const fx_no_such_file = 2;
const fx_permission_denied = 3;

const open_read = 1;
const open_write = 2;
const open_creat = 8;
const open_trunc = 16;

const attr_size = 1;
const attr_uidgid = 2;
const attr_permissions = 4;
const attr_acmodtime = 8;
const attr_extended = 0x80000000;

const s_ifmt = 0o170000;
const s_ifdir = 0o040000;
const s_iflnk = 0o120000;

/// Each read and write, as OpenSSH's own client sends them.
const chunk = 32 << 10;
/// Requests in flight. With 32 KB each, 1.5 MB: under the channel's window.
const in_flight = 48;
const max_packet = 4 << 20;

pub const Error = error{
    NoSuchFile,
    ServerDenied,
    SftpFailure,
    SftpProtocol,
    Cancelled,
};

pub const Sftp = struct {
    gpa: std.mem.Allocator,
    io: Io,
    ch: *ssh.Channel,
    next_id: u32 = 1,
    buf: std.ArrayList(u8) = .empty,
    /// The server's words for the last failure.
    last_error: [160]u8 = undefined,
    last_error_len: usize = 0,

    /// Opens a channel on `conn` and starts SFTP in it.
    pub fn open(gpa: std.mem.Allocator, io: Io, conn: *ssh.Conn) !*Sftp {
        const ch = try conn.openSession();
        errdefer ch.close();
        try ch.subsystem("sftp");
        const s = try gpa.create(Sftp);
        errdefer gpa.destroy(s);
        s.* = .{ .gpa = gpa, .io = io, .ch = ch };
        errdefer s.buf.deinit(gpa);
        var w = wire.Writer.init(gpa);
        defer w.deinit();
        try w.byte(fxp.init);
        try w.int(u32, 3);
        try s.sendPacket(w.bytes());
        const r = try s.readPacket();
        if (r.kind != fxp.version) return error.SftpProtocol;
        return s;
    }

    pub fn deinit(s: *Sftp) void {
        s.ch.close();
        s.buf.deinit(s.gpa);
        s.gpa.destroy(s);
    }

    pub fn errorText(s: *const Sftp) []const u8 {
        return s.last_error[0..s.last_error_len];
    }

    fn sendPacket(s: *Sftp, payload: []const u8) !void {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(payload.len), .big);
        // In one write when it's small: a packet of its own on the wire.
        if (payload.len < 1024) {
            var b: [1028]u8 = undefined;
            @memcpy(b[0..4], &len);
            @memcpy(b[4..][0..payload.len], payload);
            return s.ch.write(b[0 .. 4 + payload.len]);
        }
        try s.ch.write(&len);
        try s.ch.write(payload);
    }

    const Packet = struct { kind: u8, body: wire.Reader };

    /// The next packet, valid until the next call.
    fn readPacket(s: *Sftp) !Packet {
        var len_b: [4]u8 = undefined;
        try s.ch.readAll(&len_b);
        const len = std.mem.readInt(u32, &len_b, .big);
        if (len == 0 or len > max_packet) return error.SftpProtocol;
        try s.buf.resize(s.gpa, len);
        try s.ch.readAll(s.buf.items);
        return .{ .kind = s.buf.items[0], .body = .{ .buf = s.buf.items[1..] } };
    }

    fn newId(s: *Sftp) u32 {
        defer s.next_id +%= 1;
        return s.next_id;
    }

    fn header(s: *Sftp, w: *wire.Writer, kind: u8) !u32 {
        const id = s.newId();
        try w.byte(kind);
        try w.int(u32, id);
        return id;
    }

    /// The reply to the request `id`; requests here run one at a time.
    fn reply(s: *Sftp, id: u32) !Packet {
        var p = try s.readPacket();
        const got = try p.body.int(u32);
        if (got != id) return error.SftpProtocol;
        return p;
    }

    /// Turns a STATUS into an error. EOF is an error here: callers that
    /// expect it look at the code themselves.
    fn statusError(s: *Sftp, p: *Packet) anyerror {
        const code = p.body.int(u32) catch return error.SftpProtocol;
        const text = p.body.string() catch "";
        const n = @min(text.len, s.last_error.len);
        @memcpy(s.last_error[0..n], text[0..n]);
        s.last_error_len = n;
        return switch (code) {
            fx_no_such_file => error.NoSuchFile,
            fx_permission_denied => error.ServerDenied,
            else => error.SftpFailure,
        };
    }

    fn expectOk(s: *Sftp, id: u32) !void {
        var p = try s.reply(id);
        if (p.kind != fxp.status) return error.SftpProtocol;
        const save = p.body.pos;
        if (try p.body.int(u32) == fx_ok) return;
        p.body.pos = save;
        return s.statusError(&p);
    }

    fn simple(s: *Sftp, kind: u8, path: []const u8) !void {
        var w = wire.Writer.init(s.gpa);
        defer w.deinit();
        const id = try s.header(&w, kind);
        try w.string(path);
        try s.sendPacket(w.bytes());
        try s.expectOk(id);
    }

    pub fn remove(s: *Sftp, path: []const u8) !void {
        return s.simple(fxp.remove, path);
    }

    pub fn rmdir(s: *Sftp, path: []const u8) !void {
        return s.simple(fxp.rmdir, path);
    }

    pub fn mkdir(s: *Sftp, path: []const u8) !void {
        var w = wire.Writer.init(s.gpa);
        defer w.deinit();
        const id = try s.header(&w, fxp.mkdir);
        try w.string(path);
        try w.int(u32, 0); // no attributes: the server's defaults and umask
        try s.sendPacket(w.bytes());
        try s.expectOk(id);
    }

    pub fn rename(s: *Sftp, from: []const u8, to: []const u8) !void {
        var w = wire.Writer.init(s.gpa);
        defer w.deinit();
        const id = try s.header(&w, fxp.rename);
        try w.string(from);
        try w.string(to);
        try s.sendPacket(w.bytes());
        try s.expectOk(id);
    }

    /// The canonical form of `path`, in `a`: "." is the home directory.
    pub fn realpath(s: *Sftp, a: std.mem.Allocator, path: []const u8) ![]u8 {
        var w = wire.Writer.init(s.gpa);
        defer w.deinit();
        const id = try s.header(&w, fxp.realpath);
        try w.string(path);
        try s.sendPacket(w.bytes());
        var p = try s.reply(id);
        if (p.kind == fxp.status) return s.statusError(&p);
        if (p.kind != fxp.name) return error.SftpProtocol;
        if (try p.body.int(u32) == 0) return error.SftpProtocol;
        return a.dupe(u8, try p.body.string());
    }

    /// What `path` is, following links.
    pub fn stat(s: *Sftp, path: []const u8) !Entry {
        var w = wire.Writer.init(s.gpa);
        defer w.deinit();
        const id = try s.header(&w, fxp.stat);
        try w.string(path);
        try s.sendPacket(w.bytes());
        var p = try s.reply(id);
        if (p.kind == fxp.status) return s.statusError(&p);
        if (p.kind != fxp.attrs) return error.SftpProtocol;
        var e: Entry = .{ .name = "" };
        try readAttrs(&p.body, &e);
        return e;
    }

    /// The entries of a directory, without "." and "..", in `a`. Links show
    /// as what they point to, with `is_link` set.
    pub fn list(s: *Sftp, a: std.mem.Allocator, path: []const u8) ![]Entry {
        const handle = try s.openHandle(fxp.opendir, path, null);
        defer s.gpa.free(handle);
        var out: std.ArrayList(Entry) = .empty;
        errdefer out.deinit(a);
        while (true) {
            var w = wire.Writer.init(s.gpa);
            defer w.deinit();
            const id = try s.header(&w, fxp.readdir);
            try w.string(handle);
            try s.sendPacket(w.bytes());
            var p = try s.reply(id);
            if (p.kind == fxp.status) {
                const save = p.body.pos;
                if (try p.body.int(u32) == fx_eof) break;
                p.body.pos = save;
                s.closeHandle(handle) catch {};
                return s.statusError(&p);
            }
            if (p.kind != fxp.name) return error.SftpProtocol;
            const count = try p.body.int(u32);
            for (0..count) |_| {
                const name = try p.body.string();
                _ = try p.body.string(); // the long form, as ls prints it
                var e: Entry = .{ .name = "" };
                try readAttrs(&p.body, &e);
                if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
                e.name = try a.dupe(u8, name);
                try out.append(a, e);
            }
        }
        try s.closeHandle(handle);
        // A link to a directory is opened like a directory.
        for (out.items) |*e| {
            if (!e.is_link) continue;
            const full = try types.join(s.gpa, path, e.name);
            defer s.gpa.free(full);
            const target = s.stat(full) catch continue; // a dangling link
            e.is_dir = target.is_dir;
            e.size = target.size;
        }
        return out.toOwnedSlice(a);
    }

    fn openHandle(s: *Sftp, kind: u8, path: []const u8, file: ?struct { flags: u32, perm: u32 }) ![]u8 {
        var w = wire.Writer.init(s.gpa);
        defer w.deinit();
        const id = try s.header(&w, kind);
        try w.string(path);
        if (file) |f| {
            try w.int(u32, f.flags);
            if (f.flags & open_creat != 0) {
                try w.int(u32, attr_permissions);
                try w.int(u32, f.perm);
            } else try w.int(u32, 0);
        }
        try s.sendPacket(w.bytes());
        var p = try s.reply(id);
        if (p.kind == fxp.status) return s.statusError(&p);
        if (p.kind != fxp.handle) return error.SftpProtocol;
        return s.gpa.dupe(u8, try p.body.string());
    }

    fn closeHandle(s: *Sftp, handle: []const u8) !void {
        var w = wire.Writer.init(s.gpa);
        defer w.deinit();
        const id = try s.header(&w, fxp.close);
        try w.string(handle);
        try s.sendPacket(w.bytes());
        try s.expectOk(id);
    }

    const Req = struct { id: u32, off: u64, len: u32 };

    /// Copies the remote file at `path` into `file`.
    pub fn download(s: *Sftp, path: []const u8, file: Io.File, progress: Progress) !void {
        const handle = try s.openHandle(fxp.open, path, .{ .flags = open_read, .perm = 0 });
        defer s.gpa.free(handle);
        var reqs: [in_flight + 8]Req = undefined;
        var count: usize = 0;
        var next: u64 = 0;
        var eof = false;
        errdefer s.drain(reqs[0..count], handle);
        while (true) {
            while (!eof and count < in_flight) {
                try progress.check();
                reqs[count] = try s.sendRead(handle, next, chunk);
                count += 1;
                next += chunk;
            }
            if (count == 0) break;
            var p = try s.readPacket();
            const id = try p.body.int(u32);
            const at = indexOf(reqs[0..count], id) orelse return error.SftpProtocol;
            const req = reqs[at];
            reqs[at] = reqs[count - 1];
            count -= 1;
            switch (p.kind) {
                fxp.status => {
                    const save = p.body.pos;
                    if (try p.body.int(u32) != fx_eof) {
                        p.body.pos = save;
                        return s.statusError(&p);
                    }
                    eof = true;
                },
                fxp.data => {
                    const data = try p.body.string();
                    if (data.len > req.len) return error.SftpProtocol;
                    try file.writePositionalAll(s.io, data, req.off);
                    progress.add(data.len);
                    if (data.len == 0) {
                        eof = true;
                    } else if (data.len < req.len) {
                        // A short read: the rest of this chunk, asked again.
                        reqs[count] = try s.sendRead(handle, req.off + data.len, req.len - @as(u32, @intCast(data.len)));
                        count += 1;
                    }
                },
                else => return error.SftpProtocol,
            }
        }
        try s.closeHandle(handle);
    }

    fn sendRead(s: *Sftp, handle: []const u8, off: u64, len: u32) !Req {
        var w = wire.Writer.init(s.gpa);
        defer w.deinit();
        const id = try s.header(&w, fxp.read);
        try w.string(handle);
        try w.int(u64, off);
        try w.int(u32, len);
        try s.sendPacket(w.bytes());
        return .{ .id = id, .off = off, .len = len };
    }

    /// After a failure or a cancel: the replies still on their way, so that
    /// this channel can go on being used, and the handle closed.
    fn drain(s: *Sftp, reqs: []const Req, handle: []const u8) void {
        for (reqs) |_| _ = s.readPacket() catch return;
        s.closeHandle(handle) catch {};
    }

    /// Copies `file` to the remote `path`, replacing what's there; a new file
    /// gets `perm`, one that exists keeps its permissions.
    pub fn upload(s: *Sftp, file: Io.File, path: []const u8, perm: u32, progress: Progress) !void {
        const handle = try s.openHandle(fxp.open, path, .{ .flags = open_write | open_creat | open_trunc, .perm = perm });
        defer s.gpa.free(handle);
        var reqs: [in_flight]Req = undefined;
        var count: usize = 0;
        var off: u64 = 0;
        var eof = false;
        errdefer s.drain(reqs[0..count], handle);
        const buf = try s.gpa.alloc(u8, chunk);
        defer s.gpa.free(buf);
        while (true) {
            while (!eof and count < in_flight) {
                try progress.check();
                const n = try file.readPositional(s.io, &.{buf}, off);
                if (n == 0) {
                    eof = true;
                    break;
                }
                var w = wire.Writer.init(s.gpa);
                defer w.deinit();
                const id = try s.header(&w, fxp.write);
                try w.string(handle);
                try w.int(u64, off);
                try w.string(buf[0..n]);
                try s.sendPacket(w.bytes());
                reqs[count] = .{ .id = id, .off = off, .len = @intCast(n) };
                count += 1;
                off += n;
            }
            if (count == 0) break;
            var p = try s.readPacket();
            const id = try p.body.int(u32);
            const at = indexOf(reqs[0..count], id) orelse return error.SftpProtocol;
            const len = reqs[at].len;
            reqs[at] = reqs[count - 1];
            count -= 1;
            if (p.kind != fxp.status) return error.SftpProtocol;
            const save = p.body.pos;
            if (try p.body.int(u32) != fx_ok) {
                p.body.pos = save;
                return s.statusError(&p);
            }
            progress.add(len);
        }
        // A close can fail: the server's disk may fill only now.
        try s.closeHandle(handle);
    }
};

fn indexOf(reqs: []const Sftp.Req, id: u32) ?usize {
    for (reqs, 0..) |r, i| if (r.id == id) return i;
    return null;
}

fn readAttrs(r: *wire.Reader, e: *Entry) !void {
    const flags = try r.int(u32);
    if (flags & attr_size != 0) e.size = try r.int(u64);
    if (flags & attr_uidgid != 0) {
        _ = try r.int(u32);
        _ = try r.int(u32);
    }
    if (flags & attr_permissions != 0) {
        const mode = try r.int(u32);
        e.mode = mode & 0o7777;
        e.is_dir = mode & s_ifmt == s_ifdir;
        e.is_link = mode & s_ifmt == s_iflnk;
    }
    if (flags & attr_acmodtime != 0) {
        _ = try r.int(u32);
        e.mtime = try r.int(u32);
    }
    if (flags & attr_extended != 0) {
        const n = try r.int(u32);
        for (0..n) |_| {
            _ = try r.string();
            _ = try r.string();
        }
    }
}

test "attributes as a server sends them" {
    var w = wire.Writer.init(std.testing.allocator);
    defer w.deinit();
    try w.int(u32, attr_size | attr_uidgid | attr_permissions | attr_acmodtime | attr_extended);
    try w.int(u64, 1234);
    try w.int(u32, 1000);
    try w.int(u32, 1000);
    try w.int(u32, s_ifdir | 0o755);
    try w.int(u32, 111);
    try w.int(u32, 222);
    try w.int(u32, 1);
    try w.string("k");
    try w.string("v");
    var r: wire.Reader = .{ .buf = w.bytes() };
    var e: Entry = .{ .name = "" };
    try readAttrs(&r, &e);
    try std.testing.expectEqual(1234, e.size);
    try std.testing.expect(e.is_dir and !e.is_link);
    try std.testing.expectEqual(0o755, e.mode);
    try std.testing.expectEqual(222, e.mtime);
    try std.testing.expectEqual(0, r.rest().len);
}
