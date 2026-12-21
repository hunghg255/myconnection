//! A client of SSH agents (draft-miller-ssh-agent): the keys an agent holds,
//! and signatures from it, so that the private keys never reach this app.
//!
//! Where it looks: `SSH_AUTH_SOCK` (a Unix socket; on Windows also a named
//! pipe), and on Windows Pageant and the OpenSSH Authentication Agent
//! service's pipe as well. The keys of every agent found are offered, each
//! signed by its own agent. A connection is made per request.
const std = @import("std");
const builtin = @import("builtin");
const wire = @import("wire.zig");
const userkey = @import("userkey.zig");
const windows = if (builtin.os.tag == .windows) @import("agent_windows.zig") else struct {};
const Io = std.Io;

pub const Error = error{
    /// No agent answers here.
    AgentUnavailable,
    /// An agent answers but holds no key.
    AgentEmpty,
    /// The agent wouldn't sign: a key it was told to confirm, and the user
    /// said no, or a hardware key that wasn't touched.
    AgentRefused,
    BadAgentReply,
};

const request_identities = 11;
const identities_answer = 12;
const sign_request = 13;
const sign_response = 14;
const failure = 5;
const rsa_sha2_256 = 2;
const rsa_sha2_512 = 4;

/// What an agent's reply may be: Pageant's limit, and far beyond a key list.
pub const max_message = 256 << 10;

pub const Source = union(enum) {
    /// A Unix socket's path.
    socket: []const u8,
    /// A named pipe's path (`\\.\pipe\...`). Windows.
    pipe: []const u8,
    /// Pageant's window. Windows.
    pageant,
};

pub const Key = struct {
    agent: *Agent,
    source: usize,
    blob: []u8,
    comment: []u8,

    /// The signature algorithms to offer for it: its own name, or for RSA
    /// SHA-2's (SHA-1's `ssh-rsa` is never offered). Certificates and
    /// hardware keys go through as the agent knows them.
    pub fn algorithms(k: *const Key) []const []const u8 {
        return algorithmsOf(k.blob);
    }

    pub fn identity(k: *const Key) userkey.Identity {
        return .{ .blob = k.blob, .algorithms = k.algorithms(), .ctx = k, .sign_fn = signThunk };
    }

    fn signThunk(ctx: *const anyopaque, gpa: std.mem.Allocator, algorithm: []const u8, data: []const u8) anyerror![]u8 {
        const k: *const Key = @ptrCast(@alignCast(ctx));
        return k.agent.sign(gpa, k, algorithm, data);
    }
};

pub fn algorithmsOf(blob: []const u8) []const []const u8 {
    var r: wire.Reader = .{ .buf = blob };
    const kind = r.string() catch return &.{};
    const known = [_][]const u8{
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    };
    inline for (known) |name| {
        if (std.mem.eql(u8, kind, name)) return &.{name};
    }
    if (std.mem.eql(u8, kind, "ssh-rsa")) return &.{ "rsa-sha2-512", "rsa-sha2-256" };
    if (std.mem.eql(u8, kind, "ssh-rsa-cert-v01@openssh.com")) return &.{ "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com" };
    // DSA and what this doesn't know: not offered.
    return &.{};
}

pub const Agent = struct {
    gpa: std.mem.Allocator,
    io: Io,
    sources: std.ArrayList(Source) = .empty,
    keys: std.ArrayList(*Key) = .empty,
    /// Paths the sources point into.
    strings: std.ArrayList([]u8) = .empty,

    /// Finds the agents and lists their keys. `auth_sock` is
    /// `SSH_AUTH_SOCK`, if set.
    pub fn open(gpa: std.mem.Allocator, io: Io, auth_sock: ?[]const u8) !*Agent {
        const a = try gpa.create(Agent);
        a.* = .{ .gpa = gpa, .io = io };
        errdefer a.destroy();
        if (auth_sock) |p| if (p.len > 0) {
            const copy = try gpa.dupe(u8, p);
            a.strings.append(gpa, copy) catch |e| {
                gpa.free(copy);
                return e;
            };
            const is_pipe = builtin.os.tag == .windows and (std.mem.startsWith(u8, p, "\\\\.\\pipe\\") or std.mem.startsWith(u8, p, "//./pipe/"));
            try a.sources.append(gpa, if (is_pipe) .{ .pipe = copy } else .{ .socket = copy });
        };
        if (builtin.os.tag == .windows) {
            try a.sources.append(gpa, .pageant);
            try a.sources.append(gpa, .{ .pipe = windows.openssh_pipe });
        }

        var answered = false;
        for (a.sources.items, 0..) |_, i| {
            a.list(i) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => continue,
            };
            answered = true;
        }
        if (!answered) return error.AgentUnavailable;
        if (a.keys.items.len == 0) return error.AgentEmpty;
        return a;
    }

    pub fn destroy(a: *Agent) void {
        for (a.keys.items) |k| {
            a.gpa.free(k.blob);
            a.gpa.free(k.comment);
            a.gpa.destroy(k);
        }
        a.keys.deinit(a.gpa);
        for (a.strings.items) |s| a.gpa.free(s);
        a.strings.deinit(a.gpa);
        a.sources.deinit(a.gpa);
        a.gpa.destroy(a);
    }

    /// Its keys as the connection takes them, in `out`.
    pub fn identities(a: *Agent, out: *std.ArrayList(userkey.Identity)) !void {
        for (a.keys.items) |k| {
            if (k.algorithms().len == 0) continue;
            // The same key in two agents: offered once.
            var seen = false;
            for (out.items) |id| seen = seen or std.mem.eql(u8, id.blob, k.blob);
            if (!seen) try out.append(a.gpa, k.identity());
        }
    }

    fn list(a: *Agent, source: usize) !void {
        const reply = try a.request(source, &.{request_identities});
        defer a.gpa.free(reply);
        try parseIdentities(a, source, reply);
    }

    fn sign(a: *Agent, gpa: std.mem.Allocator, k: *const Key, algorithm: []const u8, data: []const u8) ![]u8 {
        var w = wire.Writer.init(a.gpa);
        defer w.deinit();
        try w.byte(sign_request);
        try w.string(k.blob);
        try w.string(data);
        const flags: u32 = if (std.mem.startsWith(u8, algorithm, "rsa-sha2-512")) rsa_sha2_512 else if (std.mem.startsWith(u8, algorithm, "rsa-sha2-256")) rsa_sha2_256 else 0;
        try w.int(u32, flags);
        const reply = a.request(k.source, w.bytes()) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return error.AgentRefused,
        };
        defer a.gpa.free(reply);
        if (reply.len == 0 or reply[0] != sign_response) return error.AgentRefused;
        var r: wire.Reader = .{ .buf = reply[1..] };
        const sig = r.string() catch return error.BadAgentReply;
        // An agent that signed with another algorithm than asked (an old
        // one, with SHA-1): the server would refuse it anyway.
        var s: wire.Reader = .{ .buf = sig };
        const used = s.string() catch return error.BadAgentReply;
        if (!std.mem.eql(u8, used, algorithm)) return error.AgentRefused;
        return gpa.dupe(u8, sig);
    }

    /// One request and its reply, without the length in front; in `a.gpa`.
    fn request(a: *Agent, source: usize, body: []const u8) ![]u8 {
        return switch (a.sources.items[source]) {
            .socket => |path| a.overSocket(path, body),
            .pipe => |path| if (builtin.os.tag == .windows) windows.overPipe(a.gpa, path, body) else error.AgentUnavailable,
            .pageant => if (builtin.os.tag == .windows) windows.overPageant(a.gpa, body) else error.AgentUnavailable,
        };
    }

    fn overSocket(a: *Agent, path: []const u8, body: []const u8) ![]u8 {
        if (!Io.net.has_unix_sockets) return error.AgentUnavailable;
        const addr = Io.net.UnixAddress.init(path) catch return error.AgentUnavailable;
        const stream = addr.connect(a.io) catch return error.AgentUnavailable;
        defer stream.close(a.io);
        var wbuf: [1024]u8 = undefined;
        var rbuf: [4096]u8 = undefined;
        var writer = stream.writer(a.io, &wbuf);
        var reader = stream.reader(a.io, &rbuf);
        try writer.interface.writeInt(u32, @intCast(body.len), .big);
        try writer.interface.writeAll(body);
        try writer.interface.flush();
        const n = try reader.interface.takeInt(u32, .big);
        if (n == 0 or n > max_message) return error.BadAgentReply;
        const out = try a.gpa.alloc(u8, n);
        errdefer a.gpa.free(out);
        try reader.interface.readSliceAll(out);
        return out;
    }
};

fn parseIdentities(a: *Agent, source: usize, reply: []const u8) !void {
    if (reply.len == 0) return error.BadAgentReply;
    if (reply[0] == failure) return error.AgentUnavailable;
    if (reply[0] != identities_answer) return error.BadAgentReply;
    var r: wire.Reader = .{ .buf = reply[1..] };
    const n = r.int(u32) catch return error.BadAgentReply;
    if (n > 1024) return error.BadAgentReply;
    for (0..n) |_| {
        const blob = r.string() catch return error.BadAgentReply;
        const comment = r.string() catch return error.BadAgentReply;
        const k = try a.gpa.create(Key);
        errdefer a.gpa.destroy(k);
        k.* = .{ .agent = a, .source = source, .blob = try a.gpa.dupe(u8, blob), .comment = undefined };
        errdefer a.gpa.free(k.blob);
        k.comment = try a.gpa.dupe(u8, comment);
        errdefer a.gpa.free(k.comment);
        try a.keys.append(a.gpa, k);
    }
}

test "a key list is read, and the algorithms follow each kind" {
    const gpa = std.testing.allocator;
    var a: Agent = .{ .gpa = gpa, .io = std.testing.io };
    defer {
        for (a.keys.items) |k| {
            gpa.free(k.blob);
            gpa.free(k.comment);
            gpa.destroy(k);
        }
        a.keys.deinit(gpa);
    }
    var w = wire.Writer.init(gpa);
    defer w.deinit();
    try w.byte(identities_answer);
    try w.int(u32, 3);
    var blob = wire.Writer.init(gpa);
    defer blob.deinit();
    try blob.string("ssh-rsa");
    try blob.string("e");
    try w.string(blob.bytes());
    try w.string("me@laptop");
    try w.string("\x00\x00\x00\x07ssh-dss");
    try w.string("old");
    try w.string("\x00\x00\x00\x1ask-ssh-ed25519@openssh.com");
    try w.string("yubikey");
    try parseIdentities(&a, 0, w.bytes());
    try std.testing.expectEqual(3, a.keys.items.len);
    try std.testing.expectEqualStrings("me@laptop", a.keys.items[0].comment);
    try std.testing.expectEqual(2, a.keys.items[0].algorithms().len);
    try std.testing.expectEqualStrings("rsa-sha2-512", a.keys.items[0].algorithms()[0]);
    try std.testing.expectEqual(0, a.keys.items[1].algorithms().len);
    try std.testing.expectEqualStrings("sk-ssh-ed25519@openssh.com", a.keys.items[2].algorithms()[0]);
    var ids: std.ArrayList(userkey.Identity) = .empty;
    defer ids.deinit(gpa);
    try a.identities(&ids);
    try std.testing.expectEqual(2, ids.items.len);
    try std.testing.expectError(error.AgentUnavailable, parseIdentities(&a, 0, &.{failure}));
}

test "no agent is an error, not a hang" {
    try std.testing.expectError(error.AgentUnavailable, Agent.open(std.testing.allocator, std.testing.io, "/nonexistent/agent.sock"));
}
