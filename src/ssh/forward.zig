//! Remote port forwarding (RFC 4254 section 7.1): the server listens on a
//! port and opens a `forwarded-tcpip` channel to us for each connection to
//! it. Also the bookkeeping of global requests, whose replies come in the
//! order they were asked, keepalives included.
const std = @import("std");
const wire = @import("wire.zig");
const conn_mod = @import("conn.zig");
const channel = @import("channel.zig");
const Conn = conn_mod.Conn;
const Channel = channel.Channel;
const msg = conn_mod.msg;

/// The answer to a global request, filled in on the reader thread.
pub const Reply = struct {
    done: bool = false,
    ok: bool = false,
    /// What the reply carried after its type: a port chosen by the server.
    port: u32 = 0,
};

/// A connection to a remote forward, waiting for `acceptRemote`.
pub const Incoming = struct { ch: *Channel, port: u16 };

/// What the connection keeps for forwarding, under its `state_lock`.
pub const State = struct {
    /// Serializes asking, so that replies match the order of `waiters`.
    ask_lock: std.Io.Mutex = .init,
    /// One per global request in flight that wants a reply: null for one
    /// nobody waits on (a keepalive).
    waiters: std.ArrayList(?*Reply) = .empty,
    /// The ports the server listens on for us.
    ports: std.ArrayList(u16) = .empty,
    incoming: std.ArrayList(Incoming) = .empty,

    pub fn deinit(s: *State, gpa: std.mem.Allocator) void {
        s.waiters.deinit(gpa);
        s.ports.deinit(gpa);
        s.incoming.deinit(gpa);
    }
};

/// Sends a global request (its payload starts at the type), with a place for
/// its reply when it wants one.
pub fn ask(c: *Conn, payload: []const u8, reply: ?*Reply, wants_reply: bool) !void {
    const f = &c.fwd;
    f.ask_lock.lockUncancelable(c.io);
    defer f.ask_lock.unlock(c.io);
    if (wants_reply) {
        c.state_lock.lockUncancelable(c.io);
        f.waiters.append(c.gpa, reply) catch |e| {
            c.state_lock.unlock(c.io);
            return e;
        };
        c.state_lock.unlock(c.io);
    }
    c.t.send(payload) catch |e| {
        // Never sent: nothing will answer it.
        if (wants_reply) {
            c.state_lock.lockUncancelable(c.io);
            _ = f.waiters.pop();
            c.state_lock.unlock(c.io);
        }
        return e;
    };
}

/// A REQUEST_SUCCESS or REQUEST_FAILURE, on the reader thread.
pub fn onReply(c: *Conn, p: []const u8) void {
    c.state_lock.lockUncancelable(c.io);
    defer c.state_lock.unlock(c.io);
    const f = &c.fwd;
    if (f.waiters.items.len == 0) return;
    const r = f.waiters.orderedRemove(0) orelse return;
    r.ok = p[0] == msg.request_success;
    if (r.ok and p.len >= 5) r.port = std.mem.readInt(u32, p[1..5], .big);
    r.done = true;
    c.state_cond.broadcast(c.io);
}

/// Asks the server to listen on `bind:port` for us; port 0 lets it choose.
/// The port it listens on. Blocks on the network.
pub fn listen(c: *Conn, bind: []const u8, port: u16) !u16 {
    var w = wire.Writer.init(c.gpa);
    defer w.deinit();
    try w.byte(msg.global_request);
    try w.string("tcpip-forward");
    try w.boolean(true);
    try w.string(bind);
    try w.int(u32, port);
    var reply: Reply = .{};
    // Registered first: a connection may arrive as soon as the server agrees.
    c.state_lock.lockUncancelable(c.io);
    c.fwd.ports.append(c.gpa, port) catch |e| {
        c.state_lock.unlock(c.io);
        return e;
    };
    c.state_lock.unlock(c.io);
    errdefer removePort(c, port);
    try ask(c, w.bytes(), &reply, true);
    c.state_lock.lockUncancelable(c.io);
    defer c.state_lock.unlock(c.io);
    while (!reply.done and c.failure == null) c.state_cond.waitUncancelable(c.io, &c.state_lock);
    if (!reply.done) return error.ChannelClosed;
    if (!reply.ok) return error.ForwardRefused;
    if (port != 0) return port;
    const chosen: u16 = @intCast(@min(reply.port, std.math.maxInt(u16)));
    for (c.fwd.ports.items) |*x| if (x.* == 0) {
        x.* = chosen;
        break;
    };
    return chosen;
}

fn removePort(c: *Conn, port: u16) void {
    c.state_lock.lockUncancelable(c.io);
    defer c.state_lock.unlock(c.io);
    for (c.fwd.ports.items, 0..) |x, i| if (x == port) {
        _ = c.fwd.ports.swapRemove(i);
        break;
    };
    c.state_cond.broadcast(c.io);
}

/// Stops the server's listening on `port`: `acceptRemote` on it returns null,
/// and connections not taken yet are closed.
pub fn unlisten(c: *Conn, bind: []const u8, port: u16) void {
    removePort(c, port);
    var left: std.ArrayList(*Channel) = .empty;
    defer left.deinit(c.gpa);
    c.state_lock.lockUncancelable(c.io);
    var i: usize = 0;
    while (i < c.fwd.incoming.items.len) {
        const in = c.fwd.incoming.items[i];
        if (in.port == port) {
            left.append(c.gpa, in.ch) catch {};
            _ = c.fwd.incoming.orderedRemove(i);
        } else i += 1;
    }
    const alive = c.failure == null;
    c.state_lock.unlock(c.io);
    for (left.items) |ch| ch.close();
    if (!alive) return;
    var w = wire.Writer.init(c.gpa);
    defer w.deinit();
    w.byte(msg.global_request) catch return;
    w.string("cancel-tcpip-forward") catch return;
    w.boolean(false) catch return;
    w.string(bind) catch return;
    w.int(u32, port) catch return;
    ask(c, w.bytes(), null, false) catch {};
}

/// The next connection to the remote forward on `port`, waiting for one; null
/// once it's stopped or the connection ended.
pub fn acceptRemote(c: *Conn, port: u16) ?*Channel {
    c.state_lock.lockUncancelable(c.io);
    defer c.state_lock.unlock(c.io);
    while (c.failure == null) {
        if (std.mem.indexOfScalar(u16, c.fwd.ports.items, port) == null) return null;
        for (c.fwd.incoming.items, 0..) |in, i| if (in.port == port) {
            _ = c.fwd.incoming.orderedRemove(i);
            return in.ch;
        };
        c.state_cond.waitUncancelable(c.io, &c.state_lock);
    }
    return null;
}

/// A CHANNEL_OPEN from the server, on the reader thread: a connection to one
/// of our remote forwards is taken; anything else is refused.
pub fn onChannelOpen(c: *Conn, p: []const u8) !void {
    var r: wire.Reader = .{ .buf = p[1..] };
    const kind = try r.string();
    const sender = try r.int(u32);
    const window = try r.int(u32);
    const max_packet = try r.int(u32);
    if (std.mem.eql(u8, kind, "forwarded-tcpip")) {
        _ = try r.string(); // the address it was connected to
        const port32 = try r.int(u32);
        const port: u16 = @intCast(@min(port32, std.math.maxInt(u16)));
        c.state_lock.lockUncancelable(c.io);
        const ours = std.mem.indexOfScalar(u16, c.fwd.ports.items, port) != null;
        c.state_lock.unlock(c.io);
        if (ours) {
            const ch = try channel.accept(c, sender, window, max_packet);
            c.state_lock.lockUncancelable(c.io);
            defer c.state_lock.unlock(c.io);
            try c.fwd.incoming.append(c.gpa, .{ .ch = ch, .port = port });
            c.state_cond.broadcast(c.io);
            return;
        }
    }
    var w = wire.Writer.init(c.gpa);
    defer w.deinit();
    try w.byte(msg.channel_open_failure);
    try w.int(u32, sender);
    try w.int(u32, 1); // administratively prohibited
    try w.string("");
    try w.string("");
    try c.t.sendOrDefer(w.bytes());
}
