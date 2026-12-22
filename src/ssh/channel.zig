//! Session channels (RFC 4254): what a shell, a command or SFTP runs in, each
//! a stream both ways with flow control. A channel belongs to one thread at a
//! time, bar `windowChange` and `interrupt`; the connection's reader thread
//! fills it under the connection's lock.
const std = @import("std");
const wire = @import("wire.zig");
const conn_mod = @import("conn.zig");
const Conn = conn_mod.Conn;
const msg = conn_mod.msg;

/// How much the server may send ahead of what is read.
const local_window: u32 = 2 << 20;
const local_max_packet: u32 = 32 << 10;
/// What is kept of the error stream: enough to report a failure.
const max_stderr = 16 << 10;

pub const Error = error{ ChannelOpenFailed, RequestFailed, ChannelClosed };

pub const Channel = struct {
    conn: *Conn,
    local_id: u32,
    remote_id: u32 = 0,
    remote_window: u64 = 0,
    remote_max_packet: u32 = 0,
    state: enum { opening, open, failed } = .opening,
    /// What arrived and wasn't read yet.
    inbound: std.ArrayList(u8) = .empty,
    inbound_pos: usize = 0,
    /// What was read and wasn't yet given back to the server's window.
    unacked: u32 = 0,
    stderr: std.ArrayList(u8) = .empty,
    remote_eof: bool = false,
    remote_closed: bool = false,
    close_sent: bool = false,
    /// A reply to the request in flight.
    reply: ?bool = null,
    exit_status: ?u32 = null,
    /// `interrupt` was called: `read` returns 0 and `write` fails, at once.
    interrupted: bool = false,

    /// Asks for a pseudo-terminal.
    pub fn requestPty(ch: *Channel, term: []const u8, cols: u32, rows: u32, width: u32, height: u32) !void {
        const c = ch.conn;
        var w = wire.Writer.init(c.gpa);
        defer w.deinit();
        try ch.requestHeader(&w, "pty-req", true);
        try w.string(term);
        try w.int(u32, cols);
        try w.int(u32, rows);
        try w.int(u32, width);
        try w.int(u32, height);
        // Terminal modes: UTF-8 input, and the end of the list.
        try w.int(u32, 6);
        try w.raw(&.{42});
        try w.raw(&.{ 0, 0, 0, 1 });
        try w.raw(&.{0});
        try ch.sendRequest(w.bytes());
    }

    pub fn requestShell(ch: *Channel) !void {
        var w = wire.Writer.init(ch.conn.gpa);
        defer w.deinit();
        try ch.requestHeader(&w, "shell", true);
        try ch.sendRequest(w.bytes());
    }

    pub fn exec(ch: *Channel, command: []const u8) !void {
        var w = wire.Writer.init(ch.conn.gpa);
        defer w.deinit();
        try ch.requestHeader(&w, "exec", true);
        try w.string(command);
        try ch.sendRequest(w.bytes());
    }

    pub fn subsystem(ch: *Channel, name: []const u8) !void {
        var w = wire.Writer.init(ch.conn.gpa);
        defer w.deinit();
        try ch.requestHeader(&w, "subsystem", true);
        try w.string(name);
        try ch.sendRequest(w.bytes());
    }

    /// Tells the server the terminal's new size. Needs no answer.
    pub fn windowChange(ch: *Channel, cols: u32, rows: u32, width: u32, height: u32) !void {
        var w = wire.Writer.init(ch.conn.gpa);
        defer w.deinit();
        try ch.requestHeader(&w, "window-change", false);
        try w.int(u32, cols);
        try w.int(u32, rows);
        try w.int(u32, width);
        try w.int(u32, height);
        try ch.conn.t.send(w.bytes());
    }

    fn requestHeader(ch: *Channel, w: *wire.Writer, name: []const u8, want_reply: bool) !void {
        try w.byte(msg.channel_request);
        try w.int(u32, ch.remote_id);
        try w.string(name);
        try w.boolean(want_reply);
    }

    fn sendRequest(ch: *Channel, payload: []const u8) !void {
        const c = ch.conn;
        c.state_lock.lockUncancelable(c.io);
        ch.reply = null;
        c.state_lock.unlock(c.io);
        try c.t.send(payload);
        c.state_lock.lockUncancelable(c.io);
        defer c.state_lock.unlock(c.io);
        while (ch.reply == null and c.failure == null and !ch.remote_closed) c.state_cond.waitUncancelable(c.io, &c.state_lock);
        if (ch.reply) |ok| {
            if (ok) return;
            return error.RequestFailed;
        }
        return error.ChannelClosed;
    }

    /// Sends all of `data`, as the server's window allows.
    pub fn write(ch: *Channel, data: []const u8) !void {
        const c = ch.conn;
        var rest = data;
        var buf: [9 + (32 << 10)]u8 = undefined;
        while (rest.len > 0) {
            c.state_lock.lockUncancelable(c.io);
            while (ch.remote_window == 0 and c.failure == null and !ch.remote_closed and !ch.interrupted) c.state_cond.waitUncancelable(c.io, &c.state_lock);
            if (c.failure != null or ch.remote_closed or ch.interrupted) {
                c.state_lock.unlock(c.io);
                return error.ChannelClosed;
            }
            const n: usize = @min(rest.len, @min(ch.remote_window, @min(ch.remote_max_packet, 32 << 10)));
            ch.remote_window -= n;
            c.state_lock.unlock(c.io);
            buf[0] = msg.channel_data;
            std.mem.writeInt(u32, buf[1..5], ch.remote_id, .big);
            std.mem.writeInt(u32, buf[5..9], @intCast(n), .big);
            @memcpy(buf[9..][0..n], rest[0..n]);
            try c.t.send(buf[0 .. 9 + n]);
            c.maybeRekey();
            rest = rest[n..];
        }
    }

    /// Reads what arrived, waiting for something: 0 at the end of the stream.
    pub fn read(ch: *Channel, out: []u8) !usize {
        const c = ch.conn;
        c.state_lock.lockUncancelable(c.io);
        while (ch.inbound.items.len == ch.inbound_pos and !ch.remote_eof and !ch.remote_closed and c.failure == null and !ch.interrupted) {
            c.state_cond.waitUncancelable(c.io, &c.state_lock);
        }
        // Even with more to read: a program that keeps printing never runs out.
        if (ch.interrupted) {
            c.state_lock.unlock(c.io);
            return 0;
        }
        const have = ch.inbound.items.len - ch.inbound_pos;
        const n = @min(have, out.len);
        @memcpy(out[0..n], ch.inbound.items[ch.inbound_pos..][0..n]);
        ch.inbound_pos += n;
        if (ch.inbound_pos == ch.inbound.items.len) {
            ch.inbound.clearRetainingCapacity();
            ch.inbound_pos = 0;
        }
        const failed = n == 0 and c.failure != null and !ch.remote_eof and !ch.remote_closed;
        var grant: u32 = 0;
        ch.unacked += @intCast(n);
        if (ch.unacked >= local_window / 2 and !ch.remote_closed) {
            grant = ch.unacked;
            ch.unacked = 0;
        }
        c.state_lock.unlock(c.io);
        if (failed) return error.ChannelClosed;
        if (grant > 0) try ch.sendWindowAdjust(grant);
        return n;
    }

    /// Reads exactly `out.len` bytes, or fails at the end of the stream.
    pub fn readAll(ch: *Channel, out: []u8) !void {
        var done: usize = 0;
        while (done < out.len) {
            const n = try ch.read(out[done..]);
            if (n == 0) return error.ChannelClosed;
            done += n;
        }
    }

    fn sendWindowAdjust(ch: *Channel, n: u32) !void {
        var b: [9]u8 = undefined;
        b[0] = msg.channel_window_adjust;
        std.mem.writeInt(u32, b[1..5], ch.remote_id, .big);
        std.mem.writeInt(u32, b[5..9], n, .big);
        try ch.conn.t.send(&b);
    }

    /// Says nothing more will be written.
    pub fn sendEof(ch: *Channel) !void {
        var b: [5]u8 = undefined;
        b[0] = msg.channel_eof;
        std.mem.writeInt(u32, b[1..5], ch.remote_id, .big);
        try ch.conn.t.send(&b);
    }

    /// Wakes a blocked `read` or `write`, from another thread, and ends both:
    /// what's left is to `close` the channel. The connection goes on.
    pub fn interrupt(ch: *Channel) void {
        const c = ch.conn;
        c.state_lock.lockUncancelable(c.io);
        ch.interrupted = true;
        c.state_cond.broadcast(c.io);
        c.state_lock.unlock(c.io);
    }

    /// What the program wrote to its error stream.
    pub fn stderrText(ch: *const Channel) []const u8 {
        return ch.stderr.items;
    }

    /// Waits for the program's exit status (null if the server sent none).
    pub fn waitExit(ch: *Channel) ?u32 {
        const c = ch.conn;
        c.state_lock.lockUncancelable(c.io);
        defer c.state_lock.unlock(c.io);
        while (ch.exit_status == null and !ch.remote_closed and c.failure == null) c.state_cond.waitUncancelable(c.io, &c.state_lock);
        return ch.exit_status;
    }

    /// Closes the channel and frees it.
    pub fn close(ch: *Channel) void {
        const c = ch.conn;
        c.state_lock.lockUncancelable(c.io);
        const send_it = !ch.close_sent and ch.state == .open and c.failure == null;
        ch.close_sent = true;
        c.state_lock.unlock(c.io);
        if (send_it) {
            var b: [5]u8 = undefined;
            b[0] = msg.channel_close;
            std.mem.writeInt(u32, b[1..5], ch.remote_id, .big);
            c.t.send(&b) catch {};
        }
        c.state_lock.lockUncancelable(c.io);
        // The id may go back into use only once the server closed it too.
        while (ch.state == .open and !ch.remote_closed and c.failure == null) c.state_cond.waitUncancelable(c.io, &c.state_lock);
        for (c.channels.items, 0..) |x, i| if (x == ch) {
            _ = c.channels.swapRemove(i);
            break;
        };
        c.state_lock.unlock(c.io);
        ch.inbound.deinit(c.gpa);
        ch.stderr.deinit(c.gpa);
        c.gpa.destroy(ch);
    }
};

/// Opens a session channel.
pub fn open(c: *Conn) !*Channel {
    return openKind(c, "session", "");
}

/// Opens a channel to `host:port` as the server reaches it (RFC 4254 7.2):
/// what local and dynamic forwarding carry. `origin` is who asked, as the
/// server's logs show it.
pub fn openDirectTcpip(c: *Conn, host: []const u8, port: u16, origin_host: []const u8, origin_port: u16) !*Channel {
    var w = wire.Writer.init(c.gpa);
    defer w.deinit();
    try w.string(host);
    try w.int(u32, port);
    try w.string(origin_host);
    try w.int(u32, origin_port);
    return openKind(c, "direct-tcpip", w.bytes());
}

/// Takes a channel the server opened (a remote forward's connection): it is
/// open at once. On the reader thread, so it never waits.
pub fn accept(c: *Conn, sender: u32, window: u32, max_packet: u32) !*Channel {
    const ch = try c.gpa.create(Channel);
    c.state_lock.lockUncancelable(c.io);
    ch.* = .{ .conn = c, .local_id = c.next_channel, .remote_id = sender, .remote_window = window, .remote_max_packet = max_packet, .state = .open };
    c.next_channel +%= 1;
    c.channels.append(c.gpa, ch) catch |e| {
        c.state_lock.unlock(c.io);
        c.gpa.destroy(ch);
        return e;
    };
    c.state_lock.unlock(c.io);
    var b: [17]u8 = undefined;
    b[0] = msg.channel_open_confirmation;
    std.mem.writeInt(u32, b[1..5], sender, .big);
    std.mem.writeInt(u32, b[5..9], ch.local_id, .big);
    std.mem.writeInt(u32, b[9..13], local_window, .big);
    std.mem.writeInt(u32, b[13..17], local_max_packet, .big);
    try c.t.sendOrDefer(&b);
    return ch;
}

fn openKind(c: *Conn, kind: []const u8, extra: []const u8) !*Channel {
    const ch = try c.gpa.create(Channel);
    c.state_lock.lockUncancelable(c.io);
    if (c.failure != null) {
        c.state_lock.unlock(c.io);
        c.gpa.destroy(ch);
        return error.ChannelClosed;
    }
    ch.* = .{ .conn = c, .local_id = c.next_channel };
    c.next_channel +%= 1;
    c.channels.append(c.gpa, ch) catch |e| {
        c.state_lock.unlock(c.io);
        c.gpa.destroy(ch);
        return e;
    };
    c.state_lock.unlock(c.io);
    errdefer ch.close();

    var w = wire.Writer.init(c.gpa);
    defer w.deinit();
    try w.byte(msg.channel_open);
    try w.string(kind);
    try w.int(u32, ch.local_id);
    try w.int(u32, local_window);
    try w.int(u32, local_max_packet);
    try w.raw(extra);
    try c.t.send(w.bytes());

    c.state_lock.lockUncancelable(c.io);
    defer c.state_lock.unlock(c.io);
    while (ch.state == .opening and c.failure == null) c.state_cond.waitUncancelable(c.io, &c.state_lock);
    if (ch.state != .open) return error.ChannelOpenFailed;
    return ch;
}

fn find(c: *Conn, id: u32) ?*Channel {
    for (c.channels.items) |ch| if (ch.local_id == id) return ch;
    return null;
}

/// A channel's packet, on the reader thread.
pub fn dispatch(c: *Conn, p: []const u8) !void {
    var r: wire.Reader = .{ .buf = p[1..] };
    const id = try r.int(u32);
    var reply_close: ?u32 = null;
    var reply_failure: ?u32 = null;
    var grant: ?[2]u32 = null;
    {
        c.state_lock.lockUncancelable(c.io);
        defer c.state_lock.unlock(c.io);
        // A channel that's gone: the owner closed it and left. Not an error.
        const ch = find(c, id) orelse return;
        defer c.state_cond.broadcast(c.io);
        switch (p[0]) {
            msg.channel_open_confirmation => {
                ch.remote_id = try r.int(u32);
                ch.remote_window = try r.int(u32);
                ch.remote_max_packet = try r.int(u32);
                ch.state = .open;
            },
            msg.channel_open_failure => ch.state = .failed,
            msg.channel_window_adjust => {
                const n = try r.int(u32);
                ch.remote_window = @min(ch.remote_window + n, std.math.maxInt(u32));
            },
            msg.channel_data => {
                const data = try r.string();
                try ch.inbound.appendSlice(c.gpa, data);
            },
            msg.channel_extended_data => {
                _ = try r.int(u32);
                const data = try r.string();
                const room = max_stderr -| ch.stderr.items.len;
                try ch.stderr.appendSlice(c.gpa, data[0..@min(room, data.len)]);
                // Nothing reads this stream: its window goes back at once.
                grant = .{ ch.remote_id, @intCast(data.len) };
            },
            msg.channel_eof => ch.remote_eof = true,
            msg.channel_close => {
                ch.remote_closed = true;
                if (!ch.close_sent and ch.state == .open) {
                    ch.close_sent = true;
                    reply_close = ch.remote_id;
                }
            },
            msg.channel_request => {
                const name = try r.string();
                const want = try r.boolean();
                if (std.mem.eql(u8, name, "exit-status")) ch.exit_status = try r.int(u32);
                if (want) reply_failure = ch.remote_id;
            },
            msg.channel_success => ch.reply = true,
            msg.channel_failure => ch.reply = false,
            else => {},
        }
    }
    // This is the reader thread: what it sends mustn't wait for a key exchange.
    if (reply_close) |remote| try sendBare(c, msg.channel_close, remote);
    if (reply_failure) |remote| try sendBare(c, msg.channel_failure, remote);
    if (grant) |g| {
        var b: [9]u8 = undefined;
        b[0] = msg.channel_window_adjust;
        std.mem.writeInt(u32, b[1..5], g[0], .big);
        std.mem.writeInt(u32, b[5..9], g[1], .big);
        try c.t.sendOrDefer(&b);
    }
}

fn sendBare(c: *Conn, kind: u8, remote: u32) !void {
    var b: [5]u8 = undefined;
    b[0] = kind;
    std.mem.writeInt(u32, b[1..5], remote, .big);
    try c.t.sendOrDefer(&b);
}
