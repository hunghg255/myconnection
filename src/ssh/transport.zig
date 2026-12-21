//! SSH's binary packets over a TCP stream, or another connection's channel
//! for a jump host (RFC 4253 section 6). One task
//! reads the socket and another writes it; senders only seal packets into a
//! queue, so no lock is ever held across the network: a peer that stopped
//! answering can't stall anyone but those two tasks, which can be cancelled.
//! While a key exchange runs, packets other than its own wait (`send`).
const std = @import("std");
const Io = std.Io;
const net = Io.net;
const cipher = @import("cipher.zig");

/// RFC 4253 asks for 35000 bytes at the least; ours and OpenSSH's channels
/// use far less, so anything this long is an attack or an error.
const max_packet = 256 << 10;
/// Senders wait while this much is queued for the socket.
const max_queued = 4 << 20;

pub const Error = error{ BadPacket, BadMac, ConnectionClosed, OutOfMemory };

pub const Transport = struct {
    gpa: std.mem.Allocator,
    io: Io,
    /// The TCP connection; none over a channel.
    stream: ?net.Stream,
    /// What packets are read from and written to.
    in: *Io.Reader = undefined,
    out_w: *Io.Writer = undefined,
    sock_rbuf: [32 << 10]u8 = undefined,
    sock_wbuf: [32 << 10]u8 = undefined,
    sock_reader: net.Stream.Reader = undefined,
    sock_writer: net.Stream.Writer = undefined,

    /// Guards everything about sending, `kex_active` and `dead`.
    send_lock: Io.Mutex = .init,
    /// Wakes senders: the queue has room, a key exchange ended, or it died.
    send_cond: Io.Condition = .init,
    /// Wakes the writing task.
    out_cond: Io.Condition = .init,
    send_state: cipher.State = .{},
    send_seq: u32 = 0,
    /// Sealed packets on their way to the socket.
    out: std.ArrayList(u8) = .empty,
    /// What the receiving task had to send during a key exchange, which it
    /// can't wait out, since it's the one to finish it: frames of a length
    /// (native u32) and a payload, sent as the exchange ends.
    deferred: std.ArrayList(u8) = .empty,
    /// Bytes since the last key exchange.
    sent_bytes: u64 = 0,
    kex_active: bool = false,
    dead: bool = false,

    // The receiving task's alone.
    recv_state: cipher.State = .{},
    recv_seq: u32 = 0,
    recv_buf: std.ArrayList(u8) = .empty,
    recv_bytes: std.atomic.Value(u64) = .init(0),

    /// Starts on `stream`, in place: the reader and writer point into `t`.
    pub fn init(t: *Transport, gpa: std.mem.Allocator, io: Io, stream: net.Stream) void {
        t.* = .{ .gpa = gpa, .io = io, .stream = stream };
        t.sock_reader = stream.reader(io, &t.sock_rbuf);
        t.sock_writer = stream.writer(io, &t.sock_wbuf);
        t.in = &t.sock_reader.interface;
        t.out_w = &t.sock_writer.interface;
    }

    /// Starts on a reader and a writer that outlive it, in place.
    pub fn initOver(t: *Transport, gpa: std.mem.Allocator, io: Io, in: *Io.Reader, out_w: *Io.Writer) void {
        t.* = .{ .gpa = gpa, .io = io, .stream = null, .in = in, .out_w = out_w };
    }

    pub fn deinit(t: *Transport) void {
        t.send_state.wipe();
        t.recv_state.wipe();
        t.out.deinit(t.gpa);
        t.deferred.deinit(t.gpa);
        t.recv_buf.deinit(t.gpa);
    }

    /// Marks the connection dead and wakes whoever waits to send.
    pub fn markDead(t: *Transport) void {
        t.send_lock.lockUncancelable(t.io);
        defer t.send_lock.unlock(t.io);
        t.dead = true;
        t.send_cond.broadcast(t.io);
        t.out_cond.broadcast(t.io);
    }

    /// The writing task: returns when the connection dies or the socket fails.
    pub fn writeLoop(t: *Transport) void {
        var chunk: std.ArrayList(u8) = .empty;
        defer chunk.deinit(t.gpa);
        const w = t.out_w;
        while (true) {
            t.send_lock.lockUncancelable(t.io);
            while (t.out.items.len == 0 and !t.dead) t.out_cond.waitUncancelable(t.io, &t.send_lock);
            if (t.dead and t.out.items.len == 0) {
                t.send_lock.unlock(t.io);
                return;
            }
            std.mem.swap(std.ArrayList(u8), &chunk, &t.out);
            t.send_cond.broadcast(t.io);
            t.send_lock.unlock(t.io);
            w.writeAll(chunk.items) catch return t.markDead();
            w.flush() catch return t.markDead();
            chunk.clearRetainingCapacity();
        }
    }

    /// Queues a line of the version exchange, in the clear.
    pub fn queueVersion(t: *Transport, line: []const u8) Error!void {
        t.send_lock.lockUncancelable(t.io);
        defer t.send_lock.unlock(t.io);
        try t.out.appendSlice(t.gpa, line);
        t.out_cond.signal(t.io);
    }

    /// The server's version line, without its line ending. Servers may send
    /// other lines first (RFC 4253 section 4.2). In `out`.
    pub fn readVersion(t: *Transport, out: []u8) ![]const u8 {
        const r = t.in;
        var lines: usize = 0;
        while (lines < 1024) : (lines += 1) {
            var n: usize = 0;
            while (true) {
                const b = r.takeByte() catch return error.ConnectionClosed;
                if (b == '\n') break;
                if (n == out.len) return error.BadVersion;
                out[n] = b;
                n += 1;
            }
            const line = std.mem.trimEnd(u8, out[0..n], "\r");
            if (std.mem.startsWith(u8, line, "SSH-2.0-") or std.mem.startsWith(u8, line, "SSH-1.99-")) return line;
            if (std.mem.startsWith(u8, line, "SSH-")) return error.BadVersion;
        }
        return error.BadVersion;
    }

    /// The next packet's payload, valid until the next call.
    pub fn recv(t: *Transport) Error![]const u8 {
        const s = &t.recv_state;
        const first = s.firstRead();
        const tag = s.tagLen();
        try t.recv_buf.ensureTotalCapacity(t.gpa, 64 << 10);
        t.recv_buf.items.len = first;
        try t.readAll(t.recv_buf.items);
        const len = s.openLength(t.recv_seq, t.recv_buf.items);
        // Nothing here is authenticated yet: it only bounds what is read.
        if (len < 5 or len > max_packet or len + 4 < first) return error.BadPacket;
        const block = s.blockSize();
        const counted: usize = if (s.lengthIsAad()) len else len + 4;
        if (counted % block != 0) return error.BadPacket;
        const total = 4 + @as(usize, len);
        try t.recv_buf.ensureTotalCapacity(t.gpa, total + tag);
        t.recv_buf.items.len = total + tag;
        try t.readAll(t.recv_buf.items[first..]);
        try s.open(t.recv_seq, t.recv_buf.items[0..total], t.recv_buf.items[total..]);
        t.recv_seq +%= 1;
        _ = t.recv_bytes.fetchAdd(total + tag, .monotonic);
        const pad = t.recv_buf.items[4];
        if (pad < 4 or @as(usize, pad) + 1 >= len) return error.BadPacket;
        return t.recv_buf.items[5 .. total - pad];
    }

    fn readAll(t: *Transport, out: []u8) Error!void {
        t.in.readSliceAll(out) catch return error.ConnectionClosed;
    }

    /// Sends a packet of the key exchange (or the transport's own, like
    /// DISCONNECT): these don't wait for it to end.
    pub fn sendKex(t: *Transport, payload: []const u8) Error!void {
        t.send_lock.lockUncancelable(t.io);
        defer t.send_lock.unlock(t.io);
        try t.writePacket(payload);
    }

    /// Sends a packet, once any key exchange running has finished and the
    /// queue has room.
    pub fn send(t: *Transport, payload: []const u8) Error!void {
        t.send_lock.lockUncancelable(t.io);
        defer t.send_lock.unlock(t.io);
        while ((t.kex_active or t.out.items.len > max_queued) and !t.dead) t.send_cond.waitUncancelable(t.io, &t.send_lock);
        try t.writePacket(payload);
    }

    /// Sends a packet from the receiving task, which must never wait: for a
    /// key exchange, the packet follows it instead.
    pub fn sendOrDefer(t: *Transport, payload: []const u8) Error!void {
        t.send_lock.lockUncancelable(t.io);
        defer t.send_lock.unlock(t.io);
        if (!t.kex_active) return t.writePacket(payload);
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(payload.len), .native);
        try t.deferred.appendSlice(t.gpa, &len);
        try t.deferred.appendSlice(t.gpa, payload);
    }

    /// Ends a key exchange: what waited goes out, the deferred packets first
    /// since the receiving task answered them in order.
    pub fn finishKex(t: *Transport) Error!void {
        t.send_lock.lockUncancelable(t.io);
        defer t.send_lock.unlock(t.io);
        t.sent_bytes = 0;
        t.kex_active = false;
        defer t.send_cond.broadcast(t.io);
        var at: usize = 0;
        while (at < t.deferred.items.len) {
            const len = std.mem.readInt(u32, t.deferred.items[at..][0..4], .native);
            try t.writePacket(t.deferred.items[at + 4 ..][0..len]);
            at += 4 + len;
        }
        t.deferred.clearRetainingCapacity();
    }

    /// Seals a packet into the queue; `send_lock` is held.
    pub fn writePacket(t: *Transport, payload: []const u8) Error!void {
        if (t.dead) return error.ConnectionClosed;
        const s = &t.send_state;
        const pad = cipher.padding(s, payload.len);
        const total = 4 + 1 + payload.len + pad;
        const tag = s.tagLen();
        const start = t.out.items.len;
        try t.out.resize(t.gpa, start + total + tag);
        const b = t.out.items[start..];
        std.mem.writeInt(u32, b[0..4], @intCast(total - 4), .big);
        b[4] = pad;
        @memcpy(b[5..][0..payload.len], payload);
        t.io.random(b[5 + payload.len .. total]);
        s.seal(t.send_seq, b[0..total], b[total..][0..tag]);
        t.send_seq +%= 1;
        t.sent_bytes += b.len;
        t.out_cond.signal(t.io);
    }

    /// New keys for what we send, from the next packet on; `send_lock` held.
    /// Under strict key exchange the sequence restarts.
    pub fn switchSend(t: *Transport, state: cipher.State, strict: bool) void {
        t.send_state.wipe();
        t.send_state = state;
        if (strict) t.send_seq = 0;
    }

    /// New keys for what we receive. The receiving task's.
    pub fn switchRecv(t: *Transport, state: cipher.State, strict: bool) void {
        t.recv_state.wipe();
        t.recv_state = state;
        if (strict) t.recv_seq = 0;
    }
};
