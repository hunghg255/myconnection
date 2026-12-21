//! One running port forward on an SSH connection.
//!
//! - local: listens on this computer; each connection goes through a
//!   `direct-tcpip` channel to where the server reaches.
//! - dynamic: the same, but each client says where (SOCKS5 or HTTP CONNECT).
//! - remote: the server listens; each of its connections comes to us as a
//!   channel, and goes on to where this computer reaches.
//!
//! The listener and every connection are tasks of one `Io.Group`. Stopping
//! wakes what waits on channels (which cancelation can't reach), then cancels
//! the group, on a thread of its own so the window never waits.
const std = @import("std");
const ssh = @import("ssh");
const store_mod = @import("store.zig");
const proxy = @import("proxy.zig");
const wake = @import("wake.zig");
const threads = @import("threads.zig");
const Io = std.Io;
const net = Io.net;

pub const Status = enum { starting, running, stopping, stopped, failed };

/// What the view shows of it.
pub const Snapshot = struct {
    status: Status,
    failure: []const u8,
    open: u32,
    total: u64,
    up: u64,
    down: u64,
    port: u16,
};

pub const Tunnel = struct {
    gpa: std.mem.Allocator,
    io: Io,
    conn: *ssh.Conn,
    rule_id: u64,
    kind: store_mod.ForwardKind,
    bind_host: []u8,
    bind_port: u16,
    dest_host: []u8,
    dest_port: u16,

    lock: Io.Mutex = .init,
    /// Under `lock`, down to `channels`.
    status: Status = .starting,
    failure: []const u8 = "",
    failure_buf: [160]u8 = undefined,
    /// The port it listens on: the rule's, or the one the server chose.
    port: u16 = 0,
    open: u32 = 0,
    total: u64 = 0,
    /// The channels of the connections running, to wake as it stops.
    channels: std.ArrayList(*ssh.Channel) = .empty,
    up: std.atomic.Value(u64) = .init(0),
    down: std.atomic.Value(u64) = .init(0),

    group: Io.Group = .init,
    stopper: ?std.Thread = null,

    /// Starts `rule` on `conn`. Main thread; nothing here waits.
    pub fn start(gpa: std.mem.Allocator, io: Io, conn: *ssh.Conn, rule: store_mod.Forward) !*Tunnel {
        const t = try gpa.create(Tunnel);
        errdefer gpa.destroy(t);
        const bind = try gpa.dupe(u8, rule.bind_host);
        errdefer gpa.free(bind);
        const dest = try gpa.dupe(u8, rule.dest_host);
        errdefer gpa.free(dest);
        t.* = .{ .gpa = gpa, .io = io, .conn = conn, .rule_id = rule.id, .kind = rule.kindOf(), .bind_host = bind, .bind_port = rule.bind_port, .dest_host = dest, .dest_port = rule.dest_port, .port = rule.bind_port };
        t.group.concurrent(io, mainTask, .{t}) catch {
            t.setFailed("Couldn't start a task for it.", .{});
        };
        return t;
    }

    pub fn snapshot(t: *Tunnel) Snapshot {
        t.lock.lockUncancelable(t.io);
        defer t.lock.unlock(t.io);
        return .{ .status = t.status, .failure = t.failure, .open = t.open, .total = t.total, .up = t.up.load(.monotonic), .down = t.down.load(.monotonic), .port = t.port };
    }

    /// Whether it's still listening or on its way to.
    pub fn active(t: *Tunnel) bool {
        const s = t.snapshot().status;
        return s == .starting or s == .running;
    }

    /// Stops it, in the background. Main thread.
    pub fn stop(t: *Tunnel) void {
        t.lock.lockUncancelable(t.io);
        const was = t.status;
        if (was == .stopping or t.stopper != null) {
            t.lock.unlock(t.io);
            return;
        }
        t.status = .stopping;
        t.lock.unlock(t.io);
        t.stopper = std.Thread.spawn(.{ .stack_size = threads.stack(128 << 10) }, stopNow, .{ t, was }) catch {
            stopNow(t, was);
            return;
        };
    }

    /// Stops it, if it runs, and frees it. With the connection alive, the
    /// server is told; once it's shut down, nothing here waits.
    pub fn destroy(t: *Tunnel) void {
        t.stop();
        if (t.stopper) |th| th.join();
        t.channels.deinit(t.gpa);
        t.gpa.free(t.bind_host);
        t.gpa.free(t.dest_host);
        t.gpa.destroy(t);
    }

    fn stopNow(t: *Tunnel, was: Status) void {
        t.lock.lockUncancelable(t.io);
        const port = t.port;
        t.lock.unlock(t.io);
        // Wakes the task waiting for the server's connections; one still
        // asking the server sees `stopping` when its answer comes.
        if (t.kind == .remote and (was == .starting or was == .running)) t.conn.unlistenRemote(t.bind_host, port);
        t.lock.lockUncancelable(t.io);
        for (t.channels.items) |ch| ch.shutdownRead();
        t.lock.unlock(t.io);
        t.group.cancel(t.io);
        t.lock.lockUncancelable(t.io);
        if (t.status == .stopping) t.status = .stopped;
        t.lock.unlock(t.io);
        wake.post();
    }

    fn setFailed(t: *Tunnel, comptime fmt: []const u8, args: anytype) void {
        t.lock.lockUncancelable(t.io);
        defer t.lock.unlock(t.io);
        t.failure = std.fmt.bufPrint(&t.failure_buf, fmt, args) catch "It stopped.";
        if (t.status != .stopping) t.status = .failed;
        wake.post();
    }

    fn setRunning(t: *Tunnel, port: u16) void {
        t.lock.lockUncancelable(t.io);
        defer t.lock.unlock(t.io);
        t.port = port;
        if (t.status == .starting) t.status = .running;
        wake.post();
    }

    fn stopping(t: *Tunnel) bool {
        t.lock.lockUncancelable(t.io);
        defer t.lock.unlock(t.io);
        return t.status == .stopping;
    }

    fn mainTask(t: *Tunnel) Io.Cancelable!void {
        switch (t.kind) {
            .local, .dynamic => t.listenLocal(),
            .remote => t.listenRemote(),
        }
    }

    fn listenLocal(t: *Tunnel) void {
        const addr = net.IpAddress.parse(t.bind_host, t.bind_port) catch
            return t.setFailed("\"{s}\" isn't an IP address to listen on.", .{t.bind_host});
        var server = addr.listen(t.io, .{ .reuse_address = true }) catch |e| return switch (e) {
            error.AddressInUse => t.setFailed("Port {d} is in use on this computer.", .{t.bind_port}),
            error.AccessDenied => t.setFailed("This computer doesn't allow listening on port {d}.", .{t.bind_port}),
            error.AddressUnavailable => t.setFailed("This computer has no address {s}.", .{t.bind_host}),
            else => t.setFailed("Couldn't listen on {s}:{d}: {s}.", .{ t.bind_host, t.bind_port, @errorName(e) }),
        };
        defer server.deinit(t.io);
        t.setRunning(t.bind_port);
        while (true) {
            const stream = server.accept(t.io) catch |e| switch (e) {
                error.Canceled => return,
                error.ConnectionAborted => continue,
                else => return t.setFailed("Stopped listening: {s}.", .{@errorName(e)}),
            };
            t.group.concurrent(t.io, localTask, .{ t, stream }) catch stream.close(t.io);
        }
    }

    fn listenRemote(t: *Tunnel) void {
        const port = t.conn.listenRemote(t.bind_host, t.bind_port) catch |e| return switch (e) {
            error.ForwardRefused => t.setFailed("The server refused to listen on port {d}: it may be in use there, or its sshd doesn't allow forwarding (AllowTcpForwarding).", .{t.bind_port}),
            else => t.setFailed("Couldn't ask the server to listen: {s}.", .{@errorName(e)}),
        };
        if (t.stopping()) return t.conn.unlistenRemote(t.bind_host, port);
        t.setRunning(port);
        while (t.conn.acceptRemote(port)) |ch| {
            t.group.concurrent(t.io, remoteTask, .{ t, ch }) catch ch.close();
        }
        if (!t.stopping()) t.setFailed("The connection ended.", .{});
    }

    /// A connection's buffers, off the task's stack.
    const Buffers = struct {
        read: [16 << 10]u8,
        write: [16 << 10]u8,
        chan: [32 << 10]u8,
        host: [256]u8,
    };

    fn localTask(t: *Tunnel, stream: net.Stream) Io.Cancelable!void {
        defer stream.close(t.io);
        const b = t.gpa.create(Buffers) catch return;
        defer t.gpa.destroy(b);
        var reader = stream.reader(t.io, &b.read);
        var writer = stream.writer(t.io, &b.write);
        var host: []const u8 = t.dest_host;
        var port = t.dest_port;
        var target: ?proxy.Target = null;
        if (t.kind == .dynamic) {
            const req = proxy.readRequest(&reader.interface, &writer.interface, &b.host) catch return;
            target = req;
            host = req.host;
            port = req.port;
        }
        const ch = t.conn.openDirect(host, port, "127.0.0.1", 0) catch {
            if (target) |x| proxy.fail(x, &writer.interface);
            return;
        };
        if (target) |x| proxy.succeed(x, &writer.interface) catch {
            ch.close();
            return;
        };
        t.pump(stream, &reader.interface, &writer.interface, ch, &b.chan);
    }

    fn remoteTask(t: *Tunnel, ch: *ssh.Channel) Io.Cancelable!void {
        const b = t.gpa.create(Buffers) catch return ch.close();
        defer t.gpa.destroy(b);
        const name = net.HostName.init(t.dest_host) catch return ch.close();
        const stream = name.connect(t.io, t.dest_port, .{ .mode = .stream }) catch return ch.close();
        defer stream.close(t.io);
        var reader = stream.reader(t.io, &b.read);
        var writer = stream.writer(t.io, &b.write);
        t.pump(stream, &reader.interface, &writer.interface, ch, &b.chan);
    }

    /// Carries bytes both ways until the server's side ends, then closes
    /// `ch`. What the client sends goes up in a task of its own.
    fn pump(t: *Tunnel, stream: net.Stream, r: *Io.Reader, w: *Io.Writer, ch: *ssh.Channel, buf: []u8) void {
        if (!t.track(ch)) {
            ch.close();
            return;
        }
        defer {
            t.untrack(ch);
            ch.close();
        }
        var up = t.io.concurrent(upLoop, .{ t, r, ch }) catch return;
        while (true) {
            const n = ch.read(buf) catch 0;
            if (n == 0) break;
            w.writeAll(buf[0..n]) catch break;
            w.flush() catch break;
            _ = t.down.fetchAdd(n, .monotonic);
            wake.progress();
        }
        stream.shutdown(t.io, .send) catch {};
        // Wakes the upward task if it waits on the server's window.
        ch.shutdownRead();
        up.cancel(t.io);
    }

    fn upLoop(t: *Tunnel, r: *Io.Reader, ch: *ssh.Channel) void {
        while (true) {
            const data = r.peekGreedy(1) catch break;
            ch.write(data) catch return;
            _ = t.up.fetchAdd(data.len, .monotonic);
            r.toss(data.len);
            wake.progress();
        }
        // The client has said all it will.
        ch.sendEof() catch {};
    }

    /// Counts a connection in; false when it's stopping.
    fn track(t: *Tunnel, ch: *ssh.Channel) bool {
        t.lock.lockUncancelable(t.io);
        defer t.lock.unlock(t.io);
        if (t.status == .stopping) return false;
        t.channels.append(t.gpa, ch) catch return false;
        t.open += 1;
        t.total += 1;
        wake.post();
        return true;
    }

    fn untrack(t: *Tunnel, ch: *ssh.Channel) void {
        t.lock.lockUncancelable(t.io);
        defer t.lock.unlock(t.io);
        for (t.channels.items, 0..) |x, i| if (x == ch) {
            _ = t.channels.swapRemove(i);
            break;
        };
        t.open -|= 1;
        wake.post();
    }
};
