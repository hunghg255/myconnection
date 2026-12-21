//! An SSH client connection: the version exchange, key exchanges (the first
//! and any that follow), password authentication, and a task that reads
//! packets and hands them to channels (`channel.zig`).
//!
//! The socket is only touched by two tasks (`io.concurrent`), which a watchdog
//! thread cancels as the connection ends. On Windows that's the only way to
//! wake a read from a peer that went silent: shutting down the socket doesn't,
//! and closing it under a read is undefined.
//!
//!     const conn = try Conn.connect(gpa, io, .{ .host = "vps", .user = "root",
//!         .password = pw, .verifier = .{ .ctx = s, .func = check } });
//!     defer conn.destroy();
const std = @import("std");
const Io = std.Io;
const net = Io.net;
const wire = @import("wire.zig");
const userkey = @import("userkey.zig");
const cipher = @import("cipher.zig");
const kex = @import("kex.zig");
const hostkey = @import("hostkey.zig");
const Transport = @import("transport.zig").Transport;
const channel = @import("channel.zig");
const forward = @import("forward.zig");
pub const Channel = channel.Channel;

pub const client_version = "SSH-2.0-myconnection_0.1";

/// A key exchange after this many bytes (RFC 4253 section 9 suggests 1 GB).
const rekey_after: u64 = 1 << 30;

pub const msg = struct {
    pub const disconnect = 1;
    pub const ignore = 2;
    pub const unimplemented = 3;
    pub const debug = 4;
    pub const service_request = 5;
    pub const service_accept = 6;
    pub const ext_info = 7;
    pub const kexinit = 20;
    pub const newkeys = 21;
    pub const kex_init = 30;
    pub const kex_reply = 31;
    pub const userauth_request = 50;
    pub const userauth_failure = 51;
    pub const userauth_success = 52;
    pub const userauth_banner = 53;
    pub const userauth_60 = 60;
    pub const userauth_info_response = 61;
    pub const global_request = 80;
    pub const request_success = 81;
    pub const request_failure = 82;
    pub const channel_open = 90;
    pub const channel_open_confirmation = 91;
    pub const channel_open_failure = 92;
    pub const channel_window_adjust = 93;
    pub const channel_data = 94;
    pub const channel_extended_data = 95;
    pub const channel_eof = 96;
    pub const channel_close = 97;
    pub const channel_request = 98;
    pub const channel_success = 99;
    pub const channel_failure = 100;
};

/// What the verifier sees of the server, on the first key exchange.
pub const HostKeyInfo = struct {
    algorithm: []const u8,
    blob: []const u8,
    fingerprint: []const u8,
};

pub const Verifier = struct {
    ctx: ?*anyopaque = null,
    /// True to go on. May wait for the user: the handshake's timer stands
    /// still meanwhile.
    func: *const fn (ctx: ?*anyopaque, info: HostKeyInfo) bool,
};

pub const Options = struct {
    host: []const u8,
    port: u16 = 22,
    user: []const u8,
    password: []const u8,
    /// Keys to try, in order, before the password: from files or an agent.
    /// With keys, an empty password means none.
    keys: []const userkey.Identity = &.{},
    verifier: Verifier,
    /// Seconds between keepalives; 0 for none.
    keepalive: u32 = 30,
    /// What the handshake may take, the user's answers aside.
    handshake_timeout: u32 = 30,
    /// For tests: a key exchange after this many bytes.
    rekey_after: u64 = rekey_after,
};

pub const Error = error{
    HostKeyRejected,
    HostKeyChanged,
    AuthFailed,
    /// The server took none of the keys, and there was no password to try.
    KeyRefused,
    PasswordExpired,
    ProtocolError,
    BadVersion,
    Disconnected,
    TimedOut,
};

/// What negotiation chose, for the UI and tests.
pub const Negotiated = struct {
    kex: []const u8 = "",
    host_key: []const u8 = "",
    cipher: cipher.Kind = .none,
    mac: cipher.Mac = .none,
};

/// A channel as the transport's byte stream.
const ChannelPipe = struct {
    ch: *Channel,
    reader: Io.Reader = undefined,
    writer: Io.Writer = undefined,
    rbuf: [32 << 10]u8 = undefined,
    wbuf: [32 << 10]u8 = undefined,

    const reader_vtable: Io.Reader.VTable = .{ .stream = stream };
    const writer_vtable: Io.Writer.VTable = .{ .drain = drain };

    /// In place: the reader and writer point into it.
    fn init(p: *ChannelPipe) void {
        p.reader = .{ .vtable = &reader_vtable, .buffer = &p.rbuf, .seek = 0, .end = 0 };
        p.writer = .{ .vtable = &writer_vtable, .buffer = &p.wbuf, .end = 0 };
    }

    fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const p: *ChannelPipe = @alignCast(@fieldParentPtr("reader", r));
        const dest = limit.slice(try w.writableSliceGreedy(1));
        const n = p.ch.read(dest) catch return error.ReadFailed;
        if (n == 0) return error.EndOfStream;
        w.advance(n);
        return n;
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const p: *ChannelPipe = @alignCast(@fieldParentPtr("writer", w));
        p.ch.write(w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            p.ch.write(d) catch return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            p.ch.write(last) catch return error.WriteFailed;
            n += last.len;
        }
        return n;
    }
};

pub const Conn = struct {
    gpa: std.mem.Allocator,
    io: Io,
    t: Transport,
    opts: Options,

    // Key exchange. `client_init` is written under `t.send_lock`, since
    // whichever thread starts one (the sender, on the byte limit) sends it.
    server_version: [256]u8 = undefined,
    server_version_len: usize = 0,
    client_init: ?[]u8 = null,
    server_init: ?[]u8 = null,
    agreed: ?kex.Agreed = null,
    ephemeral: ?kex.Started = null,
    pending_recv: ?cipher.State = null,
    ignore_next_kex: bool = false,
    strict: bool = false,
    packets_before_init: bool = false,
    first_kex_done: bool = false,
    session_id: [32]u8 = undefined,
    host_key: ?[]u8 = null,
    negotiated: Negotiated = .{},
    kexes: u32 = 0,

    /// Guards channels and their state; `state_cond` wakes whoever waits on them.
    state_lock: Io.Mutex = .init,
    state_cond: Io.Condition = .init,
    channels: std.ArrayList(*Channel) = .empty,
    next_channel: u32 = 0,
    /// Global requests and remote forwards (`forward.zig`).
    fwd: forward.State = .{},
    /// Why the connection ended, once it did.
    failure: ?anyerror = null,
    /// What the server said as it disconnected.
    goodbye: [256]u8 = undefined,
    goodbye_len: usize = 0,
    closing: bool = false,

    /// The server's banner: shown before the first prompt.
    banner: std.ArrayList(u8) = .empty,

    reader: ?Io.Future(void) = null,
    writer: ?Io.Future(void) = null,
    watchdog: ?std.Thread = null,
    /// Set as the handshake ends, under `state_lock`.
    handshake_done: bool = false,
    /// The watchdog's, under `state_lock`.
    last_recv_ms: i64 = 0,
    in_handshake: bool = true,
    waiting_user: bool = false,
    handshake_start_ms: i64 = 0,
    /// The jump host's channel this runs over, if any.
    via: ?ChannelPipe = null,

    /// Connects and authenticates, or fails. `opts`' strings need only last
    /// the call.
    pub fn connect(gpa: std.mem.Allocator, io: Io, opts: Options) !*Conn {
        const name = try net.HostName.init(opts.host);
        const stream = try name.connect(io, opts.port, .{ .mode = .stream });
        const c = gpa.create(Conn) catch |err| {
            stream.close(io);
            return err;
        };
        c.* = .{ .gpa = gpa, .io = io, .t = undefined, .opts = opts };
        c.t.init(gpa, io, stream);
        return c.handshakeAndAuth();
    }

    /// Connects through `via`, a jump host's direct-tcpip channel to the
    /// server (`ssh -J`), which it then owns: closed with this connection,
    /// or now if this fails.
    pub fn connectVia(gpa: std.mem.Allocator, io: Io, via: *Channel, opts: Options) !*Conn {
        const c = gpa.create(Conn) catch |err| {
            via.close();
            return err;
        };
        c.* = .{ .gpa = gpa, .io = io, .t = undefined, .opts = opts, .via = .{ .ch = via } };
        c.via.?.init();
        c.t.initOver(gpa, io, &c.via.?.reader, &c.via.?.writer);
        return c.handshakeAndAuth();
    }

    fn handshakeAndAuth(c: *Conn) !*Conn {
        const io = c.io;
        c.handshake_start_ms = c.nowMs();
        c.last_recv_ms = c.handshake_start_ms;
        errdefer c.destroy();
        c.writer = try io.concurrent(Transport.writeLoop, .{&c.t});
        c.reader = try io.concurrent(readLoop, .{c});
        c.watchdog = try std.Thread.spawn(.{ .stack_size = if (@import("builtin").os.tag == .windows) 128 << 10 else 1 << 20 }, watchdogLoop, .{c});

        c.state_lock.lockUncancelable(io);
        while (!c.handshake_done and c.failure == null) c.state_cond.waitUncancelable(io, &c.state_lock);
        const failure = c.failure;
        // Nothing past this keeps what the caller passed.
        c.opts.host = "";
        c.opts.user = "";
        c.opts.password = "";
        c.opts.keys = &.{};
        c.state_lock.unlock(io);
        if (failure) |err| return err;
        return c;
    }

    fn nowMs(c: *Conn) i64 {
        return Io.Timestamp.now(c.io, .awake).toMilliseconds();
    }

    /// Ends the connection: whoever waits on it wakes with an error. Channels
    /// stay valid until their owners close them; then call `destroy`.
    pub fn shutdown(c: *Conn) void {
        c.state_lock.lockUncancelable(c.io);
        c.closing = true;
        const first = c.failure == null;
        c.state_lock.unlock(c.io);
        if (first) {
            var w = wire.Writer.init(c.gpa);
            defer w.deinit();
            w.byte(msg.disconnect) catch {};
            w.int(u32, 11) catch {}; // by application
            w.string("closed") catch {};
            w.string("") catch {};
            c.t.sendKex(w.bytes()) catch {};
        }
        c.fail(error.Disconnected);
    }

    /// Frees it. Every channel must be closed; no thread may be using it.
    pub fn destroy(c: *Conn) void {
        c.shutdown();
        if (c.watchdog) |th| {
            th.join();
        } else {
            c.stopTasks();
        }
        if (c.t.stream) |s| s.close(c.io);
        if (c.via) |*v| v.ch.close();
        c.t.deinit();
        if (c.client_init) |b| c.gpa.free(b);
        if (c.server_init) |b| c.gpa.free(b);
        if (c.host_key) |b| c.gpa.free(b);
        if (c.pending_recv) |*s| s.wipe();
        if (c.ephemeral) |*e| e.secret.wipe();
        std.crypto.secureZero(u8, &c.session_id);
        c.channels.deinit(c.gpa);
        c.fwd.deinit(c.gpa);
        c.banner.deinit(c.gpa);
        c.gpa.destroy(c);
    }

    /// Cancels the two tasks and waits for them. Whatever they're blocked on
    /// in the socket returns; from then on they're gone.
    fn stopTasks(c: *Conn) void {
        // A channel's reads wait uncancelably: they end when it stops.
        if (c.via) |*v| v.ch.shutdownRead();
        if (c.reader) |*f| f.cancel(c.io);
        if (c.writer) |*f| f.cancel(c.io);
        c.reader = null;
        c.writer = null;
    }

    pub fn alive(c: *Conn) bool {
        c.state_lock.lockUncancelable(c.io);
        defer c.state_lock.unlock(c.io);
        return c.failure == null;
    }

    /// Why it ended, or null.
    pub fn failureOf(c: *Conn) ?anyerror {
        c.state_lock.lockUncancelable(c.io);
        defer c.state_lock.unlock(c.io);
        return c.failure;
    }

    /// The server's reason for disconnecting. Valid once the connection failed.
    pub fn goodbyeText(c: *const Conn) []const u8 {
        return c.goodbye[0..c.goodbye_len];
    }

    fn fail(c: *Conn, err: anyerror) void {
        c.state_lock.lockUncancelable(c.io);
        if (c.failure == null) c.failure = err;
        c.state_cond.broadcast(c.io);
        c.state_lock.unlock(c.io);
        c.t.markDead();
    }

    fn handshake(c: *Conn) !void {
        try c.t.queueVersion(client_version ++ "\r\n");
        const v = try c.t.readVersion(&c.server_version);
        c.server_version_len = v.len;
        try c.startKex(true);
        while (!c.first_kex_done) {
            const p = try c.t.recv();
            if (p.len == 0) return error.ProtocolError;
            // Under strict key exchange, nothing else may come in between;
            // whether it is strict is known from the server's KEXINIT.
            if (c.agreed == null and p[0] != msg.kexinit) c.packets_before_init = true;
            if (p[0] == msg.disconnect) {
                c.noteDisconnect(p);
                return error.Disconnected;
            }
            if (p[0] >= msg.kexinit and p[0] <= 49) {
                try c.onKex(p);
            } else if (c.strict) {
                return error.ProtocolError;
            }
        }
        try c.authenticate();
    }

    /// Sends our KEXINIT, unless it is out already.
    fn startKex(c: *Conn, first: bool) !void {
        const init = try kex.buildInit(c.gpa, c.io, first);
        c.t.send_lock.lockUncancelable(c.io);
        defer c.t.send_lock.unlock(c.io);
        if (c.client_init != null) {
            c.gpa.free(init);
            return;
        }
        c.client_init = init;
        c.t.kex_active = true;
        try c.t.writePacket(init);
    }

    /// Starts a key exchange when enough has gone by. From senders.
    pub fn maybeRekey(c: *Conn) void {
        c.t.send_lock.lockUncancelable(c.io);
        const due = !c.t.kex_active and c.t.sent_bytes + c.t.recv_bytes.load(.monotonic) >= c.opts.rekey_after;
        c.t.send_lock.unlock(c.io);
        if (due) c.startKex(false) catch {};
    }

    fn onKex(c: *Conn, p: []const u8) !void {
        switch (p[0]) {
            msg.kexinit => try c.onKexInit(p),
            msg.kex_reply => {
                if (c.ignore_next_kex) {
                    c.ignore_next_kex = false;
                    return;
                }
                try c.onKexReply(p);
            },
            msg.newkeys => try c.onNewKeys(),
            else => return error.ProtocolError,
        }
    }

    fn onKexInit(c: *Conn, p: []const u8) !void {
        if (c.server_init != null) return error.ProtocolError;
        const first = !c.first_kex_done;
        try c.startKex(first);
        c.server_init = try c.gpa.dupe(u8, p);
        const a = try kex.agree(p);
        c.agreed = a;
        c.ignore_next_kex = a.ignore_next;
        if (first) {
            c.strict = a.strict;
            if (c.strict and c.packets_before_init) return error.ProtocolError;
            // The first packet of a strict exchange is KEXINIT, at sequence 0.
            if (c.strict and c.t.recv_seq != 1) return error.ProtocolError;
        }
        c.ephemeral = try kex.start(c.io, a.method);
        const e = &c.ephemeral.?;
        var w = wire.Writer.init(c.gpa);
        defer w.deinit();
        try w.byte(msg.kex_init);
        const public = e.public[0..e.public_len];
        if (a.method == .group14) try w.mpint(public) else try w.string(public);
        try c.t.sendKex(w.bytes());
    }

    fn onKexReply(c: *Conn, p: []const u8) !void {
        const a = c.agreed orelse return error.ProtocolError;
        const e = if (c.ephemeral) |*x| x else return error.ProtocolError;
        var r: wire.Reader = .{ .buf = p[1..] };
        const key_blob = try r.string();
        const server_public = try r.string();
        const sig = try r.string();
        var shared = try kex.finish(&e.secret, server_public);
        defer shared.wipe();
        const h = try kex.exchangeHash(c.gpa, a.method, client_version, c.server_version[0..c.server_version_len], c.client_init.?, c.server_init.?, key_blob, e.public[0..e.public_len], server_public, &shared);
        try hostkey.verify(a.host_key, key_blob, sig, &h);
        e.secret.wipe();
        c.ephemeral = null;

        if (!c.first_kex_done) {
            // The signature proves the server holds this key; now, is it the
            // key the user trusts?
            var fp: [64]u8 = undefined;
            c.setWaitingUser(true);
            const ok = c.opts.verifier.func(c.opts.verifier.ctx, .{
                .algorithm = a.host_key,
                .blob = key_blob,
                .fingerprint = hostkey.fingerprint(key_blob, &fp),
            });
            c.setWaitingUser(false);
            if (!ok) return error.HostKeyRejected;
            c.host_key = try c.gpa.dupe(u8, key_blob);
            c.session_id = h;
            c.negotiated = .{ .kex = a.kex_name, .host_key = a.host_key, .cipher = a.c2s_cipher, .mac = a.c2s_mac };
        } else if (!std.mem.eql(u8, c.host_key.?, key_blob)) {
            return error.HostKeyChanged;
        }

        const keys = try kex.deriveStates(c.gpa, &a, &shared, &h, &c.session_id);
        c.pending_recv = keys.recv;
        // NEWKEYS and the switch go together, with nothing between.
        c.t.send_lock.lockUncancelable(c.io);
        defer c.t.send_lock.unlock(c.io);
        try c.t.writePacket(&.{msg.newkeys});
        c.t.switchSend(keys.send, c.strict);
    }

    fn onNewKeys(c: *Conn) !void {
        const s = c.pending_recv orelse return error.ProtocolError;
        c.t.switchRecv(s, c.strict);
        c.pending_recv = null;
        c.first_kex_done = true;
        c.kexes += 1;
        c.gpa.free(c.server_init.?);
        c.server_init = null;
        c.agreed = null;
        _ = c.t.recv_bytes.swap(0, .monotonic);
        c.t.send_lock.lockUncancelable(c.io);
        c.gpa.free(c.client_init.?);
        c.client_init = null;
        c.t.send_lock.unlock(c.io);
        try c.t.finishKex();
    }

    fn setWaitingUser(c: *Conn, v: bool) void {
        c.state_lock.lockUncancelable(c.io);
        c.waiting_user = v;
        c.handshake_start_ms = c.nowMs();
        c.state_lock.unlock(c.io);
    }

    fn noteDisconnect(c: *Conn, p: []const u8) void {
        var r: wire.Reader = .{ .buf = p[1..] };
        _ = r.int(u32) catch return;
        const text = r.string() catch return;
        const n = @min(text.len, c.goodbye.len);
        @memcpy(c.goodbye[0..n], text[0..n]);
        c.goodbye_len = n;
    }

    /// The next packet of the authentication, skipping the transport's own.
    fn nextAuthPacket(c: *Conn) ![]const u8 {
        while (true) {
            const p = try c.t.recv();
            if (p.len == 0) return error.ProtocolError;
            switch (p[0]) {
                msg.ignore, msg.debug, msg.unimplemented, msg.ext_info => continue,
                msg.disconnect => {
                    c.noteDisconnect(p);
                    return error.Disconnected;
                },
                msg.userauth_banner => {
                    var r: wire.Reader = .{ .buf = p[1..] };
                    c.banner.appendSlice(c.gpa, r.string() catch "") catch {};
                    continue;
                },
                msg.kexinit, msg.newkeys, msg.kex_reply => {
                    try c.onKex(p);
                    continue;
                },
                else => return p,
            }
        }
    }

    fn authenticate(c: *Conn) !void {
        {
            var w = wire.Writer.init(c.gpa);
            defer w.deinit();
            try w.byte(msg.service_request);
            try w.string("ssh-userauth");
            try c.t.send(w.bytes());
        }
        const p = try c.nextAuthPacket();
        if (p[0] != msg.service_accept) return error.ProtocolError;

        // "none" lists the methods the server takes.
        try c.sendAuthRequest("none", null);
        const first = try c.nextAuthPacket();
        if (first[0] == msg.userauth_success) return;
        if (first[0] != msg.userauth_failure) return error.ProtocolError;
        var r: wire.Reader = .{ .buf = first[1..] };
        var methods_buf: [512]u8 = undefined;
        const listed = try r.string();
        const n = @min(listed.len, methods_buf.len);
        @memcpy(methods_buf[0..n], listed[0..n]);
        const methods = methods_buf[0..n];

        if (c.opts.keys.len > 0 and wire.listHas(methods, "publickey")) {
            for (c.opts.keys) |key| {
                for (key.algorithms) |algo| {
                    if (try c.tryKey(key, algo)) return;
                }
            }
        }
        if (c.opts.keys.len > 0 and c.opts.password.len == 0) return error.KeyRefused;
        if (wire.listHas(methods, "password")) {
            if (try c.tryPassword()) return;
        }
        if (wire.listHas(methods, "keyboard-interactive")) {
            if (try c.tryKeyboardInteractive()) return;
        }
        return error.AuthFailed;
    }

    /// RFC 4252 section 7: signs the session id and the request itself, so
    /// the signature is good for this connection only.
    fn tryKey(c: *Conn, key: userkey.Identity, algo: []const u8) !bool {
        var w = wire.Writer.init(c.gpa);
        defer w.deinit();
        try w.string(&c.session_id);
        const start = w.bytes().len;
        try w.byte(msg.userauth_request);
        try w.string(c.opts.user);
        try w.string("ssh-connection");
        try w.string("publickey");
        try w.boolean(true);
        try w.string(algo);
        try w.string(key.blob);
        const sig = try key.sign(c.gpa, algo, w.bytes());
        defer c.gpa.free(sig);
        try w.string(sig);
        try c.t.send(w.bytes()[start..]);
        const p = try c.nextAuthPacket();
        return switch (p[0]) {
            msg.userauth_success => true,
            msg.userauth_failure => false,
            else => error.ProtocolError,
        };
    }

    fn sendAuthRequest(c: *Conn, method: []const u8, password: ?[]const u8) !void {
        var w = wire.Writer.init(c.gpa);
        defer {
            std.crypto.secureZero(u8, w.list.items);
            w.deinit();
        }
        try w.byte(msg.userauth_request);
        try w.string(c.opts.user);
        try w.string("ssh-connection");
        try w.string(method);
        if (password) |pw| {
            try w.boolean(false);
            try w.string(pw);
        }
        try c.t.send(w.bytes());
    }

    fn tryPassword(c: *Conn) !bool {
        try c.sendAuthRequest("password", c.opts.password);
        const p = try c.nextAuthPacket();
        return switch (p[0]) {
            msg.userauth_success => true,
            msg.userauth_failure => false,
            msg.userauth_60 => error.PasswordExpired,
            else => error.ProtocolError,
        };
    }

    /// PAM's usual form of a password: a prompt or two, each answered with
    /// the password, until the server says.
    fn tryKeyboardInteractive(c: *Conn) !bool {
        {
            var w = wire.Writer.init(c.gpa);
            defer w.deinit();
            try w.byte(msg.userauth_request);
            try w.string(c.opts.user);
            try w.string("ssh-connection");
            try w.string("keyboard-interactive");
            try w.string("");
            try w.string("");
            try c.t.send(w.bytes());
        }
        var rounds: usize = 0;
        while (rounds < 8) : (rounds += 1) {
            const p = try c.nextAuthPacket();
            switch (p[0]) {
                msg.userauth_success => return true,
                msg.userauth_failure => return false,
                msg.userauth_60 => {},
                else => return error.ProtocolError,
            }
            var r: wire.Reader = .{ .buf = p[1..] };
            _ = try r.string(); // name
            _ = try r.string(); // instruction
            _ = try r.string(); // language
            const prompts = try r.int(u32);
            if (prompts > 16) return error.ProtocolError;
            var w = wire.Writer.init(c.gpa);
            defer {
                std.crypto.secureZero(u8, w.list.items);
                w.deinit();
            }
            try w.byte(msg.userauth_info_response);
            try w.int(u32, prompts);
            for (0..prompts) |_| try w.string(c.opts.password);
            try c.t.send(w.bytes());
        }
        return false;
    }

    fn readLoop(c: *Conn) void {
        c.handshake() catch |err| return c.fail(err);
        c.state_lock.lockUncancelable(c.io);
        c.in_handshake = false;
        c.handshake_done = true;
        c.last_recv_ms = c.nowMs();
        c.state_cond.broadcast(c.io);
        c.state_lock.unlock(c.io);
        while (true) {
            const p = c.t.recv() catch |err| return c.fail(err);
            c.state_lock.lockUncancelable(c.io);
            c.last_recv_ms = c.nowMs();
            c.state_lock.unlock(c.io);
            if (p.len == 0) return c.fail(error.ProtocolError);
            c.dispatch(p) catch |err| return c.fail(err);
        }
    }

    fn dispatch(c: *Conn, p: []const u8) !void {
        switch (p[0]) {
            msg.ignore, msg.debug, msg.unimplemented, msg.ext_info => {},
            msg.disconnect => {
                c.noteDisconnect(p);
                return error.Disconnected;
            },
            msg.kexinit, msg.newkeys, msg.kex_reply => try c.onKex(p),
            msg.global_request => {
                var r: wire.Reader = .{ .buf = p[1..] };
                _ = try r.string();
                if (try r.boolean()) try c.t.sendOrDefer(&.{msg.request_failure});
            },
            msg.request_success, msg.request_failure => forward.onReply(c, p),
            // Only the remote forwards we asked for may open channels to us.
            msg.channel_open => try forward.onChannelOpen(c, p),
            msg.channel_open_confirmation...msg.channel_failure => try channel.dispatch(c, p),
            else => {
                var w = wire.Writer.init(c.gpa);
                defer w.deinit();
                try w.byte(msg.unimplemented);
                try w.int(u32, c.t.recv_seq -% 1);
                try c.t.sendOrDefer(w.bytes());
            },
        }
    }

    /// Keepalives, and giving up on what no longer answers. It outlives the
    /// connection's end, to stop the tasks that were reading and writing it.
    fn watchdogLoop(c: *Conn) void {
        c.watch();
        c.stopTasks();
    }

    fn watch(c: *Conn) void {
        const every_ms: i64 = @as(i64, c.opts.keepalive) * 1000;
        var last_ping = c.nowMs();
        c.state_lock.lockUncancelable(c.io);
        defer c.state_lock.unlock(c.io);
        while (c.failure == null) {
            c.state_cond.waitTimeout(c.io, &c.state_lock, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } }) catch |e| switch (e) {
                error.Canceled => return,
                error.Timeout => {},
            };
            if (c.failure != null) return;
            const now = c.nowMs();
            const stalled = if (c.in_handshake)
                !c.waiting_user and now - c.handshake_start_ms > @as(i64, c.opts.handshake_timeout) * 1000
            else
                every_ms > 0 and now - c.last_recv_ms > 3 * every_ms;
            if (stalled) {
                c.state_lock.unlock(c.io);
                c.fail(error.TimedOut);
                c.state_lock.lockUncancelable(c.io);
                return;
            }
            if (!c.in_handshake and every_ms > 0 and now - last_ping >= every_ms) {
                last_ping = now;
                c.state_lock.unlock(c.io);
                c.ping();
                c.state_lock.lockUncancelable(c.io);
            }
        }
    }

    fn ping(c: *Conn) void {
        var w = wire.Writer.init(c.gpa);
        defer w.deinit();
        w.byte(msg.global_request) catch return;
        w.string("keepalive@openssh.com") catch return;
        w.boolean(true) catch return;
        forward.ask(c, w.bytes(), null, true) catch {};
    }

    /// Opens a session channel, or fails.
    pub fn openSession(c: *Conn) !*Channel {
        return channel.open(c);
    }

    /// Opens a channel to `host:port`, as the server reaches it (local and
    /// dynamic forwarding). Blocks on the network.
    pub fn openDirect(c: *Conn, host: []const u8, port: u16, origin_host: []const u8, origin_port: u16) !*Channel {
        return channel.openDirectTcpip(c, host, port, origin_host, origin_port);
    }

    /// Has the server listen on `bind:port` and send us its connections (a
    /// remote forward); port 0 lets it choose. The port it listens on.
    pub fn listenRemote(c: *Conn, bind: []const u8, port: u16) !u16 {
        return forward.listen(c, bind, port);
    }

    /// The next connection to a remote forward; null once it's stopped.
    pub fn acceptRemote(c: *Conn, port: u16) ?*Channel {
        return forward.acceptRemote(c, port);
    }

    /// Stops a remote forward.
    pub fn unlistenRemote(c: *Conn, bind: []const u8, port: u16) void {
        forward.unlisten(c, bind, port);
    }
};
