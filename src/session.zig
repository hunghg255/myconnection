//! One open connection, a tab of the window: connecting in a thread, asking the
//! user about a host key, then its terminal and its files. Threads write under
//! `lock` and wake the window; `poll`, each frame on the main thread, acts on
//! what they wrote.
const std = @import("std");
const myzig = @import("myzig");
const ssh = @import("ssh");
const files = @import("files");
const terminal = @import("terminal");
const store_mod = @import("store.zig");
const Store = store_mod.Store;
const Host = store_mod.Host;
const link_mod = @import("link.zig");
const Link = link_mod.Link;
const TermTab = @import("term_tab.zig").TermTab;
const FilesTab = @import("files_tab.zig").FilesTab;
const MonitorTab = @import("monitor_tab.zig").MonitorTab;
const Tunnel = @import("tunnel.zig").Tunnel;
const wake = @import("wake.zig");
const keys = @import("keys.zig");
const Io = std.Io;

pub const Phase = enum { connecting, ready, failed };
pub const Mode = enum { terminal, files, monitor, tunnels };

/// A host key waiting for the user's word.
pub const KeyPrompt = struct {
    algorithm: [64]u8 = undefined,
    algorithm_len: usize = 0,
    fingerprint: [64]u8 = undefined,
    fingerprint_len: usize = 0,
    /// Whose key: `host:port`, the session's or its jump host's.
    address: [300]u8 = undefined,
    address_len: usize = 0,
    /// Worked out on the main thread, with the store.
    trust: ?store_mod.Trust = null,

    pub fn algorithmText(p: *const KeyPrompt) []const u8 {
        return p.algorithm[0..p.algorithm_len];
    }

    pub fn fingerprintText(p: *const KeyPrompt) []const u8 {
        return p.fingerprint[0..p.fingerprint_len];
    }

    pub fn addressText(p: *const KeyPrompt) []const u8 {
        return p.address[0..p.address_len];
    }
};

/// A jump host to go through (`ssh -J`): a saved SSH host and its secret.
pub const JumpHost = struct {
    host: Host,
    secret: []const u8,
    /// Its one-time codes' secret, as base32; empty for none.
    otp: []const u8 = "",
};

/// The bytes of a one-time codes' secret from its base32 text, in `gpa`;
/// empty for none, or for text that isn't base32.
fn decodeOtp(gpa: std.mem.Allocator, text: []const u8) ![]u8 {
    var buf: [128]u8 = undefined;
    const key = ssh.totp.decodeSecret(text, &buf) catch return gpa.alloc(u8, 0);
    defer std.crypto.secureZero(u8, &buf);
    return gpa.dupe(u8, key);
}

/// Questions a server asks in a login (keyboard-interactive), waiting for
/// the user. Its text lives in `arena`.
pub const Questions = struct {
    arena: std.heap.ArenaAllocator,
    /// Whose: `host:port`, the session's or its jump host's.
    address: []const u8,
    name: []const u8,
    instruction: []const u8,
    items: []ssh.Question,
    /// Counts the sets asked in a session, to tell one from the next.
    serial: u64,
};

/// What logging in to one SSH server takes; the strings are the session's.
const Login = struct {
    name: []u8,
    address: []u8,
    host: []u8,
    port: u16,
    user: []u8,
    password: []u8,
    auth: store_mod.Auth,
    key_path: []u8,
    /// The one-time codes' secret's bytes; empty for none.
    otp: []u8,

    fn init(gpa: std.mem.Allocator, h: Host, secret: []const u8, otp: []const u8) !Login {
        return .{
            .name = try gpa.dupe(u8, h.label()),
            .address = try std.fmt.allocPrint(gpa, "{s}:{d}", .{ h.host, h.port }),
            .host = try gpa.dupe(u8, h.host),
            .port = h.port,
            .user = try gpa.dupe(u8, h.user),
            .password = try gpa.dupe(u8, secret),
            .auth = h.auth,
            .key_path = try gpa.dupe(u8, h.key_path),
            .otp = try decodeOtp(gpa, otp),
        };
    }

    fn deinit(l: *Login, gpa: std.mem.Allocator) void {
        std.crypto.secureZero(u8, l.password);
        std.crypto.secureZero(u8, l.otp);
        for ([_][]u8{ l.name, l.address, l.host, l.user, l.password, l.key_path, l.otp }) |b| gpa.free(b);
    }
};

pub const Session = struct {
    gpa: std.mem.Allocator,
    io: Io,
    id: u64,
    // Copies: the host may be edited while this is open.
    host_id: u64,
    name: []u8,
    address: []u8,
    host: []u8,
    port: u16,
    user: []u8,
    start_dir: []u8,
    protocol: store_mod.Protocol,
    /// The password, or with `auth` key the key's passphrase.
    password: []u8,
    auth: store_mod.Auth,
    key_path: []u8,
    /// The jump host it goes through, if any.
    jump: ?Login = null,
    /// The jump host's connection, which `conn` runs over.
    jump_conn: ?*ssh.Conn = null,
    /// The jump host was what failed: `failure_buf` says so.
    jump_failed: bool = false,
    failure_buf: [400]u8 = undefined,
    failure_buf_len: usize = 0,
    /// Whose host key the connect thread checks: `address`, or the jump
    /// host's. The thread's.
    checking: []const u8 = "",

    phase: Phase = .connecting,
    mode: Mode = .terminal,
    /// The terminal takes the keyboard in the next frame it shows.
    want_focus: bool = true,
    /// Why it failed: static text, or `failure_buf`.
    failure: []const u8 = "",
    /// The password was what failed: ask for another.
    wants_password: bool = false,
    /// It stopped only to ask for the key's passphrase: not a failure.
    wants_passphrase: bool = false,
    title: ?[]u8 = null,

    thread: ?std.Thread = null,
    lock: Io.Mutex = .init,
    cond: Io.Condition = .init,
    /// What the thread found, under `lock`.
    thread_done: bool = false,
    thread_err: ?anyerror = null,
    conn: ?*ssh.Conn = null,
    /// The shell's channel, until a terminal takes it.
    shell: ?*ssh.Channel = null,
    prompt: ?KeyPrompt = null,
    answer: ?bool = null,
    /// A server's questions, and the user's answers (null: gave up), under
    /// `lock`.
    questions: ?Questions = null,
    replies: ?[][]u8 = null,
    replied: bool = false,
    questions_serial: u64 = 0,
    /// The one-time codes' secret's bytes; empty for none.
    otp: []u8 = &.{},
    /// Closing it: whatever the thread still asks is answered no.
    abandoned: bool = false,
    /// What the last connect failed with.
    last_err: ?anyerror = null,
    /// Connecting again by itself after the connection dropped: when the
    /// next try starts (the frame's clock), and how many came before.
    retry_at: ?f64 = null,
    retries: u32 = 0,
    /// This connect is such a try: a network failure schedules the next.
    retrying: bool = false,
    /// The user stopped them, until they reconnect themselves.
    retry_off: bool = false,
    /// Left out of the grid's broadcast.
    broadcast_skip: bool = false,

    term: ?*TermTab = null,
    files_tab: ?*FilesTab = null,
    monitor: ?*MonitorTab = null,
    /// Port forwards running on this connection, one per rule at most.
    tunnels: std.ArrayList(*Tunnel) = .empty,
    /// The rules that start with the host were looked at, this connection.
    tunnels_started: bool = false,

    pub fn create(gpa: std.mem.Allocator, io: Io, id: u64, h: Host, password: []const u8, otp: []const u8, jump: ?JumpHost) !*Session {
        const s = try gpa.create(Session);
        errdefer gpa.destroy(s);
        s.* = .{
            .gpa = gpa,
            .io = io,
            .id = id,
            .host_id = h.id,
            .name = try gpa.dupe(u8, h.label()),
            .address = try std.fmt.allocPrint(gpa, "{s}:{d}", .{ h.host, h.port }),
            .host = try gpa.dupe(u8, h.host),
            .port = h.port,
            .user = try gpa.dupe(u8, h.user),
            .start_dir = try gpa.dupe(u8, h.start_dir),
            .protocol = h.protocol,
            .password = try gpa.dupe(u8, password),
            .auth = if (h.protocol == .ssh) h.auth else .password,
            .key_path = try gpa.dupe(u8, h.key_path),
            .mode = if (h.protocol == .ssh) .terminal else .files,
        };
        if (h.protocol == .ssh) s.otp = try decodeOtp(gpa, otp);
        if (jump) |j| if (h.protocol == .ssh) {
            s.jump = try Login.init(gpa, j.host, j.secret, j.otp);
        };
        s.startThread();
        return s;
    }

    fn startThread(s: *Session) void {
        s.phase = .connecting;
        s.last_err = null;
        s.failure = "";
        s.wants_password = false;
        s.wants_passphrase = false;
        s.jump_failed = false;
        s.thread_done = false;
        s.thread_err = null;
        s.answer = null;
        s.prompt = null;
        s.thread = std.Thread.spawn(.{ .stack_size = 1 << 20 }, connectLoop, .{s}) catch |err| {
            s.phase = .failed;
            s.failure = link_mod.describe(err);
            return;
        };
    }

    /// Whether `destroy` would wait: the connect thread is in the network.
    /// Closing a tab then just hides it; `reap` frees it when that ends.
    pub fn stillConnecting(s: *Session) bool {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        return s.thread != null and !s.thread_done;
    }

    /// Answers anything the connect thread waits for: nobody's there to.
    pub fn abandon(s: *Session) void {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        s.abandoned = true;
        s.cond.broadcast(s.io);
    }

    pub fn destroy(s: *Session) void {
        s.abandon();
        // First the connection, so nothing below waits on the network.
        if (s.conn) |c| c.shutdown();
        if (s.jump_conn) |c| c.shutdown();
        if (s.thread) |t| t.join();
        if (s.term) |t| t.destroy();
        if (s.shell) |ch| ch.close();
        if (s.files_tab) |f| f.destroy();
        if (s.monitor) |m| m.destroy();
        s.stopTunnels();
        s.tunnels.deinit(s.gpa);
        if (s.conn) |c| c.destroy();
        if (s.jump_conn) |c| c.destroy();
        if (s.jump) |*j| j.deinit(s.gpa);
        std.crypto.secureZero(u8, s.password);
        s.gpa.free(s.password);
        std.crypto.secureZero(u8, s.otp);
        s.gpa.free(s.otp);
        s.gpa.free(s.name);
        s.gpa.free(s.address);
        s.gpa.free(s.host);
        s.gpa.free(s.user);
        s.gpa.free(s.start_dir);
        s.gpa.free(s.key_path);
        if (s.title) |t| s.gpa.free(t);
        s.gpa.destroy(s);
    }

    /// Connects again, with this password when given: the user asked.
    /// Main thread.
    pub fn reconnect(s: *Session, password: ?[]const u8) void {
        if (s.stillConnecting()) return;
        s.retries = 0;
        s.retry_at = null;
        s.retrying = false;
        s.retry_off = false;
        s.restart(password);
    }

    /// The connection dropped, or a try to get it back failed in a way
    /// another try may not: either way the user sees why.
    pub fn lost(s: *Session) bool {
        if (s.protocol != .ssh) return false;
        return switch (s.phase) {
            .ready => if (s.term) |t| t.lost.load(.acquire) else false,
            .failed => s.retrying and retryable(s.last_err),
            .connecting => false,
        };
    }

    /// Seconds before try `n` (from 0): doubling, up to half a minute.
    pub fn retryDelay(n: u32) f64 {
        return @min(30.0, @as(f64, @floatFromInt(@as(u32, 1) << @intCast(@min(n, 5)))));
    }

    /// Network trouble that may pass, not a refusal.
    pub fn retryable(err: ?anyerror) bool {
        const e = err orelse return false;
        return switch (e) {
            error.ConnectionRefused, error.UnknownHostName, error.NameServerFailure, error.NoAddressReturned,
            error.HostLacksNetworkAddresses, error.NetworkDown, error.NetworkUnreachable, error.HostUnreachable,
            error.Timeout, error.ConnectionTimedOut, error.TimedOut, error.ConnectionClosed, error.ChannelClosed,
            error.ConnectionResetByPeer, error.Disconnected, error.BrokenPipe, error.JumpRefused => true,
            else => false,
        };
    }

    /// Connects again by itself when the connection dropped: call each
    /// frame with its clock. The seconds until the next try (0: it's due,
    /// call `retryNow`), or null when none is coming. Main thread.
    pub fn autoReconnect(s: *Session, now: f64, enabled: bool) ?f64 {
        if (s.phase == .ready and !s.ended()) {
            // Back: the next drop starts over.
            s.retries = 0;
            s.retrying = false;
            s.retry_off = false;
        }
        const unsaved = if (s.files_tab) |f| f.unsaved() > 0 else false;
        if (!enabled or s.retry_off or unsaved or !s.lost()) {
            s.retry_at = null;
            return null;
        }
        const at = s.retry_at orelse blk: {
            s.retry_at = now + retryDelay(s.retries);
            break :blk s.retry_at.?;
        };
        return @max(0, at - now);
    }

    /// Makes the next try now. Main thread.
    pub fn retryNow(s: *Session) void {
        if (s.stillConnecting()) return;
        s.retry_at = null;
        s.retries +|= 1;
        s.restart(null);
        s.retrying = true;
    }

    /// Stops connecting again by itself. Main thread.
    pub fn stopRetrying(s: *Session) void {
        s.retry_off = true;
        s.retry_at = null;
    }

    fn restart(s: *Session, password: ?[]const u8) void {
        if (s.conn) |c| c.shutdown();
        if (s.jump_conn) |c| c.shutdown();
        if (s.thread) |t| t.join();
        s.thread = null;
        if (s.term) |t| t.destroy();
        s.term = null;
        if (s.shell) |ch| ch.close();
        s.shell = null;
        if (s.files_tab) |f| f.destroy();
        s.files_tab = null;
        if (s.monitor) |m| m.destroy();
        s.monitor = null;
        s.stopTunnels();
        s.tunnels_started = false;
        if (s.conn) |c| c.destroy();
        s.conn = null;
        if (s.jump_conn) |c| c.destroy();
        s.jump_conn = null;
        if (password) |pw| {
            const copy = s.gpa.dupe(u8, pw) catch return;
            std.crypto.secureZero(u8, s.password);
            s.gpa.free(s.password);
            s.password = copy;
        }
        s.startThread();
    }

    fn connectLoop(s: *Session) void {
        var conn: ?*ssh.Conn = null;
        var jump_conn: ?*ssh.Conn = null;
        var shell: ?*ssh.Channel = null;
        const result = s.connectOnce(&conn, &jump_conn, &shell);
        s.lock.lockUncancelable(s.io);
        s.thread_done = true;
        s.conn = conn;
        s.jump_conn = jump_conn;
        s.shell = shell;
        if (result) |_| {} else |err| s.thread_err = err;
        s.lock.unlock(s.io);
        wake.post();
    }

    fn connectOnce(s: *Session, out: *?*ssh.Conn, jump_out: *?*ssh.Conn, shell: *?*ssh.Channel) !void {
        switch (s.protocol) {
            .ssh => {
                // The terminal's emulator, downloaded once on first use.
                const lib = try terminal.download.fetch(s.gpa, s.io, "libghostty-vt");
                s.gpa.free(lib);
                var via: ?*ssh.Channel = null;
                if (s.jump) |*j| {
                    jump_out.* = s.login(j, null) catch |err| return s.jumpFailed(err);
                    via = jump_out.*.?.openDirect(s.host, s.port, "127.0.0.1", 0) catch |err| return s.jumpFailed(switch (err) {
                        error.ChannelOpenFailed => error.JumpRefused,
                        else => err,
                    });
                }
                var target: Login = .{ .name = s.name, .address = s.address, .host = s.host, .port = s.port, .user = s.user, .password = s.password, .auth = s.auth, .key_path = s.key_path, .otp = s.otp };
                out.* = try s.login(&target, via);
                shell.* = try TermTab.openShell(out.*.?);
            },
            .ftp => {
                // A login to find out now, not at the first listing.
                const f = try files.ftp.Ftp.connect(s.gpa, s.io, .{ .host = s.host, .port = s.port, .user = s.user, .password = s.password });
                f.deinit();
            },
            .seaweedfs => {
                // Finds out now whether a filer answers there and lets us in.
                const w = try files.seaweed.Seaweed.connect(s.gpa, s.io, .{ .host = s.host, .port = s.port, .user = s.user, .password = s.password });
                w.deinit();
            },
        }
    }

    /// Logs in to `l`'s server, directly or over `via`, which it then owns.
    fn login(s: *Session, l: *const Login, via: ?*ssh.Channel) !*ssh.Conn {
        var loaded: std.ArrayList(*ssh.Key) = .empty;
        defer keys.free(s.gpa, &loaded);
        var ids: std.ArrayList(ssh.Identity) = .empty;
        defer ids.deinit(s.gpa);
        var agent: ?*ssh.agent.Agent = null;
        defer if (agent) |a| a.destroy();
        s.identities(l, &loaded, &ids, &agent) catch |err| {
            if (via) |ch| ch.close();
            return err;
        };
        s.checking = l.address;
        const opts: ssh.Options = .{
            .host = l.host,
            .port = l.port,
            .user = l.user,
            // With a key, the secret is its passphrase.
            .password = if (l.auth == .password) l.password else "",
            .keys = ids.items,
            .verifier = .{ .ctx = s, .func = verifyHostKey },
            .prompter = .{ .ctx = s, .func = askUser },
            .totp = l.otp,
        };
        if (via) |ch| return ssh.Conn.connectVia(s.gpa, s.io, ch, opts);
        return ssh.Conn.connect(s.gpa, s.io, opts);
    }

    fn identities(s: *Session, l: *const Login, loaded: *std.ArrayList(*ssh.Key), ids: *std.ArrayList(ssh.Identity), agent: *?*ssh.agent.Agent) !void {
        switch (l.auth) {
            .password => {},
            .key => {
                try keys.load(s.gpa, s.io, l.key_path, l.password, loaded);
                for (loaded.items) |k| try ids.append(s.gpa, k.identity());
            },
            .agent => {
                agent.* = try ssh.agent.Agent.open(s.gpa, s.io, keys.auth_sock);
                try agent.*.?.identities(ids);
                if (ids.items.len == 0) return error.AgentEmpty;
            },
        }
    }

    /// The jump host failed with `err`: said as such.
    fn jumpFailed(s: *Session, err: anyerror) anyerror {
        const j = &s.jump.?;
        const text = std.fmt.bufPrint(&s.failure_buf, "Jump host {s} ({s}): {s}", .{ j.name, j.address, link_mod.describe(err) }) catch "The jump host failed.";
        s.lock.lockUncancelable(s.io);
        s.jump_failed = true;
        s.failure_buf_len = text.len;
        s.lock.unlock(s.io);
        return err;
    }

    /// On the connection's reading task: waits for the main thread, which
    /// knows the store and can ask the user.
    fn verifyHostKey(ctx: ?*anyopaque, info: ssh.HostKeyInfo) bool {
        const s: *Session = @ptrCast(@alignCast(ctx.?));
        var p: KeyPrompt = .{};
        p.algorithm_len = @min(info.algorithm.len, p.algorithm.len);
        @memcpy(p.algorithm[0..p.algorithm_len], info.algorithm[0..p.algorithm_len]);
        p.fingerprint_len = @min(info.fingerprint.len, p.fingerprint.len);
        @memcpy(p.fingerprint[0..p.fingerprint_len], info.fingerprint[0..p.fingerprint_len]);
        p.address_len = @min(s.checking.len, p.address.len);
        @memcpy(p.address[0..p.address_len], s.checking[0..p.address_len]);
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        s.prompt = p;
        s.answer = null;
        wake.post();
        while (s.answer == null and !s.abandoned) s.cond.waitUncancelable(s.io, &s.lock);
        s.prompt = null;
        return !s.abandoned and s.answer.?;
    }

    /// On the connection's reading task: the server's questions, for the
    /// main thread to show; waits for the answers.
    fn askUser(ctx: ?*anyopaque, gpa: std.mem.Allocator, ch: ssh.Challenge) ?[][]u8 {
        const s: *Session = @ptrCast(@alignCast(ctx.?));
        var q: Questions = .{ .arena = .init(s.gpa), .address = "", .name = "", .instruction = "", .items = &.{}, .serial = 0 };
        defer q.arena.deinit();
        const a = q.arena.allocator();
        q.address = a.dupe(u8, s.checking) catch return null;
        q.name = a.dupe(u8, ch.name) catch return null;
        q.instruction = a.dupe(u8, ch.instruction) catch return null;
        q.items = a.alloc(ssh.Question, ch.questions.len) catch return null;
        for (q.items, ch.questions) |*d, src| d.* = .{ .text = a.dupe(u8, src.text) catch return null, .echo = src.echo };
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        s.questions_serial += 1;
        q.serial = s.questions_serial;
        s.questions = q;
        s.replied = false;
        s.replies = null;
        wake.post();
        while (!s.replied and !s.abandoned) s.cond.waitUncancelable(s.io, &s.lock);
        s.questions = null;
        const got = s.replies;
        s.replies = null;
        if (s.abandoned) {
            if (got) |list| freeReplies(s.gpa, list);
            return null;
        }
        // The connection frees them with its allocator, which is `s.gpa`.
        _ = gpa;
        return got;
    }

    fn freeReplies(gpa: std.mem.Allocator, list: [][]u8) void {
        for (list) |r| {
            std.crypto.secureZero(u8, r);
            gpa.free(r);
        }
        gpa.free(list);
    }

    /// The questions to ask the user, if any. Main thread; good until it
    /// answers them.
    pub fn pendingQuestions(s: *Session) ?*const Questions {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        if (s.replied) return null;
        return if (s.questions) |*q| q else null;
    }

    /// The user's answers, one per question; null when they gave up. Main
    /// thread.
    pub fn answerQuestions(s: *Session, answers: ?[]const []const u8) void {
        var list: ?[][]u8 = null;
        if (answers) |given| copy: {
            const out = s.gpa.alloc([]u8, given.len) catch break :copy;
            var n: usize = 0;
            for (given) |g| {
                out[n] = s.gpa.dupe(u8, g) catch {
                    for (out[0..n]) |r| {
                        std.crypto.secureZero(u8, r);
                        s.gpa.free(r);
                    }
                    s.gpa.free(out);
                    break :copy;
                };
                n += 1;
            }
            list = out;
        }
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        if (s.questions == null) {
            if (list) |l| freeReplies(s.gpa, l);
            return;
        }
        s.replies = list;
        s.replied = true;
        s.cond.broadcast(s.io);
    }

    /// The user's word on the host key. Main thread.
    pub fn answerKey(s: *Session, store: *Store, accept: bool) void {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        const p = s.prompt orelse return;
        if (accept) {
            store.remember(p.addressText(), p.algorithmText(), p.fingerprintText()) catch {};
            store.save();
        }
        s.answer = accept;
        s.cond.broadcast(s.io);
    }

    /// The host key to ask about, if any. A key already trusted is answered
    /// here, without the user. Main thread.
    pub fn pendingPrompt(s: *Session, store: *Store) ?KeyPrompt {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        if (s.prompt == null or s.answer != null) return null;
        const p = &s.prompt.?;
        if (p.trust == null) p.trust = store.trust(p.addressText(), p.algorithmText(), p.fingerprintText());
        if (p.trust.? == .trusted) {
            s.answer = true;
            s.cond.broadcast(s.io);
            return null;
        }
        return p.*;
    }

    /// Moves on from what the thread found. Main thread.
    pub fn poll(s: *Session) void {
        if (s.phase == .connecting) {
            s.lock.lockUncancelable(s.io);
            const done = s.thread_done;
            const err = s.thread_err;
            s.lock.unlock(s.io);
            if (!done) return;
            if (s.thread) |t| t.join();
            s.thread = null;
            if (err) |e| return s.fail(e);
            s.begin() catch |e| s.fail(e);
            return;
        }
        if (s.term) |t| if (t.takeTitle()) |title| {
            if (s.title) |old| s.gpa.free(old);
            s.title = title;
        };
        if (s.term) |t| if (s.files_tab) |f| {
            var buf: [1024]u8 = undefined;
            if (t.folder(&buf)) |dir| f.noteTerminalFolder(dir);
            if (f.takeCd()) |dir| {
                defer s.gpa.free(dir);
                const q = files.types.shellQuote(s.gpa, dir) catch return;
                defer s.gpa.free(q);
                const line = std.fmt.allocPrint(s.gpa, "cd -- {s}\r", .{q}) catch return;
                defer s.gpa.free(line);
                t.send(line);
                s.mode = .terminal;
                s.want_focus = true;
            }
        };
    }

    fn fail(s: *Session, err: anyerror) void {
        s.phase = .failed;
        s.last_err = err;
        s.failure = if (s.jump_failed) s.failure_buf[0..s.failure_buf_len] else link_mod.describe(err);
        // A jump host's password isn't asked for here: it's another host's.
        s.wants_password = !s.jump_failed and switch (err) {
            error.AuthFailed, error.KeyEncrypted, error.WrongPassphrase => true,
            else => false,
        };
        s.wants_passphrase = !s.jump_failed and err == error.KeyEncrypted;
    }

    fn begin(s: *Session) !void {
        const link: Link = switch (s.protocol) {
            .ssh => .{ .ssh = s.conn.? },
            .ftp => .{ .ftp = .{ .host = s.host, .port = s.port, .user = s.user, .password = s.password } },
            .seaweedfs => .{ .seaweedfs = .{ .host = s.host, .port = s.port, .user = s.user, .password = s.password } },
        };
        if (s.protocol == .ssh) {
            const ch = s.shell.?;
            s.term = try TermTab.create(s.gpa, s.io, ch, s.conn.?.banner.items);
            s.shell = null;
            s.monitor = try MonitorTab.create(s.gpa, s.io, s.conn.?);
        }
        s.files_tab = try FilesTab.create(s.gpa, s.io, link, s.start_dir);
        s.phase = .ready;
        s.want_focus = true;
    }

    fn stopTunnels(s: *Session) void {
        for (s.tunnels.items) |t| t.destroy();
        s.tunnels.clearRetainingCapacity();
    }

    /// The forward of rule `id` on this connection, running or not.
    pub fn tunnel(s: *Session, id: u64) ?*Tunnel {
        for (s.tunnels.items) |t| if (t.rule_id == id) return t;
        return null;
    }

    /// Starts `rule` here, unless it runs already. Main thread.
    pub fn startTunnel(s: *Session, rule: store_mod.Forward) !void {
        const conn = s.conn orelse return error.NotConnected;
        if (s.phase != .ready or s.protocol != .ssh) return error.NotConnected;
        for (s.tunnels.items, 0..) |t, i| if (t.rule_id == rule.id) {
            const st = t.snapshot().status;
            if (st != .stopped and st != .failed) return;
            t.destroy();
            _ = s.tunnels.orderedRemove(i);
            break;
        };
        const t = try Tunnel.start(s.gpa, s.io, conn, rule);
        s.tunnels.append(s.gpa, t) catch |e| {
            t.destroy();
            return e;
        };
    }

    /// Stops the forward of rule `id`, in the background. Main thread.
    pub fn stopTunnel(s: *Session, id: u64) void {
        if (s.tunnel(id)) |t| t.stop();
    }

    /// Stops and forgets the forward of a rule that's gone. Main thread.
    pub fn dropTunnel(s: *Session, id: u64) void {
        for (s.tunnels.items, 0..) |t, i| if (t.rule_id == id) {
            _ = s.tunnels.orderedRemove(i);
            t.destroy();
            return;
        };
    }

    /// How many forwards are listening.
    pub fn activeTunnels(s: *Session) usize {
        var n: usize = 0;
        for (s.tunnels.items) |t| {
            if (t.active()) n += 1;
        }
        return n;
    }

    /// The shell or the connection ended, while the tab stays open.
    pub fn ended(s: *Session) bool {
        if (s.term) |t| return t.ended.load(.acquire);
        return false;
    }

    pub fn tabTitle(s: *const Session) []const u8 {
        return s.name;
    }
};

test "tries to connect again wait longer each time, and only network trouble is tried again" {
    try std.testing.expectEqual(1.0, Session.retryDelay(0));
    try std.testing.expectEqual(2.0, Session.retryDelay(1));
    try std.testing.expectEqual(16.0, Session.retryDelay(4));
    try std.testing.expectEqual(30.0, Session.retryDelay(5));
    try std.testing.expectEqual(30.0, Session.retryDelay(400));
    try std.testing.expect(Session.retryable(error.ConnectionRefused));
    try std.testing.expect(Session.retryable(error.NetworkUnreachable));
    try std.testing.expect(!Session.retryable(error.AuthFailed));
    try std.testing.expect(!Session.retryable(error.HostKeyRejected));
    try std.testing.expect(!Session.retryable(null));
}
