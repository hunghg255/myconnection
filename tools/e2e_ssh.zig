//! Checks the protocols against real servers, outside the app. The servers are
//! the throwaway container of tools/testserver; see tools/README.md.
//!
//!     zig build e2e -- 127.0.0.1 "test pass!123"
//!     zig build e2e -- 127.0.0.1 - seaweed 8888 [JWT-SIGNING-KEY]
const std = @import("std");
const ssh = @import("ssh");
const files = @import("files");
const Conn = ssh.Conn;
const Sftp = files.sftp.Sftp;
const Ftp = files.ftp.Ftp;
const Seaweed = files.seaweed.Seaweed;
const remote = files.remote;
const types = files.types;
const scp = files.scp;
const Dir = std.Io.Dir;

var seen_fingerprint: [64]u8 = undefined;
var seen_len: usize = 0;

fn accept(_: ?*anyopaque, info: ssh.HostKeyInfo) bool {
    @memcpy(seen_fingerprint[0..info.fingerprint.len], info.fingerprint);
    seen_len = info.fingerprint.len;
    return true;
}

fn refuse(_: ?*anyopaque, _: ssh.HostKeyInfo) bool {
    return false;
}

const Ctx = struct { gpa: std.mem.Allocator, io: std.Io, host: []const u8, password: []const u8 };

fn say(comptime fmt: []const u8, args: anytype) void {
    std.debug.print(fmt ++ "\n", args);
}

fn connect(x: Ctx, port: u16) !*Conn {
    return Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = port, .user = "testuser", .password = x.password, .verifier = .{ .func = accept } });
}

/// A command's output, through a channel.
fn run(gpa: std.mem.Allocator, conn: *Conn, command: []const u8) ![]u8 {
    const ch = try conn.openSession();
    defer ch.close();
    try ch.exec(command);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = try ch.read(&buf);
        if (n == 0) break;
        try out.appendSlice(gpa, buf[0..n]);
    }
    return out.toOwnedSlice(gpa);
}

fn expectEcho(x: Ctx, conn: *Conn) !void {
    const out = try run(x.gpa, conn, "echo hello-$((40+2))");
    defer x.gpa.free(out);
    if (!std.mem.eql(u8, std.mem.trim(u8, out, "\n"), "hello-42")) {
        say("unexpected output: {s}", .{out});
        return error.WrongOutput;
    }
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 3) {
        say("usage: e2e HOST PASSWORD", .{});
        std.process.exit(2);
    }
    const x: Ctx = .{ .gpa = gpa, .io = io, .host = args[1], .password = args[2] };
    if (args.len > 3 and std.mem.eql(u8, args[3], "stall")) return stall(x);
    if (args.len > 3 and std.mem.eql(u8, args[3], "jump")) return jumpHost(x);
    if (args.len > 3 and std.mem.eql(u8, args[3], "otp")) return twoFactor(x);
    if (args.len > 3 and std.mem.eql(u8, args[3], "keys")) return keyLogin(x);
    if (args.len > 3 and std.mem.eql(u8, args[3], "denied")) return deniedTrees(x);
    if (args.len > 4 and std.mem.eql(u8, args[3], "seaweed")) {
        const port = try std.fmt.parseInt(u16, args[4], 10);
        return seaweedChecks(x, port, if (args.len > 5) args[5] else "");
    }

    // Each server takes one algorithm: connecting proves ours works with it.
    const matrix = [_]struct { port: u16, what: []const u8 }{
        .{ .port = 2222, .what = "defaults" },
        .{ .port = 2301, .what = "aes256-gcm" },
        .{ .port = 2302, .what = "aes128-gcm" },
        .{ .port = 2303, .what = "aes256-ctr + hmac-sha2-256" },
        .{ .port = 2304, .what = "aes128-ctr + hmac-sha2-512" },
        .{ .port = 2305, .what = "aes256-ctr + hmac-sha2-256-etm" },
        .{ .port = 2306, .what = "aes128-ctr + hmac-sha2-512-etm" },
        .{ .port = 2311, .what = "curve25519-sha256" },
        .{ .port = 2312, .what = "ecdh-sha2-nistp256" },
        .{ .port = 2313, .what = "diffie-hellman-group14-sha256" },
        .{ .port = 2321, .what = "ssh-ed25519" },
        .{ .port = 2322, .what = "ecdsa-sha2-nistp256" },
        .{ .port = 2323, .what = "rsa-sha2-256" },
        .{ .port = 2324, .what = "rsa-sha2-512" },
    };
    for (matrix) |m| {
        const conn = connect(x, m.port) catch |err| {
            say("FAIL {s} (port {d}): {s}", .{ m.what, m.port, @errorName(err) });
            return err;
        };
        defer conn.destroy();
        try expectEcho(x, conn);
        const n = conn.negotiated;
        say("ok   {s}: {s}, {s}, {s}, {s}", .{ m.what, n.kex, n.host_key, @tagName(n.cipher), @tagName(n.mac) });
    }
    say("host key seen: {s}", .{seen_fingerprint[0..seen_len]});

    // A wrong password and a refused host key are errors, not hangs.
    if (Conn.connect(gpa, io, .{ .host = x.host, .port = 2222, .user = "testuser", .password = "wrong", .verifier = .{ .func = accept } })) |c| {
        c.destroy();
        return error.WrongPasswordAccepted;
    } else |err| {
        if (err != error.AuthFailed) return err;
        say("ok   a wrong password: {s}", .{@errorName(err)});
    }
    if (Conn.connect(gpa, io, .{ .host = x.host, .port = 2222, .user = "testuser", .password = x.password, .verifier = .{ .func = refuse } })) |c| {
        c.destroy();
        return error.RefusedKeyAccepted;
    } else |err| {
        if (err != error.HostKeyRejected) return err;
        say("ok   a refused host key: {s}", .{@errorName(err)});
    }

    try keyLogin(x);
    try agentLogin(x, init.environ_map.get("SSH_AUTH_SOCK"));
    try shell(x);
    try severalShells(x);
    try interruptWrite(x);
    try interruptRead(x);
    try sessionLimit(x);
    try bigOutput(x, 2222, "plain");
    try bigOutput(x, 2331, "server rekeys each 1 MB");
    try clientRekey(x);
    try idleClose(x);
    try forwarding(x);
    try jumpHost(x);
    try twoFactor(x);
    try stalledHandshake(x);
    try fileProtocols(x);
    say("ALL PASSED", .{});
}

fn loadKey(x: Ctx, name: []const u8, passphrase: []const u8) !ssh.Key {
    var path_buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "src/ssh/testkeys/{s}", .{name});
    const text = try Dir.cwd().readFileAlloc(x.io, path, x.gpa, .limited(64 << 10));
    defer x.gpa.free(text);
    return ssh.userkey.parse(x.gpa, text, passphrase);
}

/// Public key login: each kind of key the test server has in its
/// authorized_keys; a key it lacks, alone and then with the password after.
fn keyLogin(x: Ctx) !void {
    const authorized = [_]struct { name: []const u8, pass: []const u8 = "" }{
        .{ .name = "k_ed" },
        .{ .name = "k_ed_enc", .pass = "pass phrase" },
        .{ .name = "k_ec" },
        .{ .name = "k_rsa" },
        .{ .name = "k_rsa_enc", .pass = "pw" },
        // PuTTY's files of the same keys.
        .{ .name = "k_ed_enc.ppk", .pass = "pp word" },
        .{ .name = "k_ec.ppk" },
        .{ .name = "k_rsa_enc_v2.ppk", .pass = "pp word" },
    };
    for (authorized) |k| {
        var key = try loadKey(x, k.name, k.pass);
        defer key.wipe();
        const conn = Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = 2222, .user = "testuser", .password = "", .keys = &.{key.identity()}, .verifier = .{ .func = accept } }) catch |err| {
            say("FAIL key login with {s}: {s}", .{ k.name, @errorName(err) });
            return err;
        };
        defer conn.destroy();
        try expectEcho(x, conn);
        say("ok   key login: {s}", .{k.name});
    }
    var stranger = try loadKey(x, "k_ec384", "");
    defer stranger.wipe();
    if (Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = 2222, .user = "testuser", .password = "", .keys = &.{stranger.identity()}, .verifier = .{ .func = accept } })) |c| {
        c.destroy();
        return error.StrangerKeyAccepted;
    } else |err| {
        if (err != error.KeyRefused) return err;
        say("ok   a key the server lacks: {s}", .{@errorName(err)});
    }
    const conn = try Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = 2222, .user = "testuser", .password = x.password, .keys = &.{stranger.identity()}, .verifier = .{ .func = accept } });
    defer conn.destroy();
    try expectEcho(x, conn);
    say("ok   a refused key, then the password", .{});
}

/// Login with each key of a running agent, one at a time: the run's
/// ssh-agent holds k_ed, k_ec and k_rsa, and k_ec384, which the server lacks.
fn agentLogin(x: Ctx, sock: ?[]const u8) !void {
    const path = sock orelse {
        say("skip agent login: SSH_AUTH_SOCK isn't set", .{});
        return;
    };
    const agent = try ssh.agent.Agent.open(x.gpa, x.io, path);
    defer agent.destroy();
    var ids: std.ArrayList(ssh.Identity) = .empty;
    defer ids.deinit(x.gpa);
    try agent.identities(&ids);
    var accepted: usize = 0;
    for (ids.items, agent.keys.items[0..ids.items.len]) |id, k| {
        if (Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = 2222, .user = "testuser", .password = "", .keys = &.{id}, .verifier = .{ .func = accept } })) |conn| {
            defer conn.destroy();
            try expectEcho(x, conn);
            accepted += 1;
            say("ok   agent login: {s} ({s})", .{ k.comment, id.algorithms[0] });
        } else |err| {
            if (err != error.KeyRefused) return err;
            say("ok   agent key the server lacks: {s}, {s}", .{ k.comment, @errorName(err) });
        }
    }
    if (accepted == 0) return error.NoAgentKeyAccepted;
    // All of them at once: the first the server takes wins.
    const conn = try Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = 2222, .user = "testuser", .password = "", .keys = ids.items, .verifier = .{ .func = accept } });
    conn.destroy();
    say("ok   agent login with all {d} keys offered", .{ids.items.len});
}

/// `ssh -J`: a second connection through the first's direct-tcpip channel,
/// with a large transfer through both, and the jump host closing under it.
fn jumpHost(x: Ctx) !void {
    const jump = try connect(x, 2222);
    defer jump.destroy();
    const ch = try jump.openDirect("127.0.0.1", 2311, "127.0.0.1", 0);
    const inner = Conn.connectVia(x.gpa, x.io, ch, .{ .host = "127.0.0.1", .port = 2311, .user = "testuser", .password = x.password, .verifier = .{ .func = accept } }) catch |err| {
        say("FAIL jump host: {s}", .{@errorName(err)});
        return err;
    };
    try expectEcho(x, inner);
    const out = try run(x.gpa, inner, "head -c 8000000 /dev/urandom");
    defer x.gpa.free(out);
    if (out.len != 8000000) return error.JumpTransferBroken;
    inner.destroy();
    say("ok   jump host: through 2222 to 2311, a shell and 8 MB", .{});

    // A jump host that goes away takes the inner connection with it.
    const ch2 = try jump.openDirect("127.0.0.1", 2311, "127.0.0.1", 0);
    const inner2 = try Conn.connectVia(x.gpa, x.io, ch2, .{ .host = "127.0.0.1", .port = 2311, .user = "testuser", .password = x.password, .verifier = .{ .func = accept } });
    defer inner2.destroy();
    jump.shutdown();
    var waited: usize = 0;
    while (inner2.alive() and waited < 50) : (waited += 1) try x.io.sleep(.fromMilliseconds(100), .awake);
    if (inner2.alive()) return error.InnerOutlivedJump;
    say("ok   jump host closed: the inner connection ended too", .{});
}

/// A terminal: a PTY, a shell, a resize, typed input.
fn shell(x: Ctx) !void {
    const conn = try connect(x, 2222);
    defer conn.destroy();
    const ch = try conn.openSession();
    defer ch.close();
    try ch.requestPty("xterm-256color", 80, 24, 640, 384);
    try ch.requestShell();
    try ch.windowChange(100, 30, 800, 480);
    try ch.write("stty size; echo $TERM; exit 7\n");
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(x.gpa);
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = try ch.read(&buf);
        if (n == 0) break;
        try out.appendSlice(x.gpa, buf[0..n]);
    }
    if (std.mem.indexOf(u8, out.items, "30 100") == null or std.mem.indexOf(u8, out.items, "xterm-256color") == null) {
        say("shell output: {s}", .{out.items});
        return error.WrongShellOutput;
    }
    const status = ch.waitExit();
    if (status != 7) return error.WrongExitStatus;
    say("ok   shell: PTY, resize, input, exit status {d}", .{status.?});
}

fn openShell(conn: *Conn) !*ssh.Channel {
    const ch = try conn.openSession();
    errdefer ch.close();
    try ch.requestPty("xterm-256color", 80, 24, 640, 384);
    try ch.requestShell();
    return ch;
}

/// Reads until `want` shows up in the output. A channel that ends first fails.
fn expectOutput(gpa: std.mem.Allocator, ch: *ssh.Channel, want: []const u8) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var buf: [4096]u8 = undefined;
    while (std.mem.indexOf(u8, out.items, want) == null) {
        const n = try ch.read(&buf);
        if (n == 0) {
            say("wanted {s}, got: {s}", .{ want, out.items });
            return error.WrongShellOutput;
        }
        try out.appendSlice(gpa, buf[0..n]);
    }
}

/// Terminals on one connection: each its own shell, and closing one, the way
/// the app does with the connection going on, leaves the others working.
fn severalShells(x: Ctx) !void {
    const conn = try connect(x, 2222);
    defer conn.destroy();
    var shells: [3]*ssh.Channel = undefined;
    for (&shells, 0..) |*s, i| {
        errdefer for (shells[0..i]) |o| o.close();
        s.* = try openShell(conn);
    }
    defer shells[0].close();
    defer shells[2].close();
    var closed = false;
    defer if (!closed) shells[1].close();

    // The shell's own PIDs: `$$` differs only if the shells are separate. The
    // sums keep the typed command, which the PTY echoes, from matching.
    for (shells, 0..) |s, i| {
        var line: [64]u8 = undefined;
        try s.write(try std.fmt.bufPrint(&line, "echo shell-$((100+{d}))-$$\n", .{i}));
    }
    var seen: [3][64]u8 = undefined;
    var lens: [3]usize = undefined;
    for (shells, 0..) |s, i| {
        var want: [32]u8 = undefined;
        const prefix = try std.fmt.bufPrint(&want, "shell-{d}-", .{100 + i});
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(x.gpa);
        var buf: [4096]u8 = undefined;
        while (true) {
            const at = std.mem.indexOf(u8, out.items, prefix);
            if (at != null and std.mem.indexOfScalarPos(u8, out.items, at.?, '\r') != null) break;
            const n = try s.read(&buf);
            if (n == 0) return error.WrongShellOutput;
            try out.appendSlice(x.gpa, buf[0..n]);
        }
        const start = std.mem.indexOf(u8, out.items, prefix).? + prefix.len;
        const end = std.mem.indexOfScalarPos(u8, out.items, start, '\r').?;
        lens[i] = end - start;
        @memcpy(seen[i][0..lens[i]], out.items[start..end]);
    }
    const a = seen[0][0..lens[0]];
    const b = seen[1][0..lens[1]];
    const c = seen[2][0..lens[2]];
    if (std.mem.eql(u8, a, b) or std.mem.eql(u8, b, c) or std.mem.eql(u8, a, c)) return error.SameShell;

    shells[1].interrupt();
    shells[1].close();
    closed = true;
    try shells[0].write("echo first-$((1+1))\n");
    try expectOutput(x.gpa, shells[0], "first-2");
    try shells[2].write("echo third-$((1+2))\n");
    try expectOutput(x.gpa, shells[2], "third-3");
    if (!conn.alive()) return error.ConnectionDied;
    try expectEcho(x, conn);
    say("ok   three shells on one connection (PIDs {s}, {s}, {s}); closing one leaves the rest", .{ a, b, c });
}

fn writeUntilStopped(ch: *ssh.Channel, data: []const u8, result: *?anyerror, done: *std.atomic.Value(bool)) void {
    if (ch.write(data)) |_| {
        result.* = null;
    } else |err| result.* = err;
    done.store(true, .release);
}

/// Closing a terminal whose program doesn't read what's typed: `write` is
/// waiting for the server's window, and `interrupt` must get it out.
fn interruptWrite(x: Ctx) !void {
    const conn = try connect(x, 2222);
    defer conn.destroy();
    const ch = try openShell(conn);
    defer ch.close();
    try ch.write("exec sleep 600\n");
    const data = try x.gpa.alloc(u8, 64 << 20);
    defer x.gpa.free(data);
    @memset(data, 'x');
    var result: ?anyerror = null;
    var done: std.atomic.Value(bool) = .init(false);
    const th = try std.Thread.spawn(.{ .stack_size = 256 << 10 }, writeUntilStopped, .{ ch, data, &result, &done });
    // Until the window has run out: nothing's reading at the far end.
    try x.io.sleep(.fromSeconds(2), .awake);
    if (done.load(.acquire)) {
        th.join();
        return error.WriteDidNotBlock;
    }
    ch.interrupt();
    th.join();
    if (result == null) return error.WriteDidNotStop;
    try expectEcho(x, conn);
    say("ok   a write stuck on the window comes back from interrupt: {s}", .{@errorName(result.?)});
}

fn readUntilZero(ch: *ssh.Channel, done: *std.atomic.Value(bool)) void {
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = ch.read(&buf) catch break;
        if (n == 0) break;
    }
    done.store(true, .release);
}

/// Closing a terminal in which a program keeps printing: there's always more
/// to read, and `read` must stop all the same.
fn interruptRead(x: Ctx) !void {
    const conn = try connect(x, 2222);
    defer conn.destroy();
    const ch = try openShell(conn);
    defer ch.close();
    try ch.write("yes\n");
    var done: std.atomic.Value(bool) = .init(false);
    const th = try std.Thread.spawn(.{ .stack_size = 256 << 10 }, readUntilZero, .{ ch, &done });
    try x.io.sleep(.fromSeconds(1), .awake);
    if (done.load(.acquire)) {
        th.join();
        return error.ReadEnded;
    }
    ch.interrupt();
    th.join();
    try expectEcho(x, conn);
    say("ok   a read of endless output comes back from interrupt", .{});
}

/// More sessions than the server allows: refused, with the connection and the
/// sessions there are unharmed, and room again after closing one.
fn sessionLimit(x: Ctx) !void {
    const conn = try connect(x, 2222);
    defer conn.destroy();
    var shells: std.ArrayList(*ssh.Channel) = .empty;
    defer {
        for (shells.items) |ch| ch.close();
        shells.deinit(x.gpa);
    }
    const refused = while (shells.items.len < 64) {
        const ch = openShell(conn) catch |err| break err;
        try shells.append(x.gpa, ch);
    } else return error.NoLimit;
    if (refused != error.ChannelOpenFailed) return refused;
    if (!conn.alive()) return error.ConnectionDied;
    const first = shells.items[0];
    try first.write("echo still-$((2+3))\n");
    try expectOutput(x.gpa, first, "still-5");
    const count = shells.items.len;
    shells.pop().?.close();
    try shells.append(x.gpa, try openShell(conn));
    say("ok   the server's limit of {d} sessions is a refusal, and room comes back", .{count});
}

/// More than the window at once, hashed at both ends; the server's hash comes
/// on the error stream, which proves that stream works too.
fn bigOutput(x: Ctx, port: u16, what: []const u8) !void {
    const conn = try connect(x, port);
    defer conn.destroy();
    const ch = try conn.openSession();
    defer ch.close();
    const mb = 24;
    try ch.exec(std.fmt.comptimePrint("f=$(mktemp); head -c {d}M /dev/urandom > $f; sha256sum < $f >&2; cat $f; rm $f", .{mb}));
    var sha = std.crypto.hash.sha2.Sha256.init(.{});
    var total: usize = 0;
    var buf: [64 << 10]u8 = undefined;
    while (true) {
        const n = try ch.read(&buf);
        if (n == 0) break;
        sha.update(buf[0..n]);
        total += n;
    }
    if (total != mb << 20) {
        say("got {d} bytes", .{total});
        return error.WrongLength;
    }
    var digest: [32]u8 = undefined;
    sha.final(&digest);
    const want = std.fmt.bytesToHex(digest, .lower);
    _ = ch.waitExit();
    if (!std.mem.startsWith(u8, ch.stderrText(), &want)) {
        say("server's checksum: {s}, ours: {s}", .{ ch.stderrText(), want });
        return error.WrongChecksum;
    }
    say("ok   {d} MB down ({s}), checksum matches, {d} key exchange(s)", .{ mb, what, conn.kexes });
    if (port == 2331 and conn.kexes < 3) return error.NoRekeyHappened;
}

/// Client-initiated rekeys under load both ways: a checksum of what was sent.
fn clientRekey(x: Ctx) !void {
    const conn = try Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = 2222, .user = "testuser", .password = x.password, .verifier = .{ .func = accept }, .rekey_after = 1 << 20 });
    defer conn.destroy();
    const ch = try conn.openSession();
    defer ch.close();
    try ch.exec("sha256sum");
    var block: [32 << 10]u8 = undefined;
    for (&block, 0..) |*b, i| b.* = @truncate(i *% 7);
    var sha = std.crypto.hash.sha2.Sha256.init(.{});
    for (0..512) |_| {
        try ch.write(&block);
        sha.update(&block);
    }
    try ch.sendEof();
    var out: [128]u8 = undefined;
    var n: usize = 0;
    while (true) {
        const k = try ch.read(out[n..]);
        if (k == 0) break;
        n += k;
    }
    var digest: [32]u8 = undefined;
    sha.final(&digest);
    const want = std.fmt.bytesToHex(digest, .lower);
    if (!std.mem.startsWith(u8, out[0..n], &want)) {
        say("server's checksum: {s}, ours: {s}", .{ out[0..n], want });
        return error.WrongChecksum;
    }
    if (conn.kexes < 5) return error.NoRekeyHappened;
    say("ok   16 MB up, checksum matches, {d} key exchange(s) we started", .{conn.kexes});
}

/// Port forwarding, within one connection: the server listens for us (a
/// remote forward on a port it chooses), and a direct-tcpip channel to that
/// port comes back to us as a forwarded-tcpip channel. Bytes cross both
/// ways, and stopping the forward closes the server's port.
fn forwarding(x: Ctx) !void {
    const conn = try connect(x, 2222);
    defer conn.destroy();
    const port = try conn.listenRemote("localhost", 0);
    if (port == 0) return error.NoPortChosen;
    const out = try conn.openDirect("127.0.0.1", port, "127.0.0.1", 0);
    defer out.close();
    const in = conn.acceptRemote(port) orelse return error.NoForwardedChannel;
    defer in.close();
    try out.write("ping");
    var buf: [4]u8 = undefined;
    try in.readAll(&buf);
    if (!std.mem.eql(u8, &buf, "ping")) return error.WrongBytes;
    try in.write("pong");
    try out.readAll(&buf);
    if (!std.mem.eql(u8, &buf, "pong")) return error.WrongBytes;
    conn.unlistenRemote("localhost", port);
    if (conn.acceptRemote(port) != null) return error.ForwardStillOpen;
    // The server's port is closed now: a channel to it is refused.
    if (conn.openDirect("127.0.0.1", port, "127.0.0.1", 0)) |ch| {
        ch.close();
        return error.ForwardStillOpen;
    } else |_| {}
    say("ok   forwarding: remote port {d}, direct-tcpip to it came back, both ways; stopped", .{port});
}

/// Closing an idle connection doesn't wait on the blocked read.
fn idleClose(x: Ctx) !void {
    const conn = try connect(x, 2222);
    const started = std.Io.Timestamp.now(x.io, .awake);
    conn.destroy();
    const ms = started.untilNow(x.io, .awake).toMilliseconds();
    if (ms > 3000) {
        say("closing took {d} ms", .{ms});
        return error.SlowClose;
    }
    say("ok   closing an idle connection took {d} ms", .{ms});
}

/// Waits for a server that goes silent mid-session (`docker pause` it during
/// this): keepalives notice, and whoever waits on the channel wakes. Writing
/// and reading threads must both come back.
fn stall(x: Ctx) !void {
    const conn = try Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = 2222, .user = "testuser", .password = x.password, .verifier = .{ .func = accept }, .keepalive = 1 });
    const ch = try conn.openSession();
    try ch.requestPty("xterm-256color", 80, 24, 640, 384);
    try ch.requestShell();
    say("connected: pause the server now", .{});
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = ch.read(&buf) catch break;
        if (n == 0) break;
    }
    const failure = conn.failureOf();
    say("the read came back: {s}", .{if (failure) |f| @errorName(f) else "no failure"});
    const started = std.Io.Timestamp.now(x.io, .awake);
    ch.close();
    conn.destroy();
    say("closed in {d} ms", .{started.untilNow(x.io, .awake).toMilliseconds()});
    if (failure == null or failure.? != error.TimedOut) return error.WrongFailure;
    say("ok   a silent server was noticed, and closing didn't wait on it", .{});
}

/// A server that accepts and then says nothing: the handshake gives up.
fn stalledHandshake(x: Ctx) !void {
    var addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try addr.listen(x.io, .{});
    defer server.deinit(x.io);
    const port = server.socket.address.getPort();
    const started = std.Io.Timestamp.now(x.io, .awake);
    if (Conn.connect(x.gpa, x.io, .{ .host = "127.0.0.1", .port = port, .user = "u", .password = "p", .verifier = .{ .func = accept }, .handshake_timeout = 2 })) |c| {
        c.destroy();
        return error.ConnectedToNothing;
    } else |err| {
        if (err != error.TimedOut) return err;
    }
    const ms = started.untilNow(x.io, .awake).toMilliseconds();
    if (ms > 5000) return error.SlowTimeout;
    say("ok   a silent server timed out after {d} ms", .{ms});
}

const Counter = struct {
    bytes: std.atomic.Value(u64) = .init(0),
    cancel_after: u64 = std.math.maxInt(u64),
    skips: std.atomic.Value(u32) = .init(0),

    fn progress(c: *Counter) types.Progress {
        return .{ .ctx = c, .add_fn = add, .cancelled_fn = cancelled, .skipped_fn = skipped };
    }

    fn skipped(ctx: ?*anyopaque, what: []const u8) void {
        const c: *Counter = @ptrCast(@alignCast(ctx.?));
        _ = c.skips.fetchAdd(1, .monotonic);
        say("     left out: {s}", .{what});
    }

    fn add(ctx: ?*anyopaque, n: u64) void {
        const c: *Counter = @ptrCast(@alignCast(ctx.?));
        _ = c.bytes.fetchAdd(n, .monotonic);
    }

    fn cancelled(ctx: ?*anyopaque) bool {
        const c: *Counter = @ptrCast(@alignCast(ctx.?));
        return c.bytes.load(.monotonic) >= c.cancel_after;
    }
};

const test_dir = ".zig-cache/e2e-files";
const unicode_name = "t\u{1ec7}p tin.txt";

fn sha256OfFile(x: Ctx, path: []const u8) ![64]u8 {
    const file = try Dir.cwd().openFile(x.io, path, .{});
    defer file.close(x.io);
    var sha = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [64 << 10]u8 = undefined;
    var off: u64 = 0;
    while (true) {
        const n = try file.readPositional(x.io, &.{&buf}, off);
        if (n == 0) break;
        sha.update(buf[0..n]);
        off += n;
    }
    var d: [32]u8 = undefined;
    sha.final(&d);
    return std.fmt.bytesToHex(d, .lower);
}

fn writeRandom(x: Ctx, path: []const u8, size: usize) !void {
    const file = try Dir.cwd().createFile(x.io, path, .{});
    defer file.close(x.io);
    var buf: [64 << 10]u8 = undefined;
    var off: usize = 0;
    while (off < size) {
        const n = @min(size - off, buf.len);
        x.io.random(buf[0..n]);
        try file.writePositionalAll(x.io, buf[0..n], off);
        off += n;
    }
}

fn expectSame(x: Ctx, a: []const u8, b: []const u8) !void {
    const ha = try sha256OfFile(x, a);
    const hb = try sha256OfFile(x, b);
    if (!std.mem.eql(u8, &ha, &hb)) {
        say("{s} and {s} differ", .{ a, b });
        return error.FilesDiffer;
    }
}

/// A tree to transfer: a big file, an empty one, a Unicode name, a subfolder.
fn makeTree(x: Ctx, root: []const u8) !void {
    const sub = try std.fmt.allocPrint(x.gpa, "{s}/sub dir", .{root});
    defer x.gpa.free(sub);
    try Dir.cwd().createDirPath(x.io, sub);
    const names = [_]struct { n: []const u8, size: usize }{
        .{ .n = "big.bin", .size = 8 << 20 },
        .{ .n = "empty.txt", .size = 0 },
        .{ .n = unicode_name, .size = 1000 },
        .{ .n = "sub dir/inner.bin", .size = 70000 },
    };
    for (names) |f| {
        const p = try std.fmt.allocPrint(x.gpa, "{s}/{s}", .{ root, f.n });
        defer x.gpa.free(p);
        try writeRandom(x, p, f.size);
    }
}

fn expectTreesSame(x: Ctx, a_root: []const u8, b_root: []const u8) !void {
    for ([_][]const u8{ "big.bin", "empty.txt", unicode_name, "sub dir/inner.bin" }) |n| {
        const a = try std.fmt.allocPrint(x.gpa, "{s}/{s}", .{ a_root, n });
        defer x.gpa.free(a);
        const b = try std.fmt.allocPrint(x.gpa, "{s}/{s}", .{ b_root, n });
        defer x.gpa.free(b);
        try expectSame(x, a, b);
    }
}

fn fsChecks(x: Ctx, fs: remote.Fs, what: []const u8, home: []const u8) !void {
    const gpa = x.gpa;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const src = test_dir ++ "/src";
    const base = try types.join(a, home, try std.fmt.allocPrint(a, "e2e-{s}", .{what}));
    const back = try std.fmt.allocPrint(a, test_dir ++ "/back-{s}", .{what});
    Dir.cwd().deleteTree(x.io, back) catch {};

    // Up and down again, compared byte by byte through checksums.
    const started = std.Io.Timestamp.now(x.io, .awake);
    var up: Counter = .{};
    try remote.uploadTree(fs, gpa, x.io, src, base, up.progress());
    const total = try remote.localSize(gpa, x.io, src, .{});
    if (up.bytes.load(.monotonic) != total) return error.WrongProgress;
    const up_ms = started.untilNow(x.io, .awake).toMilliseconds();

    const listed = try fs.list(a, base);
    var saw_sub = false;
    var saw_unicode = false;
    for (listed) |e| {
        if (std.mem.eql(u8, e.name, "sub dir")) saw_sub = e.is_dir;
        if (std.mem.eql(u8, e.name, unicode_name)) saw_unicode = e.size == 1000;
    }
    if (listed.len != 4 or !saw_sub or !saw_unicode) {
        for (listed) |e| say("  {s} dir={} size={d}", .{ e.name, e.is_dir, e.size });
        return error.WrongListing;
    }

    const dir_entry: types.Entry = .{ .name = "", .is_dir = true };
    if (try remote.remoteSize(fs, gpa, base, dir_entry, .{}) != total) return error.WrongRemoteSize;
    var down: Counter = .{};
    try remote.downloadTree(fs, gpa, x.io, base, back, dir_entry, down.progress());
    if (down.bytes.load(.monotonic) != total) return error.WrongProgress;
    try expectTreesSame(x, src, back);

    // Rename, and a folder that's already there is no failure on upload.
    const renamed = try types.join(a, base, "renamed.txt");
    try fs.rename(try types.join(a, base, "empty.txt"), renamed);
    try remote.uploadTree(fs, gpa, x.io, src, base, .{});

    // A cancelled download keeps the channel usable and leaves no .part file.
    var stop: Counter = .{ .cancel_after = 1 << 20 };
    const partial = test_dir ++ "/partial.bin";
    Dir.cwd().deleteFile(x.io, partial) catch {};
    const big_remote = try types.join(a, base, "big.bin");
    if (remote.downloadTree(fs, gpa, x.io, big_remote, partial, .{ .name = "" }, stop.progress())) {
        return error.NotCancelled;
    } else |err| if (err != error.Cancelled) return err;
    if (Dir.cwd().statFile(x.io, test_dir ++ "/partial.bin.part", .{})) |_| return error.PartLeftBehind else |_| {}
    if (fs.list(a, base)) |_| {} else |err| {
        say("listing after a cancel: {s}", .{@errorName(err)});
        return err;
    }

    // A failure reports, rather than passes.
    if (fs.list(a, "/no/such/place")) |_| return error.ListedNothing else |_| {}
    // A filer answers a removal of nothing with success, as `rm -f` would.
    if (fs != .seaweed) if (fs.remove("/no/such/file")) |_| return error.RemovedNothing else |_| {};

    try remote.removeTree(fs, gpa, base, dir_entry, .{});
    if (fs.isDir(base)) |still| {
        if (still) return error.NotRemoved;
    } else |_| {}
    const secs = @max(@as(f64, @floatFromInt(up_ms)) / 1000, 0.001);
    say("ok   {s}: tree up, listed, down, renamed, cancelled, removed ({d:.1} MB/s up)", .{ what, @as(f64, @floatFromInt(total)) / 1e6 / secs });
}

/// A folder this user can read only part of: what a real server's folder often
/// is, with a service's data owned by root inside it.
const denied_setup =
    \\d=$HOME/e2e-denied; mkdir -p "$d/ok sub" "$d/locked dir"
    \\echo aaa > "$d/a.txt"; echo bbb > "$d/ok sub/b.txt"; echo ccc > "$d/locked dir/c.txt"; echo sss > "$d/secret.txt"
    \\ln -s /no/such/place "$d/dangling"
    \\chmod 000 "$d/locked dir" "$d/secret.txt"
;
const denied_cleanup = "d=$HOME/e2e-denied; chmod -R u+rwx \"$d\"; rm -rf \"$d\"";

fn exists(x: Ctx, path: []const u8) bool {
    return if (Dir.cwd().statFile(x.io, path, .{})) |_| true else |_| false;
}

/// What a download of the folder above must leave behind, whichever protocol
/// fetched it: all it could read, nothing it couldn't, and each left-out item
/// reported.
fn expectPartial(x: Ctx, root: []const u8, c: *const Counter, what: []const u8) !void {
    const present = [_][]const u8{ "a.txt", "ok sub/b.txt" };
    const absent = [_][]const u8{ "secret.txt", "secret.txt.part", "locked dir", "dangling", "dangling.part" };
    for (present) |n| {
        const q = try std.fmt.allocPrint(x.gpa, "{s}/{s}", .{ root, n });
        defer x.gpa.free(q);
        if (!exists(x, q)) {
            say("{s}: {s} is missing", .{ what, n });
            return error.ReadableFileMissing;
        }
    }
    for (absent) |n| {
        const q = try std.fmt.allocPrint(x.gpa, "{s}/{s}", .{ root, n });
        defer x.gpa.free(q);
        if (exists(x, q)) {
            say("{s}: {s} shouldn't be there", .{ what, n });
            return error.UnreadableFileThere;
        }
    }
    const n = c.skips.load(.monotonic);
    if (n != 3) {
        say("{s}: {d} left out, not 3", .{ what, n });
        return error.WrongSkips;
    }
}

/// Over a file system: the folder goes down without what's refused, a refusal
/// of what was asked for itself is an error, and this computer's own failures
/// aren't taken for a server's.
fn deniedFs(x: Ctx, fs: remote.Fs, what: []const u8, home: []const u8, denied: anyerror) !void {
    const gpa = x.gpa;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const base = try types.join(a, home, "e2e-denied");
    const local = try std.fmt.allocPrint(a, test_dir ++ "/denied-{s}", .{what});
    const dir_entry: types.Entry = .{ .name = "", .is_dir = true };

    _ = try remote.remoteSize(fs, gpa, base, dir_entry, .{});
    var c: Counter = .{};
    try remote.downloadTree(fs, gpa, x.io, base, local, dir_entry, c.progress());
    try expectPartial(x, local, &c, what);

    // Asked for directly, there's nothing to go on with.
    const locked_local = try std.fmt.allocPrint(a, "{s}-locked", .{local});
    const locked = try types.join(a, base, "locked dir");
    if (remote.downloadTree(fs, gpa, x.io, locked, locked_local, dir_entry, .{})) |_| return error.DeniedFolderPassed else |err| {
        if (err != denied) return err;
    }
    if (exists(x, locked_local)) return error.EmptyFolderLeft;
    const secret_local = try std.fmt.allocPrint(a, "{s}-secret", .{local});
    const secret = try types.join(a, base, "secret.txt");
    if (remote.downloadTree(fs, gpa, x.io, secret, secret_local, .{ .name = "" }, .{})) |_| return error.DeniedFilePassed else |err| {
        if (err != denied) return err;
    }
    if (exists(x, secret_local) or exists(x, try std.fmt.allocPrint(a, "{s}.part", .{secret_local}))) return error.PartLeftBehind;

    // A folder where a file must land fails here, not there: it stops the
    // transfer, rather than being skipped as the server's refusal.
    const blocked = try std.fmt.allocPrint(a, "{s}-blocked", .{local});
    try Dir.cwd().createDirPath(x.io, try std.fmt.allocPrint(a, "{s}/a.txt/inside", .{blocked}));
    var b: Counter = .{};
    if (remote.downloadTree(fs, gpa, x.io, base, blocked, dir_entry, b.progress())) |_| return error.LocalFailurePassed else |err| switch (err) {
        error.ServerDenied, error.NoSuchFile, error.SftpFailure => return err,
        else => say("     {s}: a local failure stops it: {s}", .{ what, @errorName(err) }),
    }

    // None of that left the connection out of step.
    _ = try fs.list(a, base);
    say("ok   {s}: a partly readable folder, 3 items left out; refusals of what was asked for fail", .{what});
}

fn deniedTrees(x: Ctx) !void {
    const gpa = x.gpa;
    const conn = try connect(x, 2222);
    defer conn.destroy();
    gpa.free(try run(gpa, conn, denied_cleanup));
    gpa.free(try run(gpa, conn, denied_setup));
    defer if (run(gpa, conn, denied_cleanup)) |o| gpa.free(o) else |_| {};
    Dir.cwd().deleteTree(x.io, test_dir) catch {};
    try Dir.cwd().createDirPath(x.io, test_dir);
    defer Dir.cwd().deleteTree(x.io, test_dir) catch {};

    {
        const fs: remote.Fs = .{ .sftp = try Sftp.open(gpa, x.io, conn) };
        defer fs.deinit();
        const home = try fs.home(gpa);
        defer gpa.free(home);
        try deniedFs(x, fs, "sftp", home, error.ServerDenied);
    }
    {
        const fs: remote.Fs = .{ .ftp = try Ftp.connect(gpa, x.io, .{ .host = x.host, .port = 2121, .user = "testuser", .password = x.password }) };
        defer fs.deinit();
        const home = try fs.home(gpa);
        defer gpa.free(home);
        try deniedFs(x, fs, "ftp", home, error.NoSuchFile);
    }

    const base = "/home/testuser/e2e-denied";
    var failure: scp.Failure = .{};
    var c: Counter = .{};
    try scp.download(gpa, x.io, conn, base, test_dir ++ "/denied-scp", c.progress(), &failure);
    try expectPartial(x, test_dir ++ "/denied-scp", &c, "scp");
    failure = .{};
    if (scp.download(gpa, x.io, conn, base ++ "/locked dir", test_dir ++ "/denied-scp-locked", .{}, &failure)) |_| return error.DeniedFolderPassed else |err| {
        if (err != error.ScpRefused) return err;
    }
    if (std.mem.indexOf(u8, failure.text(), "Permission denied") == null) {
        say("scp's failure: \"{s}\"", .{failure.text()});
        return error.WrongFailure;
    }
    say("ok   scp: a partly readable folder, 3 items left out; a refusal of what was asked for fails", .{});
}

fn fileProtocols(x: Ctx) !void {
    const gpa = x.gpa;
    Dir.cwd().deleteTree(x.io, test_dir) catch {};
    try Dir.cwd().createDirPath(x.io, test_dir);
    try makeTree(x, test_dir ++ "/src");

    const conn = try connect(x, 2222);
    defer conn.destroy();

    // SFTP
    {
        const s = try Sftp.open(gpa, x.io, conn);
        const fs: remote.Fs = .{ .sftp = s };
        defer fs.deinit();
        const home = try fs.home(gpa);
        defer gpa.free(home);
        if (!std.mem.eql(u8, home, "/home/testuser")) return error.WrongHome;
        try fsChecks(x, fs, "sftp", home);

        // SCP, checked through SFTP's listing and removal.
        var failure: scp.Failure = .{};
        var up: Counter = .{};
        try scp.upload(gpa, x.io, conn, test_dir ++ "/src", "/home/testuser/e2e-scp", up.progress(), &failure);
        const total = try remote.localSize(gpa, x.io, test_dir ++ "/src", .{});
        if (up.bytes.load(.monotonic) != total) return error.WrongProgress;
        var down: Counter = .{};
        try scp.download(gpa, x.io, conn, "/home/testuser/e2e-scp", test_dir ++ "/back-scp", down.progress(), &failure);
        if (down.bytes.load(.monotonic) != total) return error.WrongProgress;
        try expectTreesSame(x, test_dir ++ "/src", test_dir ++ "/back-scp");
        // A single file, a quote and a space in its name.
        try scp.upload(gpa, x.io, conn, test_dir ++ "/src/empty.txt", "/home/testuser/e2e-scp/it's here.txt", .{}, &failure);
        try scp.download(gpa, x.io, conn, "/home/testuser/e2e-scp/it's here.txt", test_dir ++ "/single.txt", .{}, &failure);
        try expectSame(x, test_dir ++ "/src/empty.txt", test_dir ++ "/single.txt");
        // The server's refusal comes back in its words.
        failure = .{};
        if (scp.download(gpa, x.io, conn, "/no/such/file", test_dir ++ "/nothing", .{}, &failure)) |_| return error.DownloadedNothing else |_| {}
        if (std.mem.indexOf(u8, failure.text(), "No such file") == null) {
            say("scp's failure: \"{s}\"", .{failure.text()});
            return error.WrongFailure;
        }
        try remote.removeTree(fs, gpa, "/home/testuser/e2e-scp", .{ .name = "", .is_dir = true }, .{});
        say("ok   scp: tree up and down, a single file, a refusal in the server's words", .{});
    }

    // FTP
    const f = Ftp.connect(gpa, x.io, .{ .host = x.host, .port = 2121, .user = "testuser", .password = x.password }) catch |err| {
        say("FAIL ftp connect: {s}", .{@errorName(err)});
        return err;
    };
    const fs: remote.Fs = .{ .ftp = f };
    defer fs.deinit();
    const home = try fs.home(gpa);
    defer gpa.free(home);
    say("     ftp home: {s}, mlsd: {}, unix: {}", .{ home, f.mlsd, f.unix });
    try fsChecks(x, fs, "ftp", home);
    if (Ftp.connect(gpa, x.io, .{ .host = x.host, .port = 2121, .user = "testuser", .password = "wrong" })) |bad| {
        bad.deinit();
        return error.WrongPasswordAccepted;
    } else |err| if (err != error.AuthFailed) return err;
    say("ok   ftp: a wrong password refused", .{});
    Dir.cwd().deleteTree(x.io, test_dir) catch {};
    try deniedTrees(x);
}

/// A JWT of the kind a filer with `jwt.filer_signing.key` set checks: HS256,
/// signed with that key, good for an hour.
fn filerJwt(x: Ctx, key: []const u8) ![]u8 {
    const a = x.gpa;
    const enc = std.base64.url_safe_no_pad.Encoder;
    const now = std.Io.Timestamp.now(x.io, .real).toSeconds();
    const header = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    const claims = try std.fmt.allocPrint(a, "{{\"exp\":{d}}}", .{now + 3600});
    defer a.free(claims);
    var h64: [64]u8 = undefined;
    var c64: [64]u8 = undefined;
    const signed = try std.mem.concat(a, u8, &.{ enc.encode(&h64, header), ".", enc.encode(&c64, claims) });
    defer a.free(signed);
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, signed, key);
    var m64: [64]u8 = undefined;
    return std.mem.concat(a, u8, &.{ signed, ".", enc.encode(&m64, &mac) });
}

/// A SeaweedFS filer: `weed server -filer` or `weed filer`, on `port`. With
/// `key`, the filer's `jwt.filer_signing.key`: requests without a token are
/// refused, and ones with a token signed by it let in.
fn seaweedChecks(x: Ctx, port: u16, key: []const u8) !void {
    const gpa = x.gpa;
    Dir.cwd().deleteTree(x.io, test_dir) catch {};
    try Dir.cwd().createDirPath(x.io, test_dir);
    defer Dir.cwd().deleteTree(x.io, test_dir) catch {};
    try makeTree(x, test_dir ++ "/src");

    const token = if (key.len > 0) try filerJwt(x, key) else try gpa.dupe(u8, "");
    defer gpa.free(token);
    if (key.len > 0) {
        if (Seaweed.connect(gpa, x.io, .{ .host = x.host, .port = port })) |bad| {
            bad.deinit();
            return error.NoTokenAccepted;
        } else |err| if (err != error.AuthFailed) return err;
        if (Seaweed.connect(gpa, x.io, .{ .host = x.host, .port = port, .password = "not.a.token" })) |bad| {
            bad.deinit();
            return error.BadTokenAccepted;
        } else |err| if (err != error.AuthFailed) return err;
        say("ok   seaweed: no token and a wrong one refused", .{});
    }

    const w = Seaweed.connect(gpa, x.io, .{ .host = x.host, .port = port, .password = token }) catch |err| {
        say("FAIL seaweed connect: {s}", .{@errorName(err)});
        return err;
    };
    const fs: remote.Fs = .{ .seaweed = w };
    defer fs.deinit();
    const home = try fs.home(gpa);
    defer gpa.free(home);
    try fsChecks(x, fs, "seaweed", home);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    // More than a page of the filer's listing: every entry, each once.
    const many = "/e2e-seaweed-many/a b";
    try fs.mkdir(many);
    if (!try fs.isDir("/e2e-seaweed-many")) return error.NotADir;
    const count = 1234;
    {
        const one = try Dir.cwd().createFile(x.io, test_dir ++ "/one.txt", .{});
        defer one.close(x.io);
        try one.writePositionalAll(x.io, "x", 0);
        for (0..count) |i| {
            const p = try std.fmt.allocPrint(a, many ++ "/f{d:0>5}&?#%.txt", .{i});
            try fs.upload(one, p, .{});
        }
    }
    const listed = try fs.list(a, many);
    if (listed.len != count) {
        say("listed {d} of {d}", .{ listed.len, count });
        return error.WrongListing;
    }
    for (listed, 0..) |e, i| {
        const want = try std.fmt.allocPrint(a, "f{d:0>5}&?#%.txt", .{i});
        if (!std.mem.eql(u8, e.name, want) or e.size != 1 or e.is_dir or e.mtime == 0) {
            say("entry {d}: {s} size={d} dir={} mtime={d}", .{ i, e.name, e.size, e.is_dir, e.mtime });
            return error.WrongListing;
        }
    }
    // A folder with something in it is refused by rmdir, and removed as a tree.
    if (fs.rmdir(many)) |_| return error.RemovedFullFolder else |_| {}
    try remote.removeTree(fs, gpa, "/e2e-seaweed-many", .{ .name = "", .is_dir = true }, .{});
    if (fs.list(a, "/e2e-seaweed-many")) |_| return error.NotRemoved else |err| if (err != error.NoSuchFile) return err;
    say("ok   seaweed: {d} entries over pages, names with & ? # %, a full folder refused, removed", .{count});

    // Another port of SeaweedFS's isn't taken for a filer.
    if (Seaweed.connect(gpa, x.io, .{ .host = x.host, .port = 9333 })) |bad| {
        bad.deinit();
        return error.MasterTakenForFiler;
    } else |err| {
        if (err != error.NotSeaweedFiler and err != error.ConnectionRefused) return err;
        say("ok   seaweed: the master's port isn't a filer ({s})", .{@errorName(err)});
    }
}

const otp_secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

/// What the prompter was asked, and how it answers.
const Asked = struct {
    io: std.Io,
    count: usize = 0,
    last: [128]u8 = undefined,
    last_len: usize = 0,
    /// Answers with the code, or gives up.
    give_up: bool = false,

    fn ask(ctx: ?*anyopaque, gpa: std.mem.Allocator, ch: ssh.Challenge) ?[][]u8 {
        const a: *Asked = @ptrCast(@alignCast(ctx.?));
        a.count += 1;
        const q = if (ch.questions.len > 0) ch.questions[0].text else "";
        a.last_len = @min(q.len, a.last.len);
        @memcpy(a.last[0..a.last_len], q[0..a.last_len]);
        if (a.give_up) return null;
        const out = gpa.alloc([]u8, ch.questions.len) catch return null;
        var key_buf: [64]u8 = undefined;
        const key = ssh.totp.decodeSecret(otp_secret, &key_buf) catch return null;
        const now = std.Io.Timestamp.now(a.io, .real).toMilliseconds();
        var code_buf: [ssh.totp.digits]u8 = undefined;
        const code = ssh.totp.code(key, @divFloor(now, 1000), &code_buf);
        for (out) |*o| o.* = gpa.dupe(u8, code) catch return null;
        return out;
    }
};

/// Two-factor logins through PAM's google-authenticator: port 2341 asks
/// otpuser for the password, then a code (keyboard-interactive alone);
/// port 2342 takes otpkey's key, then asks for a code.
fn twoFactor(x: Ctx) !void {
    var key_buf: [64]u8 = undefined;
    const secret = try ssh.totp.decodeSecret(otp_secret, &key_buf);

    // The password and the code both answered without the user.
    var none: Asked = .{ .io = x.io };
    {
        const conn = Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = 2341, .user = "otpuser", .password = x.password, .totp = secret, .prompter = .{ .ctx = &none, .func = Asked.ask }, .verifier = .{ .func = accept } }) catch |err| {
            say("FAIL password + saved code: {s}", .{@errorName(err)});
            return err;
        };
        defer conn.destroy();
        try expectEcho(x, conn);
        if (none.count != 0) return error.AskedNeedlessly;
        say("ok   password and a code from the saved secret", .{});
    }
    // No secret saved: the code is the user's to give.
    var user: Asked = .{ .io = x.io };
    {
        const conn = try Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = 2341, .user = "otpuser", .password = x.password, .prompter = .{ .ctx = &user, .func = Asked.ask }, .verifier = .{ .func = accept } });
        defer conn.destroy();
        try expectEcho(x, conn);
        if (user.count != 1) return error.NotAsked;
        say("ok   password, then the user's code (asked: \"{s}\")", .{user.last[0..user.last_len]});
    }
    // The user gives up.
    var quit: Asked = .{ .io = x.io, .give_up = true };
    if (Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = 2341, .user = "otpuser", .password = x.password, .prompter = .{ .ctx = &quit, .func = Asked.ask }, .verifier = .{ .func = accept } })) |c| {
        c.destroy();
        return error.LoggedInWithoutCode;
    } else |err| {
        if (err != error.AuthCancelled) return err;
        say("ok   the user closing the question: {s}", .{@errorName(err)});
    }
    // A key, then a code: a partial success, then keyboard-interactive.
    var key = try loadKey(x, "k_ed", "");
    defer key.wipe();
    {
        const conn = Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = 2342, .user = "otpkey", .password = "", .keys = &.{key.identity()}, .totp = secret, .prompter = .{ .ctx = &none, .func = Asked.ask }, .verifier = .{ .func = accept } }) catch |err| {
            say("FAIL key + code: {s}", .{@errorName(err)});
            return err;
        };
        defer conn.destroy();
        try expectEcho(x, conn);
        if (none.count != 0) return error.AskedNeedlessly;
        say("ok   a key, then a code from the saved secret", .{});
    }
    if (Conn.connect(x.gpa, x.io, .{ .host = x.host, .port = 2342, .user = "otpkey", .password = "", .keys = &.{key.identity()}, .verifier = .{ .func = accept } })) |c| {
        c.destroy();
        return error.LoggedInWithoutCode;
    } else |err| {
        if (err != error.MoreAuthNeeded) return err;
        say("ok   a key alone where a code is wanted too: {s}", .{@errorName(err)});
    }
}
