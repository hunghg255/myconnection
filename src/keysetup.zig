//! Moves a host from its password to a key, as `ssh-keygen` and
//! `ssh-copy-id` would: makes a new Ed25519 key in ~/.ssh (or takes one
//! there already), adds its public half to the server's
//! ~/.ssh/authorized_keys over the tab's open connection, checks that a new
//! connection gets in with it, and then saves the host as logging in with it.
const std = @import("std");
const builtin = @import("builtin");
const myzig = @import("myzig");
const ui = myzig.ui;
const ssh = @import("ssh");
const store_mod = @import("store.zig");
const Store = store_mod.Store;
const Session = @import("session.zig").Session;
const keys = @import("keys.zig");
const link_mod = @import("link.zig");
const wake = @import("wake.zig");
const Io = std.Io;

const modes = [_][]const u8{ "Create a new key", "Use a key I have" };

pub const KeySetup = struct {
    dialog: ui.OverlayState = .{},
    session_id: u64 = 0,
    host_id: u64 = 0,
    mode: usize = 0,
    name: ui.TextBuffer = .{},
    passphrase: ui.TextBuffer = .{},
    existing: ui.TextBuffer = .{},
    problem: []const u8 = "",

    // The worker's; read under `lock` once it runs.
    lock: Io.Mutex = .init,
    thread: ?std.Thread = null,
    busy: bool = false,
    finished: bool = false,
    failure: ?anyerror = null,
    step: []const u8 = "",
    /// What it ends with: the key file, as the host saves it (`~/...`).
    key_path: [512]u8 = undefined,
    key_path_len: usize = 0,
    message: [400]u8 = undefined,
    message_len: usize = 0,

    // The worker's input.
    gpa: std.mem.Allocator = undefined,
    io: Io = undefined,
    conn: ?*ssh.Conn = null,
    target_host: [256]u8 = undefined,
    target_host_len: usize = 0,
    target_port: u16 = 22,
    target_user: [128]u8 = undefined,
    target_user_len: usize = 0,
    /// Through a jump host: no check with a new connection.
    direct: bool = true,
    host_key: [1024]u8 = undefined,
    host_key_len: usize = 0,
    pass_copy: [256]u8 = undefined,
    pass_len: usize = 0,
    path_in: [512]u8 = undefined,
    path_in_len: usize = 0,
    new_key: bool = true,

    /// Opens it for the tab `s`, which must be connected.
    pub fn start(k: *KeySetup, s: *Session) void {
        if (k.busy) return k.dialog.show();
        k.session_id = s.id;
        k.host_id = s.host_id;
        k.mode = 0;
        k.passphrase.set("");
        k.existing.set("");
        k.problem = "";
        k.finished = false;
        k.failure = null;
        k.step = "";
        // id_ed25519 is what ssh tries on its own; another name when it's taken.
        k.name.set(if (exists(s.io, "id_ed25519")) "id_ed25519_myconnection" else "id_ed25519");
        k.dialog.show();
    }

    /// Main thread.
    pub fn busyWith(k: *const KeySetup, session_id: u64) bool {
        return k.thread != null and k.session_id == session_id;
    }

    /// Waits for the worker: the caller shut its connection down first.
    pub fn join(k: *KeySetup) void {
        if (k.thread) |t| t.join();
        k.thread = null;
    }

    fn exists(io: Io, name: []const u8) bool {
        const h = keys.home orelse return false;
        var buf: [1024]u8 = undefined;
        const p = std.fmt.bufPrint(&buf, "{s}{c}.ssh{c}{s}", .{ h, std.fs.path.sep, std.fs.path.sep, name }) catch return false;
        const f = Io.Dir.cwd().openFile(io, p, .{}) catch return false;
        f.close(io);
        return true;
    }

    pub fn view(k: *KeySetup, c: *ui.Context, gpa: std.mem.Allocator, store: *Store, sessions: []const *Session) void {
        k.collect(gpa, store);
        const th = c.theme;
        const d = ui.dialog(c, &k.dialog, .{ .width = .{ .px = 460 } }) orelse return;
        defer d.end();
        const h = store.find(k.host_id);
        ui.text(c, c.print("Key Login for {s}", .{if (h) |x| x.label() else "this host"}), .{ .size = 16, .weight = .semibold });

        if (k.busy) {
            ui.row(c, .{ .gap = 8, .align_items = .center });
            ui.spinner(c, .{});
            ui.text(c, k.step, .{ .size = 13, .color = th.muted });
            ui.end(c);
            return;
        }
        if (k.finished) {
            if (k.failure) |_| {
                ui.text(c, k.message[0..k.message_len], .{ .size = 13, .color = th.danger, .wrap = true });
            } else {
                ui.row(c, .{ .gap = 8, .align_items = .center });
                ui.icon(c, "checkmark.circle.fill", .{ .size = 16, .color = th.success });
                ui.text(c, "Done: the host logs in with the key now.", .{ .size = 13, .weight = .semibold });
                ui.end(c);
                ui.text(c, k.message[0..k.message_len], .{ .size = 12, .color = th.muted, .wrap = true });
            }
            ui.row(c, .{ .width = .fill, .justify = .end });
            if (ui.button(c, "Close", .{ .size = 12, .variant = .primary }).clicked) k.dialog.close();
            ui.end(c);
            return;
        }

        ui.text(c, "Adds a key to the server's ~/.ssh/authorized_keys over this connection, checks that it gets in, and saves the host as logging in with it. Password login on the server stays as it is.", .{ .size = 12, .color = th.muted, .wrap = true });
        _ = ui.segmented(c, &modes, &k.mode);
        var submitted = false;
        if (k.mode == 0) {
            ui.text(c, "File name in ~/.ssh", .{ .size = 11, .color = th.muted });
            submitted = ui.textField(c, &k.name, .{ .width = .fill, .size = 13, .label = "File name" }).submitted or submitted;
            ui.text(c, "Passphrase (optional)", .{ .size = 11, .color = th.muted });
            submitted = ui.textField(c, &k.passphrase, .{ .width = .fill, .size = 13, .password = true, .label = "Passphrase", .placeholder = "Kept in the system's credential store" }).submitted or submitted;
        } else {
            ui.text(c, "Private key file", .{ .size = 11, .color = th.muted });
            ui.row(c, .{ .width = .fill, .gap = 8 });
            submitted = ui.textField(c, &k.existing, .{ .width = .fill, .size = 13, .label = "Private key file", .placeholder = "~/.ssh/id_ed25519" }).submitted or submitted;
            if (ui.button(c, "Browse…", .{ .size = 12, .icon = "folder" }).clicked) browse(gpa, &k.existing);
            ui.end(c);
            ui.text(c, "Passphrase (if it has one)", .{ .size = 11, .color = th.muted });
            submitted = ui.textField(c, &k.passphrase, .{ .width = .fill, .size = 13, .password = true, .label = "Passphrase" }).submitted or submitted;
        }
        if (k.problem.len > 0) ui.text(c, k.problem, .{ .size = 12, .color = th.danger, .wrap = true });
        ui.row(c, .{ .width = .fill, .gap = 8, .justify = .end });
        if (ui.button(c, "Cancel", .{ .size = 12 }).clicked) k.dialog.close();
        const go = ui.button(c, "Set Up", .{ .size = 12, .variant = .primary }).clicked;
        ui.end(c);
        if (go or submitted) k.begin(gpa, sessions, store);
    }

    fn browse(gpa: std.mem.Allocator, into: *ui.TextBuffer) void {
        var dir_buf: [1024]u8 = undefined;
        const dir = if (keys.home) |h| std.fmt.bufPrint(&dir_buf, "{s}{c}.ssh", .{ h, std.fs.path.sep }) catch "" else "";
        const chosen = myzig.dialog.open(gpa, .{ .title = "Choose a private key", .button = "Choose", .directory = dir, .show_hidden = true }) catch return;
        const paths = chosen orelse return;
        defer myzig.dialog.freePaths(gpa, paths);
        if (paths.len > 0) into.set(paths[0]);
    }

    fn begin(k: *KeySetup, gpa: std.mem.Allocator, sessions: []const *Session, store: *Store) void {
        var s: ?*Session = null;
        for (sessions) |x| if (x.id == k.session_id) {
            s = x;
        };
        const sess = s orelse {
            k.problem = "The tab is closed.";
            return;
        };
        const conn = sess.conn orelse {
            k.problem = "The tab isn't connected.";
            return;
        };
        if (sess.phase != .ready or sess.ended()) {
            k.problem = "The tab isn't connected. Reconnect it first.";
            return;
        }
        const host = store.find(k.host_id) orelse {
            k.problem = "The host was deleted.";
            return;
        };
        k.new_key = k.mode == 0;
        const path = std.mem.trim(u8, if (k.new_key) k.name.text() else k.existing.text(), " ");
        if (path.len == 0) {
            k.problem = if (k.new_key) "Enter a file name." else "Choose the key file.";
            return;
        }
        if (k.new_key and std.mem.indexOfAny(u8, path, "/\\") != null) {
            k.problem = "Only a name: the key goes in ~/.ssh.";
            return;
        }
        if (path.len > k.path_in.len or k.passphrase.text().len > k.pass_copy.len) {
            k.problem = "That's too long.";
            return;
        }
        @memcpy(k.path_in[0..path.len], path);
        k.path_in_len = path.len;
        const pass = k.passphrase.text();
        @memcpy(k.pass_copy[0..pass.len], pass);
        k.pass_len = pass.len;
        k.target_host_len = copy(&k.target_host, host.host);
        k.target_user_len = copy(&k.target_user, host.user);
        k.target_port = host.port;
        k.direct = host.jump_host == 0;
        k.host_key_len = copy(&k.host_key, conn.host_key orelse "");
        k.gpa = gpa;
        k.io = sess.io;
        k.conn = conn;
        k.problem = "";
        k.busy = true;
        k.finished = false;
        k.failure = null;
        k.step = "Starting…";
        k.thread = std.Thread.spawn(.{ .stack_size = 1 << 20 }, work, .{k}) catch {
            k.busy = false;
            k.problem = "Couldn't start.";
            return;
        };
    }

    fn copy(buf: []u8, s: []const u8) usize {
        const n = @min(buf.len, s.len);
        @memcpy(buf[0..n], s[0..n]);
        return n;
    }

    fn setStep(k: *KeySetup, step: []const u8) void {
        k.lock.lockUncancelable(k.io);
        k.step = step;
        k.lock.unlock(k.io);
        wake.post();
    }

    fn work(k: *KeySetup) void {
        const result = k.run();
        k.lock.lockUncancelable(k.io);
        if (result) |_| {} else |err| {
            k.failure = err;
            if (k.message_len == 0) k.message_len = copy(&k.message, link_mod.describe(err));
        }
        k.finished = true;
        k.lock.unlock(k.io);
        std.crypto.secureZero(u8, &k.pass_copy);
        wake.post();
    }

    fn run(k: *KeySetup) !void {
        const gpa = k.gpa;
        k.message_len = 0;
        const pass = k.pass_copy[0..k.pass_len];
        const home = keys.home orelse return k.fail("There's no home folder to keep keys in.", error.NoHome);

        // 1. The key: made and written, or read.
        var public: []u8 = undefined;
        var key: ssh.Key = undefined;
        if (k.new_key) {
            k.setStep("Making the key…");
            var comment_buf: [160]u8 = undefined;
            const comment = std.fmt.bufPrint(&comment_buf, "myconnection@{s}", .{k.target_host[0..k.target_host_len]}) catch "myconnection";
            var g = try ssh.keygen.generate(gpa, k.io, comment, pass);
            defer g.deinit(gpa);
            const dir = try std.fs.path.join(gpa, &.{ home, ".ssh" });
            defer gpa.free(dir);
            Io.Dir.cwd().createDirPath(k.io, dir) catch {};
            const name = k.path_in[0..k.path_in_len];
            const priv_path = try std.fs.path.join(gpa, &.{ dir, name });
            defer gpa.free(priv_path);
            const pub_path = try std.mem.concat(gpa, u8, &.{ priv_path, ".pub" });
            defer gpa.free(pub_path);
            writeNew(k.io, priv_path, g.private, true) catch |err| return switch (err) {
                error.PathAlreadyExists => k.fail("A file with that name is already in ~/.ssh. Choose another name, or use it as a key you have.", err),
                else => err,
            };
            writeNew(k.io, pub_path, g.public, false) catch {};
            key = try ssh.userkey.parse(gpa, g.private, pass);
            public = try gpa.dupe(u8, g.public);
            var tb: [512]u8 = undefined;
            k.key_path_len = copy(&k.key_path, std.fmt.bufPrint(&tb, "~/.ssh/{s}", .{name}) catch name);
        } else {
            k.setStep("Reading the key…");
            const full = try keys.expand(gpa, k.path_in[0..k.path_in_len]);
            defer gpa.free(full);
            const text = Io.Dir.cwd().readFileAlloc(k.io, full, gpa, .limited(64 << 10)) catch |err| return switch (err) {
                error.FileNotFound => error.KeyFileMissing,
                else => err,
            };
            defer {
                std.crypto.secureZero(u8, text);
                gpa.free(text);
            }
            key = try ssh.userkey.parse(gpa, text, pass);
            public = try ssh.keygen.publicLine(gpa, key.publicBlob(), key.commentText());
            k.key_path_len = copy(&k.key_path, k.path_in[0..k.path_in_len]);
        }
        defer key.wipe();
        defer gpa.free(public);

        // 2. Onto the server, once.
        k.setStep("Adding it to ~/.ssh/authorized_keys on the server…");
        try k.install(public);

        // 3. A new connection gets in with it alone.
        if (k.direct) {
            k.setStep("Checking that the key gets in…");
            const conn = ssh.Conn.connect(gpa, k.io, .{
                .host = k.target_host[0..k.target_host_len],
                .port = k.target_port,
                .user = k.target_user[0..k.target_user_len],
                .password = "",
                .keys = &.{key.identity()},
                .verifier = .{ .ctx = k, .func = sameHostKey },
            }) catch |err| return switch (err) {
                error.KeyRefused => k.fail("The key is in authorized_keys, but the server still refuses it. Its sshd may have PubkeyAuthentication off, or ~/.ssh may be writable by others. The host was left as it was.", err),
                else => err,
            };
            conn.destroy();
        }
        var mb: [400]u8 = undefined;
        k.message_len = copy(&k.message, std.fmt.bufPrint(&mb, "Key: {s}{s}", .{ k.key_path[0..k.key_path_len], if (k.direct) "" else " (not checked with a new connection: the host is behind a jump host)" }) catch "");
    }

    fn fail(k: *KeySetup, text: []const u8, err: anyerror) anyerror {
        k.message_len = copy(&k.message, text);
        return err;
    }

    /// Only the key this tab's connection already checked.
    fn sameHostKey(ctx: ?*anyopaque, info: ssh.HostKeyInfo) bool {
        const k: *KeySetup = @ptrCast(@alignCast(ctx.?));
        return k.host_key_len > 0 and std.mem.eql(u8, info.blob, k.host_key[0..k.host_key_len]);
    }

    /// Appends `line` to authorized_keys unless it's there, keeping the
    /// file's last line whole and the folder private.
    fn install(k: *KeySetup, line: []const u8) !void {
        // The line is base64 and a cleaned comment: nothing a shell reads
        // inside single quotes.
        if (std.mem.indexOfAny(u8, line, "'\n\r\\") != null) return error.BadKey;
        var buf: [2048]u8 = undefined;
        const command = try std.fmt.bufPrint(&buf,
            \\umask 077; mkdir -p ~/.ssh && f=~/.ssh/authorized_keys && touch "$f" && if grep -qxF '{s}' "$f"; then echo present; else {{ if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then echo >> "$f"; fi; echo '{s}' >> "$f" && echo added; }}; fi
        , .{ line, line });
        const ch = try k.conn.?.openSession();
        defer ch.close();
        try ch.exec(command);
        var out: [256]u8 = undefined;
        var n: usize = 0;
        while (n < out.len) {
            const got = try ch.read(out[n..]);
            if (got == 0) break;
            n += got;
        }
        const status = ch.waitExit() orelse 1;
        if (status != 0) {
            var mb: [400]u8 = undefined;
            const why = std.mem.trim(u8, ch.stderrText(), " \r\n");
            return k.fail(std.fmt.bufPrint(&mb, "The server couldn't add the key{s}{s}", .{ if (why.len > 0) ": " else ".", why }) catch "The server couldn't add the key.", error.InstallFailed);
        }
    }

    /// Creates `path`, failing if it's there; private keys readable by the
    /// user alone.
    fn writeNew(io: Io, path: []const u8, data: []const u8, private: bool) !void {
        const perms: Io.File.Permissions = if (builtin.os.tag == .windows or !private) .default_file else .fromMode(0o600);
        const f = try Io.Dir.cwd().createFile(io, path, .{ .exclusive = true, .permissions = perms });
        defer f.close(io);
        var wbuf: [1024]u8 = undefined;
        var w = f.writer(io, &wbuf);
        try w.interface.writeAll(data);
        try w.interface.flush();
    }

    /// Once the worker is done: the host saved with the key. Main thread.
    fn collect(k: *KeySetup, gpa: std.mem.Allocator, store: *Store) void {
        if (k.thread == null) return;
        k.lock.lockUncancelable(k.io);
        const done = k.finished and k.busy;
        k.lock.unlock(k.io);
        if (!done) return;
        k.join();
        k.busy = false;
        if (k.failure != null) return;
        const h = store.find(k.host_id) orelse return;
        var updated = h.*;
        updated.auth = .key;
        updated.key_path = k.key_path[0..k.key_path_len];
        _ = store.put(updated) catch return;
        var buf: [32]u8 = undefined;
        const account = updated.secretAccount(&buf);
        const pass = k.passphrase.text();
        // The secret is the key's passphrase now; the password isn't kept.
        if (pass.len > 0) {
            myzig.secrets.set(gpa, store_mod.secret_service, account, pass) catch {};
        } else {
            _ = myzig.secrets.delete(store_mod.secret_service, account) catch {};
        }
        k.passphrase.set("");
        std.crypto.secureZero(u8, &k.passphrase.buf);
    }
};
