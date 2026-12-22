//! The dialog that makes or edits a host, and the one that asks for a password
//! when none is saved.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const store_mod = @import("store.zig");
const Store = store_mod.Store;
const Host = store_mod.Host;
const settings = @import("settings.zig");
const keys = @import("keys.zig");
const ssh = @import("ssh");

pub const Result = union(enum) {
    none,
    /// Saved. Connect to it when `connect`.
    saved: struct { id: u64, connect: bool },
};

const protocol_labels = [_][]const u8{ "SSH", "FTP", "SeaweedFS" };
/// The usual port of each, in the order of the labels.
const default_ports = [_][]const u8{ "22", "21", "8888" };
const seaweedfs = @backingInt(store_mod.Protocol.seaweedfs);
const auth_labels = [_][]const u8{ "Password", "Key file", "Agent" };

pub const HostForm = struct {
    dialog: ui.OverlayState = .{},
    editing: u64 = 0,
    had_password: bool = false,
    protocol: usize = 0,
    name: ui.TextBuffer = .{},
    group: ui.TextBuffer = .{},
    host: ui.TextBuffer = .{},
    port: ui.TextBuffer = .{},
    user: ui.TextBuffer = .{},
    password: ui.TextBuffer = .{},
    save_password: bool = true,
    /// SSH: a one-time codes' secret (base32), and whether one is saved.
    otp: ui.TextBuffer = .{},
    had_otp: bool = false,
    drop_otp: bool = false,
    /// SSH: `store_mod.Auth`'s order.
    auth: usize = 0,
    key_path: ui.TextBuffer = .{},
    /// SSH: the saved host to go through; 0 for none.
    jump_host: u64 = 0,
    jump_select: ui.SelectState = .{},
    start_dir: ui.TextBuffer = .{},
    tags: ui.TextBuffer = .{},
    /// An index into `store_mod.label_colors`; null for none.
    color: ?usize = null,
    problem: []const u8 = "",

    pub fn startNew(f: *HostForm) void {
        f.editing = 0;
        f.had_password = false;
        f.protocol = 0;
        f.name.set("");
        f.group.set("");
        f.host.set("");
        f.port.set("22");
        f.user.set("root");
        f.password.set("");
        f.save_password = true;
        f.otp.set("");
        f.had_otp = false;
        f.drop_otp = false;
        f.auth = 0;
        f.key_path.set("");
        f.jump_host = 0;
        f.start_dir.set("");
        f.tags.set("");
        f.color = null;
        f.problem = "";
        f.dialog.show();
    }

    pub fn startEdit(f: *HostForm, gpa: std.mem.Allocator, h: Host) void {
        f.editing = h.id;
        var buf: [32]u8 = undefined;
        const saved = myzig.secrets.get(gpa, store_mod.secret_service, h.secretAccount(&buf)) catch null;
        f.had_password = saved != null;
        if (saved) |s| {
            std.crypto.secureZero(u8, s);
            gpa.free(s);
        }
        f.protocol = @backingInt(h.protocol);
        f.name.set(h.name);
        f.group.set(h.group);
        f.host.set(h.host);
        var pb: [8]u8 = undefined;
        f.port.set(std.fmt.bufPrint(&pb, "{d}", .{h.port}) catch "22");
        f.user.set(h.user);
        f.password.set("");
        f.save_password = true;
        f.otp.set("");
        f.drop_otp = false;
        const otp = myzig.secrets.get(gpa, store_mod.secret_service, h.otpAccount(&buf)) catch null;
        f.had_otp = otp != null;
        if (otp) |o| {
            std.crypto.secureZero(u8, o);
            gpa.free(o);
        }
        f.auth = @backingInt(h.auth);
        f.key_path.set(h.key_path);
        f.jump_host = h.jump_host;
        f.start_dir.set(h.start_dir);
        f.tags.set(h.tags);
        f.color = null;
        for (store_mod.label_colors, 0..) |n, k| if (std.mem.eql(u8, n, h.color)) {
            f.color = k;
        };
        f.problem = "";
        f.dialog.show();
    }

    fn field(c: *ui.Context, label: []const u8, buffer: *ui.TextBuffer, opts: ui.TextFieldOptions) ui.TextFieldResult {
        ui.column(c, .{ .width = .fill, .gap = 3 });
        defer ui.end(c);
        ui.text(c, label, .{ .size = 11, .color = c.theme.muted });
        var o = opts;
        o.width = .fill;
        o.size = 13;
        o.label = label;
        return ui.textField(c, buffer, o);
    }

    pub fn view(f: *HostForm, c: *ui.Context, gpa: std.mem.Allocator, store: *Store) Result {
        const th = c.theme;
        const d = ui.dialog(c, &f.dialog, .{ .width = .{ .px = 440 } }) orelse return .none;
        defer d.end();
        ui.text(c, if (f.editing != 0) "Edit Host" else "New Host", .{ .size = 16, .weight = .semibold });
        // The fields scroll in a short window; the buttons stay in view.
        ui.scroll(c, .{ .width = .fill, .max_height = @max(140, c.size.h - 170), .gap = 12, .padding = .{ .right = 10 } });

        const before = f.protocol;
        if (ui.segmented(c, &protocol_labels, &f.protocol) and before != f.protocol) {
            // The usual port follows, unless the user chose another.
            const was = std.mem.trim(u8, f.port.text(), " ");
            var usual = was.len == 0;
            for (default_ports) |p| usual = usual or std.mem.eql(u8, was, p);
            if (usual) f.port.set(default_ports[f.protocol]);
            // A filer has no users of its own; SSH and FTP need one.
            const user = std.mem.trim(u8, f.user.text(), " ");
            if (f.protocol == seaweedfs and std.mem.eql(u8, user, "root")) f.user.set("");
            if (before == seaweedfs and user.len == 0) f.user.set("root");
        }
        if (f.protocol == 1) {
            ui.row(c, .{ .width = .fill, .gap = 6, .align_items = .center });
            ui.icon(c, "exclamationmark.triangle", .{ .size = 13, .frame = 18, .color = th.warning });
            ui.text(c, "FTP sends your password and files unencrypted.", .{ .size = 11, .color = th.warning, .wrap = true });
            ui.end(c);
        } else if (f.protocol == seaweedfs) {
            ui.text(c, "The filer's HTTP API. Write https:// before the address to use TLS. A token alone is sent as a bearer JWT; a user and password as Basic auth, for a proxy in front. Leave both empty if the filer asks for none.", .{ .size = 11, .color = th.muted, .wrap = true });
        }

        ui.row(c, .{ .width = .fill, .gap = 8 });
        ui.column(c, .{ .grow = 1, .width = .fill });
        const a = field(c, if (f.protocol == seaweedfs) "Filer address" else "Host or IP", &f.host, .{ .placeholder = if (f.protocol == seaweedfs) "10.0.0.5 or https://files.example.com" else "203.0.113.10" });
        ui.end(c);
        ui.column(c, .{ .width = .{ .px = 84 } });
        const b = field(c, "Port", &f.port, .{});
        ui.end(c);
        ui.end(c);
        const is_filer = f.protocol == seaweedfs;
        const e = field(c, if (is_filer) "User (optional)" else "User", &f.user, .{ .placeholder = if (is_filer) "" else "root" });
        const with_key = f.protocol == 0 and f.auth == 1;
        const with_agent = f.protocol == 0 and f.auth == 2;
        var key_submitted = false;
        if (f.protocol == 0) {
            ui.column(c, .{ .width = .fill, .gap = 3 });
            ui.text(c, "Log in with", .{ .size = 11, .color = th.muted });
            _ = ui.segmented(c, &auth_labels, &f.auth);
            ui.end(c);
        }
        if (with_key) {
            ui.row(c, .{ .width = .fill, .gap = 8, .align_items = .end });
            ui.column(c, .{ .grow = 1, .width = .fill });
            key_submitted = field(c, "Private key file", &f.key_path, .{ .placeholder = "Empty: the usual keys in ~/.ssh" }).submitted;
            ui.end(c);
            if (ui.button(c, "Browse…", .{ .size = 12, .icon = "folder" }).clicked) f.browse(gpa);
            ui.end(c);
            ui.text(c, "Ed25519, ECDSA or RSA, as ssh-keygen writes it, a PEM .pem or a PuTTY .ppk. The server needs its .pub half in ~/.ssh/authorized_keys.", .{ .size = 11, .color = th.muted, .wrap = true });
        }
        if (f.protocol == 0) f.jumpRow(c, store);
        var g_submitted = false;
        if (with_agent) {
            ui.text(c, "The keys of a running SSH agent: ssh-agent (add keys with ssh-add), Pageant, or Windows' OpenSSH Authentication Agent service. The private keys stay in the agent; hardware keys and certificates it holds work too.", .{ .size = 11, .color = th.muted, .wrap = true });
        } else {
            g_submitted = field(c, if (is_filer) "Token or password (optional)" else if (with_key) "Passphrase (if the key has one)" else "Password", &f.password, .{ .password = true, .placeholder = if (f.had_password) "Saved (leave empty to keep it)" else "" }).submitted;
            _ = ui.checkbox(c, if (with_key) "Save the passphrase in the system's credential store" else "Save the password in the system's credential store", &f.save_password);
        }
        var otp_submitted = false;
        if (f.protocol == 0) {
            otp_submitted = field(c, "2FA secret (optional)", &f.otp, .{ .password = true, .placeholder = if (f.had_otp and !f.drop_otp) "Saved (leave empty to keep it)" else "Base32, as the server's 2FA setup shows it" }).submitted;
            if (f.had_otp) _ = ui.checkbox(c, "Remove the saved 2FA secret", &f.drop_otp);
            ui.text(c, "For servers that ask for a verification code (Google Authenticator and the like): the app makes the code and answers for you. Kept in the system's credential store.", .{ .size = 11, .color = th.muted, .wrap = true });
        }
        const h = field(c, "Name (optional)", &f.name, .{ .placeholder = "My VPS" });
        ui.row(c, .{ .width = .fill, .gap = 8 });
        ui.column(c, .{ .grow = 1, .width = .fill });
        const i = field(c, "Group (optional)", &f.group, .{ .placeholder = "Production" });
        ui.end(c);
        ui.column(c, .{ .grow = 1, .width = .fill });
        const j = field(c, "Start folder (optional)", &f.start_dir, .{ .placeholder = if (is_filer) "/buckets" else "/var/www" });
        ui.end(c);
        ui.end(c);
        const k = field(c, "Tags (optional)", &f.tags, .{ .placeholder = "web, eu, docker" });
        colorRow(c, &f.color);
        ui.end(c);

        if (f.problem.len > 0) ui.text(c, f.problem, .{ .size = 12, .color = th.danger, .wrap = true });

        ui.row(c, .{ .width = .fill, .gap = 8, .justify = .end });
        if (ui.button(c, "Cancel", .{ .size = 12 }).clicked) f.dialog.close();
        const save = ui.button(c, "Save", .{ .size = 12 }).clicked;
        const connect = ui.button(c, "Save and Connect", .{ .size = 12, .variant = .primary }).clicked;
        ui.end(c);

        const enter = otp_submitted or key_submitted or a.submitted or b.submitted or e.submitted or g_submitted or h.submitted or i.submitted or j.submitted or k.submitted;
        if (!save and !connect and !enter) return .none;
        return f.commit(gpa, store, connect or enter);
    }

    /// The saved SSH hosts this one can go through: not itself, nor one that
    /// goes through another (one hop).
    fn jumpRow(f: *HostForm, c: *ui.Context, store: *Store) void {
        var names: [65][]const u8 = undefined;
        var ids: [65]u64 = undefined;
        names[0] = "None: connect directly";
        ids[0] = 0;
        var n: usize = 1;
        var chosen: usize = 0;
        for (store.hosts.items) |h| {
            if (n == names.len) break;
            if (h.protocol != .ssh or h.id == f.editing or h.jump_host != 0) continue;
            names[n] = c.print("{s} ({s}@{s}:{d})", .{ h.label(), h.user, h.host, h.port });
            ids[n] = h.id;
            if (h.id == f.jump_host) chosen = n;
            n += 1;
        }
        ui.column(c, .{ .width = .fill, .gap = 3 });
        defer ui.end(c);
        ui.text(c, "Jump host (optional)", .{ .size = 11, .color = c.theme.muted });
        if (ui.select(c, &chosen, names[0..n], &f.jump_select, .{ .width = .fill, .size = 13, .label = "Jump host" }).changed) f.jump_host = ids[chosen];
        if (n == 1) ui.text(c, "Save the bastion as an SSH host first; then choose it here to reach this server through it (ssh -J).", .{ .size = 11, .color = c.theme.muted, .wrap = true });
    }

    /// The system's file panel, in ~/.ssh, for the key file.
    fn browse(f: *HostForm, gpa: std.mem.Allocator) void {
        var dir_buf: [1024]u8 = undefined;
        const dir = if (keys.home) |h| std.fmt.bufPrint(&dir_buf, "{s}{c}.ssh", .{ h, std.fs.path.sep }) catch "" else "";
        const chosen = myzig.dialog.open(gpa, .{ .title = "Choose a private key", .button = "Choose", .directory = dir, .show_hidden = true }) catch return;
        const paths = chosen orelse return;
        defer myzig.dialog.freePaths(gpa, paths);
        if (paths.len == 0) return;
        // Shown, and kept, as ~/... when under the home folder.
        const p = paths[0];
        if (keys.home) |h| if (h.len > 0 and p.len > h.len + 1 and std.mem.startsWith(u8, p, h) and (p[h.len] == '/' or p[h.len] == '\\')) {
            var buf: [1024]u8 = undefined;
            f.key_path.set(std.fmt.bufPrint(&buf, "~{s}", .{p[h.len..]}) catch p);
            return;
        };
        f.key_path.set(p);
    }

    /// The label colors as swatches, and one for none.
    fn colorRow(c: *ui.Context, chosen: *?usize) void {
        const th = c.theme;
        ui.column(c, .{ .width = .fill, .gap = 3 });
        defer ui.end(c);
        ui.text(c, "Label color", .{ .size = 11, .color = th.muted });
        ui.row(c, .{ .gap = 6, .align_items = .center });
        defer ui.end(c);
        var k: usize = 0;
        while (k <= store_mod.label_colors.len) : (k += 1) {
            const which: ?usize = if (k == 0) null else k - 1;
            const on = chosen.* == which;
            ui.keyed(c, k);
            const color = if (which) |x| settings.labelColor(store_mod.label_colors[x]).? else th.track;
            const it = ui.pressable(c, .{ .width = .{ .px = 20 }, .height = .{ .px = 20 }, .radius = 10, .align_items = .center, .justify = .center, .background = color, .border = if (on) th.text else th.border }, null);
            if (on) ui.icon(c, "checkmark", .{ .size = 10, .color = if (which == null) th.text else .hex(0xffffff) }) else if (which == null) ui.icon(c, "xmark", .{ .size = 9, .color = th.muted });
            ui.end(c);
            ui.tooltip(c, it, if (which) |x| store_mod.label_colors[x] else "none");
            if (it.clicked) chosen.* = which;
        }
    }

    fn commit(f: *HostForm, gpa: std.mem.Allocator, store: *Store, connect: bool) Result {
        const host_name = std.mem.trim(u8, f.host.text(), " ");
        const user = std.mem.trim(u8, f.user.text(), " ");
        if (host_name.len == 0) {
            f.problem = "Enter the server's address.";
            return .none;
        }
        if (user.len == 0 and f.protocol != seaweedfs) {
            f.problem = "Enter the user to log in as.";
            return .none;
        }
        const port = std.fmt.parseInt(u16, std.mem.trim(u8, f.port.text(), " "), 10) catch {
            f.problem = "The port is a number from 1 to 65535.";
            return .none;
        };
        if (port == 0) {
            f.problem = "The port is a number from 1 to 65535.";
            return .none;
        }
        const otp_text = std.mem.trim(u8, f.otp.text(), " ");
        if (f.protocol == 0 and otp_text.len > 0 and !ssh.totp.validSecret(otp_text)) {
            f.problem = "That 2FA secret isn't base32 (letters A to Z and digits 2 to 7, at least 16 of them). Copy it from the server's 2FA setup, not a code.";
            return .none;
        }
        var h: Host = .{
            .id = f.editing,
            .name = std.mem.trim(u8, f.name.text(), " "),
            .group = std.mem.trim(u8, f.group.text(), " "),
            .host = host_name,
            .port = port,
            .user = user,
            .protocol = @fromBackingInt(@intCast(f.protocol)),
            .start_dir = std.mem.trim(u8, f.start_dir.text(), " "),
            .tags = std.mem.trim(u8, f.tags.text(), " ,"),
            .color = if (f.color) |x| store_mod.label_colors[x] else "",
            .auth = if (f.protocol != 0) .password else @enumFromInt(f.auth),
            .jump_host = if (f.protocol == 0) f.jump_host else 0,
            .key_path = if (f.protocol == 0 and f.auth == 1) std.mem.trim(u8, f.key_path.text(), " ") else "",
        };
        // A saved password isn't the key's passphrase, nor the other way.
        var switched = false;
        if (store.find(f.editing)) |old| {
            h.last_used_ms = old.last_used_ms;
            switched = old.auth != h.auth;
        }
        const id = store.put(h) catch {
            f.problem = "Couldn't save the host.";
            return .none;
        };
        h.id = id;
        var buf: [32]u8 = undefined;
        const account = h.secretAccount(&buf);
        _ = gpa;
        if (h.auth == .agent or !f.save_password or (switched and f.password.text().len == 0)) {
            _ = myzig.secrets.delete(store_mod.secret_service, account) catch {};
        } else if (f.password.text().len > 0) {
            myzig.secrets.set(store.gpa, store_mod.secret_service, account, f.password.text()) catch {
                f.problem = "The host is saved, but the system's credential store refused the password.";
                return .none;
            };
        }
        var obuf: [40]u8 = undefined;
        const otp_account = h.otpAccount(&obuf);
        if (h.protocol != .ssh or f.drop_otp) {
            _ = myzig.secrets.delete(store_mod.secret_service, otp_account) catch {};
        } else if (otp_text.len > 0) {
            myzig.secrets.set(store.gpa, store_mod.secret_service, otp_account, otp_text) catch {
                f.problem = "The host is saved, but the system's credential store refused the 2FA secret.";
                return .none;
            };
        }
        std.crypto.secureZero(u8, &f.otp.buf);
        f.otp.set("");
        f.password.set("");
        std.crypto.secureZero(u8, &f.password.buf);
        f.dialog.close();
        return .{ .saved = .{ .id = id, .connect = connect } };
    }
};

/// Asks for the password of a host that has none saved, or a saved one that
/// the server refused.
pub const PasswordPrompt = struct {
    dialog: ui.OverlayState = .{},
    password: ui.TextBuffer = .{},
    remember: bool = true,
    host_id: u64 = 0,
    title: [160]u8 = undefined,
    title_len: usize = 0,

    pub fn start(p: *PasswordPrompt, h: Host) void {
        p.host_id = h.id;
        p.password.set("");
        const t = std.fmt.bufPrint(&p.title, "Password for {s}@{s}", .{ h.user, h.label() }) catch "Password";
        p.title_len = t.len;
        p.dialog.show();
    }

    pub const Answer = struct { host_id: u64, password: []const u8 };

    /// The password when the user gave it, valid for this frame; the caller
    /// connects with it. Saved here when asked.
    pub fn view(p: *PasswordPrompt, c: *ui.Context, store: *Store) ?Answer {
        const d = ui.dialog(c, &p.dialog, .{ .width = .{ .px = 380 } }) orelse return null;
        defer d.end();
        ui.text(c, p.title[0..p.title_len], .{ .size = 15, .weight = .semibold });
        const r = ui.textField(c, &p.password, .{ .password = true, .width = .fill, .label = "Password", .placeholder = "Password" });
        _ = ui.checkbox(c, "Save it, so a click connects next time", &p.remember);
        ui.row(c, .{ .width = .fill, .gap = 8, .justify = .end });
        if (ui.button(c, "Cancel", .{ .size = 12 }).clicked) p.dialog.close();
        const go = ui.button(c, "Connect", .{ .size = 12, .variant = .primary }).clicked;
        ui.end(c);
        if (!go and !r.submitted) return null;
        const pw = p.password.text();
        if (pw.len == 0) return null;
        if (p.remember) if (store.find(p.host_id)) |h| {
            var buf: [32]u8 = undefined;
            myzig.secrets.set(store.gpa, store_mod.secret_service, h.secretAccount(&buf), pw) catch {};
        };
        p.dialog.close();
        // The buffer lives on, with what the caller reads this frame.
        return .{ .host_id = p.host_id, .password = c.print("{s}", .{pw}) };
    }
};
