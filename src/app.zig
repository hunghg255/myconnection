//! The window: the saved hosts on the left, a tab per open connection on the
//! right. A click on a host connects, with its saved password.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const store_mod = @import("store.zig");
const Store = store_mod.Store;
const Host = store_mod.Host;
const session_mod = @import("session.zig");
const Session = session_mod.Session;
const form = @import("host_form.zig");
const wake = @import("wake.zig");
const settings = @import("settings.zig");
const format = @import("format.zig");
const dashboard = @import("dashboard.zig");
const term_tab = @import("term_tab.zig");
const commands = @import("commands.zig");
const snippets_mod = @import("snippets.zig");
const sshconfig = @import("sshconfig.zig");
const importers = @import("importers.zig");
const keys = @import("keys.zig");
const builtin = @import("builtin");
const tunnels_view = @import("tunnels_view.zig");
const keysetup = @import("keysetup.zig");

pub const App = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    store: Store,
    platform: ?*myzig.App = null,
    settings: settings.SettingsView = .{},
    window: ?*myzig.Window = null,
    sessions: std.ArrayList(*Session) = .empty,
    /// The servers' dashboard shows in place of a tab.
    dashboard: bool = false,
    /// Tabs closed while their connect thread was still in the network: freed
    /// once it comes back. Closing a tab never waits on a dead server.
    closing: std.ArrayList(*Session) = .empty,
    next_session: u64 = 1,
    active: usize = 0,
    /// The SSH tabs' terminals side by side.
    grid: bool = false,
    /// In the grid, typing goes to every terminal that takes it.
    broadcasting: bool = false,
    search: ui.TextBuffer = .{},
    form: form.HostForm = .{},
    prompt: form.PasswordPrompt = .{},
    /// What the failed tab's field holds: a new password to try.
    retry_password: ui.TextBuffer = .{},
    menu: ui.Menu = .{},
    delete_alert: ui.OverlayState = .{},
    delete_id: u64 = 0,
    key_alert: ui.OverlayState = .{},
    /// A tab with edited server files not saved, asked about before closing.
    unsaved_alert: ui.OverlayState = .{},
    unsaved_tab: ?*Session = null,
    /// The session whose host key the dialog asks about.
    key_session: u64 = 0,
    /// A server's questions in a login, and the fields that answer them.
    qa_dialog: ui.OverlayState = .{},
    qa_session: u64 = 0,
    qa_serial: u64 = 0,
    qa_fields: [16]ui.TextBuffer = @splat(.{}),
    /// The first field, to take the keyboard when the questions come.
    qa_first: ui.Handle = .{},
    /// Until when to keep asking for that focus: opening clears the focus,
    /// and a dialog closing just before gives its own back when it's gone.
    qa_focus_until: f64 = 0,
    toasts: ui.Toasts = .{},
    palette: ui.CommandState = .{},
    snippets: snippets_mod.SnippetsView = .{},
    tunnels: tunnels_view.TunnelsView = .{},
    key_setup: keysetup.KeySetup = .{},
    /// `~/.ssh/config`, for Import; null when there's no home.
    ssh_config_path: ?[]const u8 = null,

    pub fn deinit(a: *App) void {
        a.releaseKeySetup(null);
        var stuck = false;
        for (a.sessions.items) |s| {
            if (s.stillConnecting()) {
                s.abandon();
                stuck = true;
            } else s.destroy();
        }
        for (a.closing.items) |s| {
            if (s.stillConnecting()) {
                s.abandon();
                stuck = true;
            } else s.destroy();
        }
        // A thread stuck in connect() has no way to be interrupted, and the
        // user closed the app: the process ends now rather than wait for it.
        if (stuck) std.process.exit(0);
        a.sessions.deinit(a.gpa);
        a.closing.deinit(a.gpa);
        a.store.deinit();
    }

    fn sessionForHost(a: *App, id: u64) ?usize {
        for (a.sessions.items, 0..) |s, i| if (s.host_id == id) return i;
        return null;
    }

    /// A click on a host: its tab if it has one, else a new connection.
    fn clickHost(a: *App, h: Host) void {
        if (a.sessionForHost(h.id)) |i| {
            a.show(i);
            return;
        }
        a.openHost(h);
    }

    /// The tab on show, if any.
    pub fn activeSession(a: *App) ?*Session {
        if (a.sessions.items.len == 0) return null;
        return a.sessions.items[@min(a.active, a.sessions.items.len - 1)];
    }

    fn show(a: *App, i: usize) void {
        a.dashboard = false;
        a.active = i;
        a.sessions.items[i].want_focus = true;
    }

    /// Opens a connection with the saved password, or asks for one.
    fn openHost(a: *App, h: Host) void {
        var buf: [32]u8 = undefined;
        const saved = myzig.secrets.get(a.gpa, store_mod.secret_service, h.secretAccount(&buf)) catch null;
        if (saved) |pw| {
            defer {
                std.crypto.secureZero(u8, pw);
                a.gpa.free(pw);
            }
            a.openWith(h, pw);
        } else if (h.protocol == .seaweedfs or (h.protocol == .ssh and h.auth != .password)) {
            // Most filers ask for nothing; one that does says so, and its
            // tab then asks for a token. Most keys have no passphrase; one
            // that does says so, and the tab asks for it.
            a.openWith(h, "");
        } else a.prompt.start(h);
    }

    /// A saved secret, or null; the caller wipes and frees it.
    fn secret(a: *App, account: []const u8) ?[]u8 {
        return myzig.secrets.get(a.gpa, store_mod.secret_service, account) catch null;
    }

    fn wipe(a: *App, s: ?[]u8) void {
        const x = s orelse return;
        std.crypto.secureZero(u8, x);
        a.gpa.free(x);
    }

    fn openWith(a: *App, h: Host, password: []const u8) void {
        // A jump host is another saved host, with its own saved secrets.
        var jump: ?session_mod.JumpHost = null;
        var buf: [40]u8 = undefined;
        var jump_secret: ?[]u8 = null;
        var jump_otp: ?[]u8 = null;
        defer a.wipe(jump_secret);
        defer a.wipe(jump_otp);
        if (h.protocol == .ssh and h.jump_host != 0) if (a.store.find(h.jump_host)) |j| {
            jump_secret = a.secret(j.secretAccount(&buf));
            jump_otp = a.secret(j.otpAccount(&buf));
            jump = .{ .host = j.*, .secret = jump_secret orelse "", .otp = jump_otp orelse "" };
        };
        const otp = if (h.protocol == .ssh) a.secret(h.otpAccount(&buf)) else null;
        defer a.wipe(otp);
        const s = Session.create(a.gpa, a.io, a.next_session, h, password, otp orelse "", jump) catch |err| {
            _ = a.toasts.add(.{ .title = "Couldn't connect", .description = @errorName(err), .kind = .@"error" });
            return;
        };
        a.next_session += 1;
        a.sessions.append(a.gpa, s) catch {
            s.abandon();
            a.closing.append(a.gpa, s) catch {};
            return;
        };
        a.active = a.sessions.items.len - 1;
        if (a.store.find(h.id)) |stored| {
            stored.last_used_ms = std.Io.Timestamp.now(a.io, .real).toMilliseconds();
            a.store.save();
        }
    }

    /// Key setup works over a tab's connection: before that goes, its work
    /// ends (it fails, the connection being shut). All tabs when null.
    fn releaseKeySetup(a: *App, session: ?*Session) void {
        if (a.key_setup.thread == null) return;
        for (a.sessions.items) |s| {
            if (session != null and s != session.?) continue;
            if (!a.key_setup.busyWith(s.id)) continue;
            if (s.conn) |conn| conn.shutdown();
            a.key_setup.join();
            a.key_setup.busy = false;
        }
    }

    /// Opens key setup for a host's connected tab, the active one first.
    fn setUpKeyLogin(a: *App, host_id: u64) void {
        if (a.activeSession()) |s| if (s.host_id == host_id and s.phase == .ready and !s.ended()) return a.key_setup.start(s);
        for (a.sessions.items) |s| if (s.host_id == host_id and s.phase == .ready and !s.ended() and s.protocol == .ssh) return a.key_setup.start(s);
        _ = a.toasts.add(.{ .title = "Connect first", .description = "Key login is set up over an open connection: connect to the host with its password, then try again.", .kind = .info });
    }

    /// Closes tab `i`, asking first if it has edited files not saved.
    fn requestClose(a: *App, i: usize) void {
        const s = a.sessions.items[i];
        if (s.files_tab) |f| if (f.unsaved() > 0) {
            a.unsaved_tab = s;
            a.unsaved_alert.show();
            return;
        };
        a.closeTab(i);
    }

    fn unsavedDialog(a: *App, c: *ui.Context) void {
        const s = a.unsaved_tab orelse return;
        const n = if (s.files_tab) |f| f.unsaved() else 0;
        const q = if (n == 1) "Close the tab with a file not saved?" else c.print("Close the tab with {d} files not saved?", .{n});
        switch (ui.alertDialog(c, &a.unsaved_alert, q, "Changes made in the editor since the last save are lost.", &.{ "Cancel", "Close" })) {
            .chosen => |b| {
                if (b == 1) for (a.sessions.items, 0..) |x, i| if (x == s) {
                    a.closeTab(i);
                    break;
                };
                a.unsaved_tab = null;
            },
            .dismissed => a.unsaved_tab = null,
            .none => {},
        }
    }

    fn closeTab(a: *App, i: usize) void {
        a.releaseKeySetup(a.sessions.items[i]);
        const s = a.sessions.orderedRemove(i);
        if (a.active >= a.sessions.items.len) a.active = a.sessions.items.len -| 1;
        if (s.stillConnecting()) {
            s.abandon();
            a.closing.append(a.gpa, s) catch {};
        } else s.destroy();
    }

    fn reap(a: *App) void {
        var i: usize = 0;
        while (i < a.closing.items.len) {
            const s = a.closing.items[i];
            if (s.stillConnecting()) {
                i += 1;
            } else {
                _ = a.closing.orderedRemove(i);
                s.destroy();
            }
        }
    }

    pub fn view(a: *App, c: *ui.Context) void {
        settings.applyTheme(&a.store, c);
        const th = c.theme;
        for (a.sessions.items) |s| {
            s.poll();
            if (s.files_tab) |f| f.poll();
            if (s.term) |t| {
                t.useColors(a.store.prefs.terminal);
                if (a.store.prefs.log_sessions and !t.log_decided) a.startLog(s, false);
            }
            if (s.autoReconnect(c.time, a.store.prefs.auto_reconnect)) |wait| {
                if (wait == 0) {
                    a.releaseKeySetup(s);
                    s.retryNow();
                } else c.frameIn(@floatCast(@min(wait, 1.0)));
            }
        }
        a.reap();
        a.updateBroadcast();
        tunnels_view.TunnelsView.autoStart(&a.store, a.sessions.items);

        if (c.shortcut(.{ .key = 'w', .ctrl = true, .shift = true }) and a.sessions.items.len > 0) a.requestClose(@min(a.active, a.sessions.items.len - 1));
        if (c.shortcut(.{ .key = ',', .ctrl = true })) a.settings.show();
        if (c.shortcut(.{ .key = 'p', .ctrl = true, .shift = true })) a.palette.toggle();
        if (c.shortcut(.{ .key = 'f', .ctrl = true, .shift = true })) a.findInTerminal();
        for (0..9) |i| {
            if (c.shortcut(.{ .key = @intCast('1' + i), .ctrl = true }) and i < a.sessions.items.len) a.show(i);
        }

        ui.row(c, .{ .width = .fill, .height = .fill, .align_items = .stretch });
        a.sidebar(c);
        _ = c.leaf(.{ .width = .{ .px = 1 }, .height = .fill, .background = th.border }, .none, null);
        ui.column(c, .{ .width = .fill, .height = .fill, .grow = 1, .clip = true });
        if (a.sessions.items.len == 0) {
            a.emptyView(c);
        } else {
            a.tabStrip(c);
            if (a.dashboard and a.sshTabs() > 0) {
                switch (dashboard.view(c, a.sessions.items, &a.store)) {
                    .open => |i| {
                        a.grid = false;
                        a.sessions.items[i].mode = .terminal;
                        a.show(i);
                    },
                    .none => {},
                }
            } else if (a.showsGrid()) a.gridView(c) else if (a.sessions.items.len > 0) a.sessionView(c, a.sessions.items[@min(a.active, a.sessions.items.len - 1)]);
        }
        ui.end(c);
        ui.end(c);

        switch (a.form.view(c, a.gpa, &a.store)) {
            .none => {},
            .saved => |r| if (r.connect) {
                if (a.store.find(r.id)) |h| a.clickHost(h.*);
            },
        }
        if (a.prompt.view(c, &a.store)) |ans| {
            if (a.store.find(ans.host_id)) |h| a.openWith(h.*, ans.password);
        }
        a.unsavedDialog(c);
        switch (ui.alertDialog(c, &a.delete_alert, "Delete this host?", "The saved address and password are removed. The server isn't touched.", &.{ "Cancel", "Delete" })) {
            .chosen => |b| if (b == 1) a.store.remove(a.delete_id),
            else => {},
        }
        a.hostKeyDialog(c);
        a.questionsDialog(c);
        a.settings.view(c, &a.store, a.platform);
        a.snippets.view(c, &a.store);
        a.tunnels.dialogs(c, &a.store, a.sessions.items);
        a.key_setup.view(c, a.gpa, &a.store, a.sessions.items);
        if (commands.view(a, c)) |act| a.run(act);
        _ = ui.toasts(c, &a.toasts);
    }

    fn matches(h: Host, q: []const u8) bool {
        if (q.len == 0) return true;
        return std.ascii.findIgnoreCase(h.name, q) != null or std.ascii.findIgnoreCase(h.host, q) != null or
            std.ascii.findIgnoreCase(h.user, q) != null or std.ascii.findIgnoreCase(h.group, q) != null or
            std.ascii.findIgnoreCase(h.tags, q) != null;
    }

    /// Does what the command palette chose.
    fn run(a: *App, act: commands.Action) void {
        switch (act) {
            .new_host => a.form.startNew(),
            .settings => a.settings.show(),
            .import_ssh_config => a.importSshConfig(),
            .import_putty => a.importPutty(),
            .backup => a.settings.backup.startSave(),
            .find => a.findInTerminal(),
            .dashboard => a.toggleDashboard(),
            .log_start => if (a.activeSession()) |s| a.startLog(s, true),
            .log_stop => if (a.activeSession()) |s| if (s.term) |t| t.stopLog(),
            .logs_folder => settings.openLogsFolder(),
            .restore => a.settings.backup.startRestore(),
            .import_mobaxterm => a.importMobaXterm(),
            .snippets => a.snippets.show(),
            .add_tunnel => if (a.activeSession()) |s| {
                s.mode = .tunnels;
                a.tunnels.startNew(s.host_id, s.id);
            },
            .close_tab => if (a.sessions.items.len > 0) a.requestClose(@min(a.active, a.sessions.items.len - 1)),
            .reconnect => if (a.activeSession()) |s| {
                a.releaseKeySetup(s);
                s.reconnect(null);
            },
            .key_setup => if (a.activeSession()) |s| a.setUpKeyLogin(s.host_id),
            .mode => |m| if (a.activeSession()) |s| {
                s.mode = m;
                s.want_focus = true;
            },
            .connect => |id| if (a.store.find(id)) |h| a.clickHost(h.*),
            .new_session => |id| if (a.store.find(id)) |h| a.openHost(h.*),
            .split => if (a.activeSession()) |cur| if (a.store.find(cur.host_id)) |h| {
                a.openHost(h.*);
                a.grid = true;
            },
            .grid => a.toggleGrid(),
            .broadcast => a.toggleBroadcast(),
            .tab => |i| if (i < a.sessions.items.len) a.show(i),
            .snippet => |i| a.typeSnippet(i),
        }
    }

    /// Types snippet `i` and Enter into the tab's terminal, and shows it.
    fn typeSnippet(a: *App, i: usize) void {
        if (i >= a.store.snippets.items.len) return;
        const s = a.activeSession() orelse return;
        const t = s.term orelse return;
        s.mode = .terminal;
        s.want_focus = true;
        t.send(a.store.snippets.items[i].command);
        t.send("\r");
    }

    /// Adds the hosts of `~/.ssh/config` that aren't saved yet, to the group
    /// "SSH config". Their passwords are asked at the first connection.
    fn importSshConfig(a: *App) void {
        const path = a.ssh_config_path orelse {
            _ = a.toasts.add(.{ .title = "No SSH config", .description = "There's no home folder to look in.", .kind = .@"error" });
            return;
        };
        var arena: std.heap.ArenaAllocator = .init(a.gpa);
        defer arena.deinit();
        const al = arena.allocator();
        const got = sshconfig.importFile(al, a.io, path, &a.store) catch {
            _ = a.toasts.add(.{ .title = "No SSH config", .description = std.fmt.allocPrint(al, "Couldn't read {s}.", .{path}) catch path, .kind = .@"error" });
            return;
        };
        const added = got.added;
        if (added == 0) {
            _ = a.toasts.add(.{ .title = "Nothing new to import", .description = std.fmt.allocPrint(al, "{d} hosts in {s}, all saved already.", .{ got.found, path }) catch "" });
        } else {
            _ = a.toasts.add(.{ .title = std.fmt.allocPrint(al, "Imported {d} hosts", .{added}) catch "Imported", .description = "They're in the group \"SSH config\". A host with an IdentityFile logs in with that key; the others ask for a password the first time.", .kind = .success });
        }
    }

    /// PuTTY's sessions where PuTTY keeps them, or else from a .reg file
    /// exported from regedit.
    fn importPutty(a: *App) void {
        var arena: std.heap.ArenaAllocator = .init(a.gpa);
        defer arena.deinit();
        const al = arena.allocator();
        var found = importers.puttySessions(al, a.io, keys.home) catch importers.Found{ .sessions = &.{} };
        var source: []const u8 = if (builtin.os.tag == .windows) "PuTTY's saved sessions" else "~/.putty/sessions";
        if (found.sessions.len == 0 and found.skipped == 0) {
            const path = a.chooseFile(al, "PuTTY's sessions, exported from regedit (.reg)", &.{"reg"}, keys.home) orelse return;
            found = a.readImport(al, path, .putty) orelse return;
            source = std.fs.path.basename(path);
        }
        a.reportImport(al, importers.save(&a.store, found, "PuTTY"), source);
    }

    /// MobaXterm's bookmarks, from MobaXterm.ini or a .mxtsessions export.
    fn importMobaXterm(a: *App) void {
        var arena: std.heap.ArenaAllocator = .init(a.gpa);
        defer arena.deinit();
        const al = arena.allocator();
        const dir = if (keys.home) |h| (if (builtin.os.tag == .windows) std.fs.path.join(al, &.{ h, "AppData", "Roaming", "MobaXterm" }) catch h else h) else null;
        const path = a.chooseFile(al, "MobaXterm.ini, or sessions exported from MobaXterm (.mxtsessions)", &.{ "ini", "mxtsessions" }, dir) orelse return;
        const found = a.readImport(al, path, .mobaxterm) orelse return;
        a.reportImport(al, importers.save(&a.store, found, "MobaXterm"), std.fs.path.basename(path));
    }

    fn chooseFile(a: *App, al: std.mem.Allocator, title: []const u8, extensions: []const []const u8, dir: ?[]const u8) ?[]const u8 {
        const paths = myzig.dialog.open(a.gpa, .{ .title = title, .button = "Import", .extensions = extensions, .directory = dir orelse "", .show_hidden = true }) catch return null;
        const got = paths orelse return null;
        defer myzig.dialog.freePaths(a.gpa, got);
        if (got.len == 0) return null;
        return al.dupe(u8, got[0]) catch null;
    }

    fn readImport(a: *App, al: std.mem.Allocator, path: []const u8, kind: enum { putty, mobaxterm }) ?importers.Found {
        const data = std.Io.Dir.cwd().readFileAlloc(a.io, path, al, .limited(16 << 20)) catch {
            _ = a.toasts.add(.{ .title = "Couldn't read the file", .description = path, .kind = .@"error" });
            return null;
        };
        return switch (kind) {
            .putty => importers.parsePuttyReg(al, data),
            .mobaxterm => importers.parseMobaXterm(al, data, keys.home),
        } catch {
            _ = a.toasts.add(.{ .title = "Couldn't read the file", .description = "Its text isn't what that program writes.", .kind = .@"error" });
            return null;
        };
    }

    fn reportImport(a: *App, al: std.mem.Allocator, r: importers.Result, source: []const u8) void {
        const others = if (r.skipped > 0) std.fmt.allocPrint(al, " Left out {d} of other kinds (Telnet, RDP, serial...).", .{r.skipped}) catch "" else "";
        if (r.found == 0) {
            _ = a.toasts.add(.{ .title = "No SSH sessions found", .description = std.fmt.allocPrint(al, "None in {s}.{s}", .{ source, others }) catch "" });
        } else if (r.added == 0) {
            _ = a.toasts.add(.{ .title = "Nothing new to import", .description = std.fmt.allocPrint(al, "{d} SSH sessions in {s}, all saved already.{s}", .{ r.found, source, others }) catch "" });
        } else {
            _ = a.toasts.add(.{ .title = std.fmt.allocPrint(al, "Imported {d} hosts", .{r.added}) catch "Imported", .description = std.fmt.allocPrint(al, "From {s}. Each asks for its password the first time.{s}", .{ source, others }) catch "", .kind = .success });
        }
    }

    fn groupsOf(a: *App, al: std.mem.Allocator) []const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        var ungrouped = false;
        for (a.store.hosts.items) |h| {
            if (h.group.len == 0) {
                ungrouped = true;
                continue;
            }
            for (out.items) |g| {
                if (std.mem.eql(u8, g, h.group)) break;
            } else out.append(al, h.group) catch {};
        }
        std.mem.sort([]const u8, out.items, {}, struct {
            fn less(_: void, x: []const u8, y: []const u8) bool {
                return std.ascii.lessThanIgnoreCase(x, y);
            }
        }.less);
        if (ungrouped or out.items.len == 0) out.append(al, "") catch {};
        return out.items;
    }

    fn sidebar(a: *App, c: *ui.Context) void {
        const th = c.theme;
        ui.column(c, .{ .width = .{ .px = 270 }, .height = .fill, .background = th.surface, .clip = true });
        defer ui.end(c);
        ui.row(c, .{ .width = .fill, .padding = .{ .left = 14, .right = 8, .top = 12, .bottom = 8 }, .align_items = .center, .gap = 6 });
        ui.text(c, "Hosts", .{ .size = 15, .weight = .semibold });
        ui.spacer(c);
        const add = ui.button(c, "New Host", .{ .icon = "plus", .size = 11, .variant = .primary });
        if (add.clicked) a.form.startNew();
        const cmd = ui.button(c, "", .{ .icon = "command", .size = 12, .variant = .ghost });
        ui.tooltip(c, cmd, "Commands (Ctrl+Shift+P)");
        if (cmd.clicked) a.palette.show();
        const gear = ui.button(c, "", .{ .icon = "circle.lefthalf.filled", .size = 12, .variant = .ghost });
        ui.tooltip(c, gear, "Settings (Ctrl+,)");
        if (gear.clicked) a.settings.show();
        ui.end(c);
        ui.row(c, .{ .width = .fill, .padding = .{ .left = 10, .right = 10, .bottom = 8 } });
        _ = ui.textField(c, &a.search, .{ .width = .fill, .size = 12, .placeholder = "Search", .label = "Search hosts" });
        ui.end(c);

        const q = a.search.text();
        var shown: usize = 0;
        ui.scroll(c, .{ .width = .fill, .grow = 1, .padding = .{ .left = 8, .right = 8, .bottom = 8 }, .gap = 2 });
        const groups = a.groupsOf(c.alloc());
        for (groups) |g| {
            if (groups.len > 1 or g.len > 0) {
                ui.row(c, .{ .padding = .{ .left = 6, .top = 8, .bottom = 2 }, .gap = 5, .align_items = .center });
                ui.icon(c, "folder", .{ .size = 11, .color = th.muted });
                ui.text(c, if (g.len > 0) g else "Ungrouped", .{ .size = 11, .weight = .semibold, .color = th.muted });
                ui.end(c);
            }
            for (a.store.hosts.items) |h| {
                if (!std.mem.eql(u8, h.group, g) or !matches(h, q)) continue;
                shown += 1;
                a.hostRow(c, h);
            }
        }
        if (shown == 0) {
            const e = ui.empty(c, if (q.len > 0) "No matches" else "No hosts yet", if (q.len > 0) "Try another word." else "Add a server: its address, user and password.", .{});
            e.end();
        }
        ui.end(c);
    }

    fn hostRow(a: *App, c: *ui.Context, h: Host) void {
        const th = c.theme;
        ui.keyed(c, h.id);
        const open_at = a.sessionForHost(h.id);
        const is_active = a.active < a.sessions.items.len and a.sessions.items[a.active].host_id == h.id;
        const row = ui.pressable(c, .{
            .direction = .row,
            .width = .fill,
            .padding = .xy(8, 6),
            .gap = 8,
            .align_items = .center,
            .radius = 6,
            .background = if (is_active) th.accent.alpha(0.14) else null,
        }, th.surface_hover);
        const label = settings.labelColor(h.color);
        _ = c.leaf(.{ .width = .{ .px = 3 }, .height = .{ .px = 26 }, .radius = 2, .background = label }, .none, null);
        ui.icon(c, switch (h.protocol) {
            .ssh => "terminal",
            .ftp => "globe",
            .seaweedfs => "internaldrive",
        }, .{ .size = 15, .color = if (open_at != null) th.success else th.muted });
        ui.column(c, .{ .width = .fill, .grow = 1, .clip = true, .gap = 1 });
        ui.text(c, h.label(), .{ .size = 13, .weight = .medium });
        const where = if (h.user.len > 0) c.print("{s}@{s}:{d}", .{ h.user, h.host, h.port }) else c.print("{s}:{d}", .{ h.host, h.port });
        const via: ?[]const u8 = if (h.jump_host != 0) if (a.store.find(h.jump_host)) |j| j.label() else null else null;
        const shown = if (via) |v| c.print("{s} via {s}", .{ where, v }) else where;
        ui.text(c, shown, .{ .size = 11, .color = th.muted });
        if (h.tags.len > 0) {
            ui.row(c, .{ .gap = 4, .padding = .{ .top = 2 }, .clip = true });
            var it = std.mem.tokenizeAny(u8, h.tags, ",");
            var n: usize = 0;
            while (it.next()) |raw| : (n += 1) {
                const tag = std.mem.trim(u8, raw, " ");
                if (tag.len == 0) continue;
                if (n == 3) {
                    ui.text(c, "…", .{ .size = 10, .color = th.muted });
                    break;
                }
                ui.keyed(c, n);
                ui.badge(c, tag, label orelse th.muted);
            }
            ui.end(c);
        }
        ui.end(c);
        const edit = ui.button(c, "", .{ .icon = "pencil", .size = 10, .variant = .ghost });
        ui.tooltip(c, edit, "Edit");
        ui.end(c);
        if (edit.clicked) {
            a.form.startEdit(a.gpa, h);
        } else if (row.clicked) {
            a.clickHost(h);
        }
        if (ui.contextMenu(c, &a.menu, row)) |m| {
            defer m.end();
            if (m.item("Connect", .{})) a.clickHost(h);
            if (m.item("New Session", .{})) a.openHost(h);
            if (h.protocol == .ssh and m.item("Set Up Key Login…", .{ .icon = "wand.and.stars" })) a.setUpKeyLogin(h.id);
            m.separator();
            if (m.item("Edit…", .{ .icon = "pencil" })) a.form.startEdit(a.gpa, h);
            if (m.item("Duplicate", .{ .icon = "doc.on.doc" })) {
                var copy = h;
                copy.id = 0;
                copy.name = c.print("{s} copy", .{h.label()});
                _ = a.store.put(copy) catch 0;
            }
            m.separator();
            if (m.item("Delete…", .{ .icon = "trash" })) {
                a.delete_id = h.id;
                a.delete_alert.show();
            }
        }
    }

    fn emptyView(a: *App, c: *ui.Context) void {
        const th = c.theme;
        ui.column(c, .{ .width = .fill, .height = .fill, .align_items = .center, .justify = .center, .gap = 10 });
        defer ui.end(c);
        ui.icon(c, "terminal", .{ .size = 40, .color = th.muted });
        ui.text(c, "myconnection", .{ .size = 22, .weight = .semibold });
        ui.text(c, if (a.store.hosts.items.len > 0) "Click a host on the left to connect." else "Add your first server to get started.", .{ .size = 13, .color = th.muted });
        if (a.store.hosts.items.len == 0) {
            ui.row(c, .{ .gap = 8 });
            if (ui.button(c, "New Host", .{ .icon = "plus", .variant = .primary }).clicked) a.form.startNew();
            if (ui.button(c, "Import from SSH Config", .{ .icon = "doc.text" }).clicked) a.importSshConfig();
            ui.end(c);
            ui.row(c, .{ .gap = 8 });
            if (ui.button(c, "Import from PuTTY", .{ .size = 12, .variant = .ghost }).clicked) a.importPutty();
            if (ui.button(c, "Import from MobaXterm…", .{ .size = 12, .variant = .ghost }).clicked) a.importMobaXterm();
            ui.end(c);
        }
        ui.row(c, .{ .gap = 6, .align_items = .center, .padding = .{ .top = 6 } });
        ui.kbd(c, "Ctrl+Shift+P");
        ui.text(c, "for every command", .{ .size = 12, .color = th.muted });
        ui.end(c);
    }

    fn tabStrip(a: *App, c: *ui.Context) void {
        const th = c.theme;
        ui.row(c, .{ .width = .fill, .height = .{ .px = 34 }, .padding = .xy(6, 4), .gap = 4, .scroll = true, .scrollbar = false, .align_items = .stretch, .background = th.surface });
        defer ui.end(c);
        var close: ?usize = null;
        for (a.sessions.items, 0..) |s, i| {
            ui.keyed(c, s.id);
            const is_active = a.active == i;
            const it = ui.pressable(c, .{ .direction = .row, .padding = .{ .left = 10, .right = 3 }, .gap = 6, .align_items = .center, .radius = 5, .background = if (is_active) th.background else null, .border = if (is_active) th.border else null }, if (is_active) null else th.surface_hover);
            const color = switch (s.phase) {
                .connecting => th.warning,
                .failed => if (s.wants_passphrase or s.retry_at != null) th.warning else th.danger,
                .ready => if (s.retry_at != null) th.warning else if (s.ended()) th.muted else th.success,
            };
            _ = c.leaf(.{ .width = .{ .px = 7 }, .height = .{ .px = 7 }, .radius = 4, .background = color }, .none, null);
            if (a.store.find(s.host_id)) |h| if (settings.labelColor(h.color)) |lc| {
                _ = c.leaf(.{ .width = .{ .px = 3 }, .height = .{ .px = 14 }, .radius = 2, .background = lc }, .none, null);
            };
            const live = s.activeTunnels();
            if (live > 0) {
                ui.icon(c, "arrow.triangle.branch", .{ .size = 10, .color = th.accent });
                if (live > 1) ui.text(c, c.print("{d}", .{live}), .{ .size = 10, .color = th.muted });
            }
            ui.text(c, s.tabTitle(), .{ .size = 12, .weight = if (is_active) .medium else .regular, .color = if (is_active) th.text else th.muted });
            if (ui.button(c, "", .{ .icon = "xmark", .size = 9, .variant = .ghost }).clicked) close = i;
            ui.end(c);
            if (it.clicked and close == null) a.show(i);
        }
        if (close) |i| a.requestClose(i);
        if (a.sshTabs() >= 1) {
            ui.spacer(c);
            const d = ui.button(c, "", .{ .icon = "gauge.with.dots.needle.33percent", .size = 11, .variant = if (a.dashboard) .primary else .ghost });
            ui.tooltip(c, d, if (a.dashboard) "Back to the tab" else "All servers at a glance");
            if (d.clicked) a.toggleDashboard();
        }
        if (a.sshTabs() >= 2) {
            const g = ui.button(c, "", .{ .icon = "square.grid.2x2", .size = 11, .variant = if (a.grid and !a.dashboard) .primary else .ghost });
            ui.tooltip(c, g, if (a.grid) "Show one tab" else "Show the terminals side by side");
            if (g.clicked) {
                if (a.dashboard) {
                    a.dashboard = false;
                    if (!a.grid) a.toggleGrid();
                } else a.toggleGrid();
            }
        }
    }

    fn sshTabs(a: *const App) usize {
        var n: usize = 0;
        for (a.sessions.items) |s| {
            if (s.protocol == .ssh) n += 1;
        }
        return n;
    }

    fn showsGrid(a: *const App) bool {
        return a.grid and a.sshTabs() >= 2;
    }

    /// Starts writing `s`'s terminal to a file; `tell`: a toast says where.
    fn startLog(a: *App, s: *Session, tell: bool) void {
        const t = s.term orelse return;
        var buf: [1100]u8 = undefined;
        const dir = settings.logsDir(&buf) orelse {
            t.log_decided = true;
            return;
        };
        const now = std.Io.Timestamp.now(a.io, .real).toSeconds();
        var date_buf: [64]u8 = undefined;
        var fba: std.heap.FixedBufferAllocator = .init(&date_buf);
        const c_arena = fba.allocator();
        var hbuf: [600]u8 = undefined;
        const header = std.fmt.bufPrint(&hbuf, "# {s} ({s}), from {s}\n", .{ s.name, s.address, format.date(c_arena, now) }) catch "";
        t.startLog(dir, s.name, header) catch |e| {
            _ = a.toasts.add(.{ .title = "Couldn't start the log", .description = @errorName(e), .kind = .@"error" });
            return;
        };
        if (tell) _ = a.toasts.add(.{ .title = "Logging this terminal", .description = t.logPath() orelse "", .kind = .success });
    }

    fn logControls(a: *App, c: *ui.Context, s: *Session, t: *term_tab.TermTab) void {
        const th = c.theme;
        if (t.logPath()) |path| {
            ui.row(c, .{ .gap = 4, .align_items = .center });
            _ = c.leaf(.{ .width = .{ .px = 7 }, .height = .{ .px = 7 }, .radius = 3.5, .background = th.danger }, .none, null);
            const open = ui.button(c, "Logging", .{ .size = 11, .variant = .ghost });
            ui.tooltip(c, open, path);
            if (open.clicked) _ = myzig.shell.openPath(path);
            const stop = ui.button(c, "", .{ .size = 11, .icon = "stop.circle", .variant = .ghost });
            ui.tooltip(c, stop, "Stop logging");
            if (stop.clicked) t.stopLog();
            ui.end(c);
        } else {
            const start = ui.button(c, "", .{ .size = 11, .icon = "doc.text", .variant = .ghost });
            ui.tooltip(c, start, "Log this terminal to a file");
            if (start.clicked) a.startLog(s, true);
        }
    }

    fn toggleDashboard(a: *App) void {
        a.dashboard = !a.dashboard;
        if (!a.dashboard) if (a.activeSession()) |s| {
            s.want_focus = true;
        };
    }

    /// The find bar of the terminal in front: the focused grid pane's, or
    /// the active tab's.
    fn findInTerminal(a: *App) void {
        a.dashboard = false;
        const s = a.activeSession() orelse return;
        const t = s.term orelse return;
        if (!a.showsGrid()) s.mode = .terminal;
        t.find();
    }

    pub fn toggleGrid(a: *App) void {
        a.grid = !a.grid;
        if (!a.grid) a.broadcasting = false;
        if (a.activeSession()) |s| s.want_focus = true;
    }

    pub fn toggleBroadcast(a: *App) void {
        if (!a.showsGrid()) {
            a.grid = true;
            a.broadcasting = true;
        } else a.broadcasting = !a.broadcasting;
        if (a.activeSession()) |s| s.want_focus = true;
    }

    /// A terminal that can be typed into.
    fn typable(s: *Session) ?*term_tab.TermTab {
        if (s.protocol != .ssh or s.phase != .ready or s.ended()) return null;
        return s.term;
    }

    /// The terminals that take what's typed into the active one, this frame.
    fn broadcastTargets(a: *App, out: []*term_tab.TermTab) usize {
        var n: usize = 0;
        for (a.sessions.items) |s| {
            if (s.broadcast_skip or n == out.len) continue;
            if (typable(s)) |t| {
                out[n] = t;
                n += 1;
            }
        }
        return n;
    }

    fn updateBroadcast(a: *App) void {
        if (a.broadcasting and !a.showsGrid()) a.broadcasting = false;
        const leader = if (a.broadcasting) if (a.activeSession()) |s| typable(s) else null else null;
        var buf: [term_tab.Broadcast.max]*term_tab.TermTab = undefined;
        const n = if (leader != null) a.broadcastTargets(&buf) else 0;
        term_tab.broadcast.set(a.io, leader, buf[0..n]);
    }

    /// Every SSH tab's terminal, in a grid. The active one has the keyboard.
    fn gridView(a: *App, c: *ui.Context) void {
        const th = c.theme;
        var idx: [64]usize = undefined;
        var n: usize = 0;
        for (a.sessions.items, 0..) |s, i| {
            if (s.protocol == .ssh and n < idx.len) {
                idx[n] = i;
                n += 1;
            }
        }
        const cols: usize = if (n <= 3) n else if (n <= 4) 2 else if (n <= 9) 3 else 4;
        const rows = (n + cols - 1) / cols;
        ui.row(c, .{ .width = .fill, .padding = .xy(8, 5), .gap = 8, .align_items = .center, .background = if (a.broadcasting) th.warning.alpha(0.15) else null });
        if (a.broadcasting) {
            var buf: [term_tab.Broadcast.max]*term_tab.TermTab = undefined;
            const got = a.broadcastTargets(&buf);
            const lead = if (a.activeSession()) |cur| typable(cur) else null;
            var to: usize = if (lead != null) 1 else 0;
            for (buf[0..got]) |t| {
                if (t != lead) to += 1;
            }
            ui.icon(c, "text.cursor", .{ .size = 12, .color = th.warning });
            ui.text(c, c.print("Broadcast: typing goes to {d} of {d} terminals", .{ to, n }), .{ .size = 12, .weight = .medium });
        } else {
            ui.text(c, c.print("{d} terminals", .{n}), .{ .size = 12, .color = th.muted });
        }
        ui.spacer(c);
        if (a.activeSession()) |cur| if (typable(cur) != null) {
            if (a.snippets.button(c, &a.store, true)) |i| a.typeSnippet(i);
        };
        if (ui.button(c, if (a.broadcasting) "Stop Broadcast" else "Broadcast", .{ .size = 11, .icon = "text.cursor", .variant = if (a.broadcasting) .primary else .secondary }).clicked) a.toggleBroadcast();
        if (ui.button(c, "One Tab", .{ .size = 11, .variant = .ghost }).clicked) a.toggleGrid();
        ui.end(c);

        ui.column(c, .{ .width = .fill, .grow = 1, .gap = 4, .padding = .all(4), .clip = true });
        defer ui.end(c);
        var k: usize = 0;
        for (0..rows) |_| {
            ui.row(c, .{ .width = .fill, .grow = 1, .gap = 4, .align_items = .stretch });
            defer ui.end(c);
            for (0..cols) |_| {
                if (k >= n) {
                    _ = c.leaf(.{ .width = .fill, .grow = 1 }, .none, null);
                    continue;
                }
                const i = idx[k];
                k += 1;
                a.gridPane(c, i);
            }
        }
    }

    fn gridPane(a: *App, c: *ui.Context, i: usize) void {
        const th = c.theme;
        const s = a.sessions.items[i];
        const is_active = a.active == i;
        ui.keyed(c, s.id);
        ui.column(c, .{ .width = .fill, .grow = 1, .radius = 6, .clip = true, .border = if (is_active) th.accent else th.border, .background = th.background });
        defer ui.end(c);
        ui.row(c, .{ .width = .fill, .padding = .xy(8, 3), .gap = 6, .align_items = .center, .background = th.surface });
        if (a.store.find(s.host_id)) |h| if (settings.labelColor(h.color)) |lc| {
            _ = c.leaf(.{ .width = .{ .px = 3 }, .height = .{ .px = 12 }, .radius = 2, .background = lc }, .none, null);
        };
        ui.text(c, s.tabTitle(), .{ .size = 11, .weight = if (is_active) .semibold else .regular, .color = if (is_active) th.text else th.muted });
        if (s.title) |t| if (s.phase == .ready) ui.text(c, t, .{ .size = 10, .color = th.muted });
        ui.spacer(c);
        if (a.broadcasting and typable(s) != null) {
            var takes = !s.broadcast_skip;
            if (ui.checkbox(c, "Broadcast", &takes)) {
                s.broadcast_skip = !takes;
                // The keyboard goes back to where it was typing.
                if (a.activeSession()) |cur| cur.want_focus = true;
            }
        }
        const open = ui.button(c, "", .{ .icon = "arrow.up.left.and.arrow.down.right", .size = 9, .variant = .ghost });
        ui.tooltip(c, open, "Show this tab alone");
        if (open.clicked) {
            a.grid = false;
            a.broadcasting = false;
            a.show(i);
        }
        ui.end(c);
        ui.column(c, .{ .width = .fill, .grow = 1, .clip = true, .align_items = .center, .justify = .center, .gap = 8 });
        defer ui.end(c);
        if (s.phase == .ready) if (s.term) |t| {
            if (is_active and s.want_focus and !a.anyDialogOpen()) {
                c.focus = 0;
                s.want_focus = false;
            }
            t.viewWith(c, is_active);
            if (t.focused() and !is_active) a.active = i;
            if (s.ended()) {
                ui.row(c, .{ .gap = 6, .padding = .all(4), .align_items = .center });
                ui.text(c, if (s.retry_at != null) "Reconnecting…" else "Disconnected", .{ .size = 11, .color = th.muted });
                if (ui.button(c, "Reconnect", .{ .size = 10, .icon = "arrow.clockwise" }).clicked) {
                    a.releaseKeySetup(s);
                    s.reconnect(null);
                }
                ui.end(c);
            }
            return;
        };
        switch (s.phase) {
            .connecting => {
                ui.spinner(c, .{ .size = 16 });
                ui.text(c, c.print("Connecting to {s}…", .{s.address}), .{ .size = 12, .color = th.muted });
            },
            else => {
                ui.text(c, if (s.retry_at != null) "Lost the connection; trying again…" else s.failure, .{ .size = 12, .color = th.muted, .wrap = true });
                if (ui.button(c, "Open Tab", .{ .size = 11 }).clicked) {
                    a.grid = false;
                    a.show(i);
                }
            },
        }
    }

    fn sessionView(a: *App, c: *ui.Context, s: *Session) void {
        const th = c.theme;
        switch (s.phase) {
            .connecting => {
                ui.column(c, .{ .width = .fill, .height = .fill, .align_items = .center, .justify = .center, .gap = 12 });
                ui.spinner(c, .{ .size = 22 });
                ui.text(c, c.print("Connecting to {s}…", .{s.address}), .{ .size = 13, .color = th.muted });
                ui.end(c);
            },
            .failed => a.failedView(c, s),
            .ready => {
                if (s.protocol == .ssh) {
                    ui.row(c, .{ .width = .fill, .padding = .xy(8, 5), .gap = 8, .align_items = .center });
                    var mode: usize = @backingInt(s.mode);
                    if (ui.segmented(c, &.{ "Terminal", "Files", "Monitor", "Tunnels" }, &mode)) {
                        s.mode = @fromBackingInt(@intCast(mode));
                        s.want_focus = true;
                    }
                    ui.spacer(c);
                    if (s.mode == .terminal) {
                        if (s.term) |t| a.logControls(c, s, t);
                        if (a.snippets.button(c, &a.store, !s.ended())) |i| a.typeSnippet(i);
                    }
                    if (s.ended()) {
                        if (s.retry_at) |at| {
                            ui.text(c, c.print("Connection lost. Reconnecting in {d} s…", .{@as(u32, @intFromFloat(@ceil(@max(0, at - c.time))))}), .{ .size = 12, .color = th.muted });
                            if (ui.button(c, "Stop", .{ .size = 11 }).clicked) s.stopRetrying();
                            if (ui.button(c, "Reconnect Now", .{ .size = 11, .variant = .primary, .icon = "arrow.clockwise" }).clicked) {
                                a.releaseKeySetup(s);
                                s.reconnect(null);
                            }
                        } else {
                            ui.text(c, if (s.lost()) "Connection lost" else "Disconnected", .{ .size = 12, .color = th.muted });
                            if (ui.button(c, "Reconnect", .{ .size = 11, .variant = .primary, .icon = "arrow.clockwise" }).clicked) {
                                a.releaseKeySetup(s);
                                s.reconnect(null);
                            }
                        }
                    } else if (s.title) |t| {
                        ui.text(c, t, .{ .size = 11, .color = th.muted });
                    }
                    ui.end(c);
                }
                if (s.phase != .ready) return;
                ui.column(c, .{ .width = .fill, .grow = 1, .clip = true });
                switch (s.mode) {
                    .terminal => if (s.term) |t| {
                        // Whatever had the keyboard gives it up: what's typed
                        // next is for the shell.
                        if (s.want_focus and !a.anyDialogOpen()) {
                            c.focus = 0;
                            s.want_focus = false;
                        }
                        t.view(c);
                    },
                    .files => if (s.files_tab) |f| f.view(c),
                    .monitor => if (s.monitor) |m| m.view(c),
                    .tunnels => a.tunnels.view(c, &a.store, s),
                }
                ui.end(c);
            },
        }
    }

    fn anyDialogOpen(a: *const App) bool {
        return a.form.dialog.open or a.prompt.dialog.open or a.delete_alert.open or a.key_alert.open or a.unsaved_alert.open or a.qa_dialog.open or
            a.palette.overlay.open or a.tunnels.anyOpen() or a.key_setup.dialog.open or a.snippets.dialog.open or a.snippets.list.open or a.settings.dialog.open or a.settings.backup.dialog.open;
    }

    fn failedView(a: *App, c: *ui.Context, s: *Session) void {
        const th = c.theme;
        ui.column(c, .{ .width = .fill, .height = .fill, .align_items = .center, .justify = .center, .gap = 12, .padding = .all(24) });
        defer ui.end(c);
        if (s.wants_passphrase) {
            ui.text(c, c.print("Unlock the key for {s}", .{s.address}), .{ .size = 15, .weight = .semibold });
        } else if (s.retry_at != null) {
            ui.icon(c, "arrow.clockwise", .{ .size = 28, .color = th.warning });
            ui.text(c, c.print("Lost the connection to {s}", .{s.address}), .{ .size = 15, .weight = .semibold });
        } else {
            ui.icon(c, "exclamationmark.triangle", .{ .size = 28, .color = th.danger });
            ui.text(c, c.print("Couldn't connect to {s}", .{s.address}), .{ .size = 15, .weight = .semibold });
        }
        ui.column(c, .{ .width = .{ .px = 420 }, .align_items = .center });
        ui.text(c, s.failure, .{ .size = 13, .color = th.muted, .wrap = s.failure.len > 60 });
        ui.end(c);
        if (s.retry_at) |at| {
            ui.text(c, c.print("Trying again in {d} s (try {d})…", .{ @as(u32, @intFromFloat(@ceil(@max(0, at - c.time)))), s.retries + 1 }), .{ .size = 12, .color = th.muted });
            ui.row(c, .{ .gap = 8 });
            if (ui.button(c, "Stop", .{ .size = 12 }).clicked) s.stopRetrying();
            if (ui.button(c, "Try Now", .{ .size = 12, .variant = .primary, .icon = "arrow.clockwise" }).clicked) s.reconnect(null);
            ui.end(c);
            return;
        }
        if (s.wants_password) {
            const key = s.auth == .key;
            const r = ui.textField(c, &a.retry_password, .{ .password = true, .width = .{ .px = 280 }, .label = if (key) "Passphrase" else "Password", .placeholder = if (key) "The key's passphrase" else "Try another password" });
            const pw = a.retry_password.text();
            const go = ui.button(c, "Connect and Save", .{ .size = 12, .variant = .primary, .disabled = pw.len == 0 }).clicked;
            if ((go or r.submitted) and pw.len > 0) {
                if (a.store.find(s.host_id)) |h| {
                    var buf: [32]u8 = undefined;
                    myzig.secrets.set(a.gpa, store_mod.secret_service, h.secretAccount(&buf), pw) catch {};
                }
                s.reconnect(pw);
                a.retry_password.set("");
            }
        } else if (ui.button(c, "Try Again", .{ .size = 12, .variant = .primary, .icon = "arrow.clockwise" }).clicked) s.reconnect(null);
    }

    /// Asks about the first host key that needs an answer; answers the rest of
    /// them on its own when the store already trusts them.
    fn hostKeyDialog(a: *App, c: *ui.Context) void {
        var asking: ?*Session = null;
        var prompt: session_mod.KeyPrompt = undefined;
        for (a.sessions.items) |s| {
            const p = s.pendingPrompt(&a.store) orelse continue;
            if (asking == null) {
                asking = s;
                prompt = p;
            }
        }
        for (a.closing.items) |s| _ = s.pendingPrompt(&a.store);
        const s = asking orelse {
            if (a.key_alert.open) a.key_alert.close();
            return;
        };
        if (a.key_session != s.id or !a.key_alert.open) {
            a.key_session = s.id;
            a.key_alert.show();
        }
        const changed = prompt.trust.? == .changed;
        const title = if (changed) "The server's key has CHANGED" else "Trust this server?";
        const detail = if (changed)
            c.print("{s} isn't presenting the key you trusted before. It may have been reinstalled, or someone may be intercepting the connection: your password would go to them. Only continue if you know why it changed.\n\n{s}\n{s}", .{ prompt.addressText(), prompt.algorithmText(), prompt.fingerprintText() })
        else
            c.print("This is the first connection to {s}. To be sure it's your server, compare this fingerprint with the one your provider shows.\n\n{s}\n{s}", .{ prompt.addressText(), prompt.algorithmText(), prompt.fingerprintText() });
        // The last button is what Enter presses: for a changed key, the safe one.
        const buttons: []const []const u8 = if (changed) &.{ "Trust the New Key", "Disconnect" } else &.{ "Cancel", "Trust and Connect" };
        const trust_button: usize = if (changed) 0 else 1;
        switch (ui.alertDialog(c, &a.key_alert, title, detail, buttons)) {
            .none => {},
            .chosen => |b| s.answerKey(&a.store, b == trust_button),
            .dismissed => s.answerKey(&a.store, false),
        }
    }

    fn clearAnswers(a: *App) void {
        for (&a.qa_fields) |*f| {
            std.crypto.secureZero(u8, &f.buf);
            f.set("");
        }
    }

    /// What a server asks in a login beyond the password and a saved
    /// secret's code: a code to type, a question, one field each.
    fn questionsDialog(a: *App, c: *ui.Context) void {
        var asking: ?*Session = null;
        var q: *const session_mod.Questions = undefined;
        for (a.sessions.items) |s| if (s.pendingQuestions()) |x| {
            asking = s;
            q = x;
            break;
        };
        const s = asking orelse {
            if (a.qa_dialog.open) a.qa_dialog.close();
            return;
        };
        if (a.qa_session != s.id or a.qa_serial != q.serial) {
            a.qa_session = s.id;
            a.qa_serial = q.serial;
            a.clearAnswers();
            a.qa_dialog.show();
            a.qa_focus_until = c.time + 0.6;
        } else if (!a.qa_dialog.open) {
            // Closed with Escape or a click outside: the user gave up.
            s.answerQuestions(null);
            a.clearAnswers();
            return;
        }
        const th = c.theme;
        const d = ui.dialog(c, &a.qa_dialog, .{ .width = .{ .px = 420 } }) orelse return;
        defer d.end();
        if (c.time < a.qa_focus_until and !a.qa_first.focused(c)) {
            a.qa_first.focus();
            c.frameIn(0.05);
        }
        const title = std.mem.trim(u8, q.name, " \r\n");
        ui.text(c, if (title.len > 0) title else "The server asks", .{ .size = 15, .weight = .semibold });
        ui.text(c, c.print("{s} ({s})", .{ s.name, q.address }), .{ .size = 11, .color = th.muted });
        const info = std.mem.trim(u8, q.instruction, " \r\n");
        if (info.len > 0) ui.text(c, info, .{ .size = 12, .wrap = true });
        var submitted = false;
        const n = @min(q.items.len, a.qa_fields.len);
        for (q.items[0..n], 0..) |item, i| {
            ui.keyed(c, i);
            const label = std.mem.trim(u8, item.text, " \r\n");
            ui.column(c, .{ .width = .fill, .gap = 3 });
            ui.text(c, if (label.len > 0) label else "Answer", .{ .size = 11, .color = th.muted });
            // The field's box is the next node built.
            const node = c.nodes.items.len;
            const r = ui.textField(c, &a.qa_fields[i], .{ .width = .fill, .size = 13, .password = !item.echo, .label = if (label.len > 0) label else "Answer" });
            if (i == 0 and node < c.nodes.items.len) a.qa_first.bindId(c, c.nodes.items[node].id);
            ui.end(c);
            if (r.submitted and i + 1 == n) submitted = true;
        }
        if (n == 0) ui.text(c, "Nothing to answer: continue.", .{ .size = 12, .color = th.muted });
        ui.text(c, "A code from your authenticator app, or what the server's login asks. Add the host's 2FA secret to have codes filled in.", .{ .size = 11, .color = th.muted, .wrap = true });
        ui.row(c, .{ .width = .fill, .gap = 8, .justify = .end });
        const cancel = ui.button(c, "Cancel", .{ .size = 12 }).clicked;
        const go = ui.button(c, "Continue", .{ .size = 12, .variant = .primary }).clicked;
        ui.end(c);
        if (cancel) {
            s.answerQuestions(null);
        } else if (go or submitted) {
            var answers: [16][]const u8 = undefined;
            for (0..n) |i| answers[i] = a.qa_fields[i].text();
            s.answerQuestions(answers[0..n]);
        } else return;
        a.qa_dialog.close();
        a.clearAnswers();
    }

    /// Files dropped on the window go up to the folder the tab shows.
    pub fn dropped(a: *App, _: *myzig.Window, paths: []const []const u8) void {
        if (a.sessions.items.len == 0) return;
        const s = a.sessions.items[@min(a.active, a.sessions.items.len - 1)];
        const f = s.files_tab orelse return;
        s.mode = .files;
        var arena: std.heap.ArenaAllocator = .init(a.gpa);
        defer arena.deinit();
        f.uploadPaths(arena.allocator(), paths);
        if (a.window) |w| w.redraw();
    }
};
