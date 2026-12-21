//! Settings: light or dark, the accent color, and the terminal's colors. Each
//! takes effect as it's chosen, and is kept with the hosts.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const terminal = @import("terminal");
const store_mod = @import("store.zig");
const Store = store_mod.Store;
const Accent = store_mod.Accent;

fn accentColor(a: Accent) ui.Color {
    return .hex(switch (a) {
        .blue => 0x0a84ff,
        .purple => 0xaf52de,
        .pink => 0xff2d55,
        .red => 0xff3b30,
        .orange => 0xff9500,
        .green => 0x28a745,
        .teal => 0x00a6a6,
    });
}

/// A host's label color, by the name the store keeps; null for none.
pub fn labelColor(name: []const u8) ?ui.Color {
    const colors = [_]u24{ 0xef4444, 0xf97316, 0xeab308, 0x22c55e, 0x14b8a6, 0x3b82f6, 0x8b5cf6, 0x8e8e93 };
    for (store_mod.label_colors, colors) |n, x| if (std.mem.eql(u8, n, name)) return .hex(x);
    return null;
}

/// Makes the chosen look the frame's. First in the view. `App.setAppearance`
/// does the title bar and the system's side of it.
pub fn applyTheme(store: *const Store, c: *ui.Context) void {
    switch (store.prefs.appearance) {
        .system => {},
        .light => ui.themes.apply(c, ui.Theme.light),
        .dark => ui.themes.apply(c, ui.Theme.dark_theme),
    }
    if (store.prefs.accent == .blue) return; // the theme's own
    ui.themes.apply(c, ui.themes.withAccent(c.theme, accentColor(store.prefs.accent)));
}

/// The terminal's colors in a light and a dark window.
pub const TerminalColors = struct { light: terminal.Theme, dark: terminal.Theme };

/// Those of `store_mod.terminal_themes[index]`. The first follows the app.
pub fn terminalColors(index: usize) TerminalColors {
    const name = store_mod.terminal_themes[@min(index, store_mod.terminal_themes.len - 1)];
    if (index > 0) if (terminal.ghosttyTheme(name)) |t| return .{ .light = t, .dark = t };
    return .{ .light = terminal.Theme.light, .dark = terminal.ghosttyTheme("Catppuccin Mocha") orelse terminal.Theme.dark };
}

pub const SettingsView = struct {
    dialog: ui.OverlayState = .{},
    backup: @import("backup_view.zig").BackupView = .{},
    terminal_box: ui.SelectState = .{},

    pub fn show(s: *SettingsView) void {
        s.dialog.show();
    }

    pub fn view(s: *SettingsView, c: *ui.Context, store: *Store, app: ?*myzig.App) void {
        s.backup.view(c, store);
        const d = ui.dialog(c, &s.dialog, .{ .width = .{ .px = 460 } }) orelse return;
        defer d.end();
        ui.text(c, "Settings", .{ .size = 16, .weight = .bold });
        const prefs = &store.prefs;
        var changed = false;
        var form = ui.form(c, .{});
        {
            const f = form.field("Appearance", .{});
            var i: usize = @intFromEnum(prefs.appearance);
            if (ui.segmented(c, &.{ "System", "Light", "Dark" }, &i)) {
                prefs.appearance = @enumFromInt(i);
                if (app) |x| x.setAppearance(prefs.appearance);
                changed = true;
            }
            f.end();
        }
        {
            const f = form.field("Accent color", .{});
            if (accentRow(c, &prefs.accent)) changed = true;
            f.end();
        }
        {
            const f = form.field("Terminal colors", .{});
            if (ui.select(c, &prefs.terminal, &store_mod.terminal_themes, &s.terminal_box, .{ .width = .{ .px = 240 } }).changed) changed = true;
            terminalPreview(c, prefs.terminal);
            f.end();
        }
        {
            const f = form.field("Backup", .{});
            ui.row(c, .{ .gap = 8 });
            if (ui.button(c, "Back Up…", .{ .size = 12 }).clicked) {
                s.dialog.close();
                s.backup.startSave();
            }
            if (ui.button(c, "Restore…", .{ .size = 12 }).clicked) {
                s.dialog.close();
                s.backup.startRestore();
            }
            ui.end(c);
            f.end();
        }
        {
            const f = form.field("Connection", .{});
            if (ui.checkbox(c, "Reconnect by itself when the connection drops", &prefs.auto_reconnect)) changed = true;
            f.end();
        }
        {
            const f = form.field("Logs", .{});
            if (ui.checkbox(c, "Write each terminal's output to a text file", &prefs.log_sessions)) changed = true;
            var buf: [1100]u8 = undefined;
            if (logsDir(&buf)) |dir| {
                ui.row(c, .{ .gap = 6, .align_items = .center });
                ui.text(c, dir, .{ .size = 11, .color = c.theme.muted });
                if (ui.button(c, "Open Folder", .{ .size = 11, .variant = .ghost }).clicked) openLogsFolder();
                ui.end(c);
            }
            f.end();
        }
        form.end();
        ui.row(c, .{ .width = .fill, .padding = .{ .top = 4 } });
        ui.spacer(c);
        if (ui.button(c, "Done", .{ .size = 12, .variant = .primary }).clicked) s.dialog.close();
        ui.end(c);
        if (changed) store.save();
    }

    fn accentRow(c: *ui.Context, accent: *Accent) bool {
        const th = c.theme;
        var changed = false;
        ui.row(c, .{ .gap = 6, .align_items = .center });
        for (std.enums.values(Accent)) |a| {
            ui.keyed(c, a);
            const chosen = accent.* == a;
            const it = ui.pressable(c, .{
                .width = .{ .px = 24 },
                .height = .{ .px = 24 },
                .radius = 12,
                .align_items = .center,
                .justify = .center,
                .background = accentColor(a),
                .border = if (chosen) th.text else null,
            }, null);
            if (chosen) ui.icon(c, "checkmark", .{ .size = 11, .color = .hex(0xffffff) });
            ui.end(c);
            ui.tooltip(c, it, @tagName(a));
            if (it.clicked and !chosen) {
                accent.* = a;
                changed = true;
            }
        }
        ui.end(c);
        return changed;
    }

    /// A prompt and the palette, in the colors the window would show now.
    fn terminalPreview(c: *ui.Context, index: usize) void {
        const colors = terminalColors(index);
        const t = if (c.theme.dark) colors.dark else colors.light;
        ui.column(c, .{ .width = .{ .px = 240 }, .padding = .all(8), .gap = 6, .radius = 6, .background = .hex(t.background) });
        ui.text(c, "user@server:~$ ls", .{ .size = 12, .mono = true, .color = .hex(t.foreground) });
        ui.row(c, .{ .gap = 4 });
        for (t.palette[0..8]) |p| _ = c.leaf(.{ .width = .{ .px = 14 }, .height = .{ .px = 14 }, .radius = 3, .background = .hex(p) }, .none, null);
        ui.end(c);
        ui.end(c);
    }
};

test "each terminal theme offered is one of the plugin's" {
    for (store_mod.terminal_themes[1..]) |name| try std.testing.expect(terminal.ghosttyTheme(name) != null);
}

test "the first terminal theme follows the app, the others fix both" {
    const follow = terminalColors(0);
    try std.testing.expectEqual(terminal.Theme.light.background, follow.light.background);
    try std.testing.expect(follow.dark.isDark());
    const fixed = terminalColors(1);
    try std.testing.expectEqual(fixed.light.background, fixed.dark.background);
}

/// Where terminals log: a folder in the home folder.
pub fn logsDir(buf: []u8) ?[]const u8 {
    const home = @import("keys.zig").home orelse return null;
    return std.fmt.bufPrint(buf, "{s}{c}{s}", .{ home, std.fs.path.sep, @import("session_log.zig").folder_name }) catch null;
}

/// Opens the logs folder, made first if there isn't one yet.
pub fn openLogsFolder() void {
    var buf: [1100]u8 = undefined;
    const dir = logsDir(&buf) orelse return;
    std.Io.Dir.cwd().createDirPath(std.Io.Threaded.global_single_threaded.io(), dir) catch {};
    _ = myzig.shell.openPath(dir);
}
