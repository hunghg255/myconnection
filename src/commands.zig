//! The command palette (Ctrl+Shift+P): every action of the window and every
//! host, tab and snippet, found by typing a few letters of it.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const App = @import("app.zig").App;
const Mode = @import("session.zig").Mode;

pub const Action = union(enum) {
    new_host,
    settings,
    import_ssh_config,
    import_putty,
    backup,
    restore,
    find,
    dashboard,
    log_start,
    log_stop,
    logs_folder,
    import_mobaxterm,
    snippets,
    add_tunnel,
    close_tab,
    reconnect,
    key_setup,
    split,
    grid,
    broadcast,
    mode: Mode,
    connect: u64,
    new_session: u64,
    tab: usize,
    snippet: usize,
};

/// Builds the list, shows the palette while it's open, and returns what was
/// chosen. In the frame's memory.
pub fn view(a: *App, c: *ui.Context) ?Action {
    if (!a.palette.overlay.open) return null;
    var items: std.ArrayList(ui.CommandItem) = .empty;
    var actions: std.ArrayList(Action) = .empty;
    const al = c.alloc();
    const add = struct {
        fn f(al_: std.mem.Allocator, it: *std.ArrayList(ui.CommandItem), ac: *std.ArrayList(Action), item: ui.CommandItem, action: Action) void {
            it.append(al_, item) catch return;
            ac.append(al_, action) catch {
                _ = it.pop();
            };
        }
    }.f;

    const s = a.activeSession();
    if (s) |cur| if (cur.phase == .ready and cur.protocol == .ssh) {
        add(al, &items, &actions, .{ .title = "Show Terminal", .group = "Tab", .icon = "terminal", .disabled = cur.mode == .terminal }, .{ .mode = .terminal });
        add(al, &items, &actions, .{ .title = "Show Files", .group = "Tab", .keywords = "sftp upload download", .icon = "folder", .disabled = cur.mode == .files }, .{ .mode = .files });
        add(al, &items, &actions, .{ .title = "Show Monitor", .group = "Tab", .keywords = "cpu memory disk network resources stats", .icon = "waveform.path.ecg", .disabled = cur.mode == .monitor }, .{ .mode = .monitor });
        add(al, &items, &actions, .{ .title = "Show Tunnels", .group = "Tab", .keywords = "port forwarding forward socks proxy -L -R -D", .icon = "arrow.triangle.branch", .disabled = cur.mode == .tunnels }, .{ .mode = .tunnels });
        add(al, &items, &actions, .{ .title = "Set Up Key Login…", .group = "Tab", .keywords = "ssh-keygen ssh-copy-id authorized_keys public key passwordless", .icon = "wand.and.stars" }, .key_setup);
        add(al, &items, &actions, .{ .title = "Add Tunnel…", .group = "Tab", .keywords = "port forwarding forward socks proxy local remote dynamic", .icon = "plus" }, .add_tunnel);
    };
    if (s) |cur| if (cur.protocol == .ssh) {
        add(al, &items, &actions, .{ .title = "Split: Another Terminal on This Server", .group = "Tab", .keywords = "duplicate side by side pane", .icon = "rectangle.split.2x1" }, .split);
    };
    var ssh_tabs: usize = 0;
    for (a.sessions.items) |x| {
        if (x.protocol == .ssh) ssh_tabs += 1;
    }
    if (ssh_tabs >= 2) {
        add(al, &items, &actions, .{ .title = if (a.grid) "Show One Tab" else "Show Terminals Side by Side", .group = "Tab", .keywords = "grid split panes tile", .icon = "square.grid.2x2" }, .grid);
        add(al, &items, &actions, .{ .title = if (a.broadcasting) "Stop Broadcast" else "Broadcast Typing to All Terminals", .group = "Tab", .keywords = "sync input multiple servers cluster", .icon = "text.cursor" }, .broadcast);
    }
    if (s) |cur| {
        if (cur.phase == .failed or cur.ended()) add(al, &items, &actions, .{ .title = "Reconnect", .group = "Tab", .icon = "arrow.clockwise" }, .reconnect);
        add(al, &items, &actions, .{ .title = "Close Tab", .group = "Tab", .icon = "xmark", .shortcut = "Ctrl+Shift+W" }, .close_tab);
    }

    add(al, &items, &actions, .{ .title = "New Host…", .group = "Hosts", .keywords = "add create server", .icon = "plus" }, .new_host);
    add(al, &items, &actions, .{ .title = "Import from SSH Config", .group = "Hosts", .keywords = "~/.ssh/config openssh", .icon = "doc.text" }, .import_ssh_config);
    add(al, &items, &actions, .{ .title = "Import from PuTTY", .group = "Hosts", .keywords = "putty sessions registry .reg windows", .icon = "doc.text" }, .import_putty);
    add(al, &items, &actions, .{ .title = "Import from MobaXterm…", .group = "Hosts", .keywords = "mobaxterm ini mxtsessions bookmarks windows", .icon = "doc.text" }, .import_mobaxterm);
    for (a.store.hosts.items) |h| {
        const where = if (h.user.len > 0) c.print("{s}@{s} {s} {s}", .{ h.user, h.host, h.group, h.tags }) else c.print("{s} {s} {s}", .{ h.host, h.group, h.tags });
        add(al, &items, &actions, .{ .title = c.print("Connect to {s}", .{h.label()}), .group = "Hosts", .keywords = where, .icon = "arrow.right" }, .{ .connect = h.id });
    }
    for (a.store.hosts.items) |h| {
        if (h.protocol != .ssh) continue;
        add(al, &items, &actions, .{ .title = c.print("New Session on {s}", .{h.label()}), .group = "Hosts", .keywords = h.host, .icon = "plus.square" }, .{ .new_session = h.id });
    }

    for (a.sessions.items, 0..) |x, i| {
        add(al, &items, &actions, .{ .title = c.print("Go to {s}", .{x.tabTitle()}), .group = "Open Tabs", .keywords = x.address, .icon = "rectangle.on.rectangle", .shortcut = if (i < 9) c.print("Ctrl+{d}", .{i + 1}) else "" }, .{ .tab = i });
    }

    const can_type = if (s) |cur| cur.phase == .ready and cur.activeTerminal() != null and !cur.ended() else false;
    for (a.store.snippets.items, 0..) |sn, i| {
        add(al, &items, &actions, .{ .title = c.print("Run {s}", .{sn.name}), .group = "Snippets", .keywords = sn.command, .icon = "chevron.left.forwardslash.chevron.right", .disabled = !can_type }, .{ .snippet = i });
    }
    add(al, &items, &actions, .{ .title = "Manage Snippets…", .group = "Snippets", .keywords = "commands saved", .icon = "list.bullet" }, .snippets);
    if (s) |cur| if (cur.activeTerminal()) |t| {
        if (t.logPath() == null)
            add(al, &items, &actions, .{ .title = "Log This Terminal to a File", .group = "Terminal", .keywords = "record session output save", .icon = "doc.text" }, .log_start)
        else
            add(al, &items, &actions, .{ .title = "Stop Logging This Terminal", .group = "Terminal", .keywords = "record session output", .icon = "stop.circle" }, .log_stop);
    };
    add(al, &items, &actions, .{ .title = "Servers Dashboard", .group = "Terminal", .keywords = "overview monitor cpu memory disk all servers", .icon = "gauge.with.dots.needle.33percent" }, .dashboard);
    add(al, &items, &actions, .{ .title = "Open Logs Folder", .group = "Terminal", .keywords = "session logs records", .icon = "folder" }, .logs_folder);
    add(al, &items, &actions, .{ .title = "Find in Terminal", .group = "Terminal", .keywords = "search scrollback grep", .icon = "magnifyingglass", .shortcut = "Ctrl+Shift+F" }, .find);
    add(al, &items, &actions, .{ .title = "Back Up Hosts…", .group = "App", .keywords = "backup export save file passwords", .icon = "internaldrive" }, .backup);
    add(al, &items, &actions, .{ .title = "Restore from a Backup…", .group = "App", .keywords = "backup import restore load file", .icon = "internaldrive" }, .restore);
    add(al, &items, &actions, .{ .title = "Settings", .group = "App", .keywords = "preferences theme dark light colors", .icon = "circle.lefthalf.filled", .shortcut = "Ctrl+," }, .settings);

    const chosen = ui.commandPalette(c, &a.palette, items.items, .{ .width = .{ .px = 520 }, .max_height = 380, .placeholder = "Type a command, a host or a snippet…" }) orelse return null;
    return actions.items[chosen];
}
