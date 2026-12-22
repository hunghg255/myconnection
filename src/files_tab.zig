//! The files of a connection: this computer on the left, the server on the
//! right, and the transfers between them underneath.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const files = @import("files");
const types = files.types;
const link_mod = @import("link.zig");
const Link = link_mod.Link;
const Browser = @import("browser.zig").Browser;
const Pane = @import("file_pane.zig").Pane;
const transfers = @import("transfers.zig");
const Queue = transfers.Queue;
const format = @import("format.zig");
const remote_edit = @import("remote_edit.zig");
const RemoteFile = remote_edit.RemoteFile;
const widgets = @import("widgets.zig");

/// A transfer waiting for the user's word on replacing what's at its target.
const Pending = struct {
    direction: transfers.Direction,
    local: []u8,
    remote: []u8,
    entry: types.Entry,
};

pub const FilesTab = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    /// The link's kind: SSH hosts choose SFTP or SCP.
    kind: std.meta.Tag(Link),
    link: Link,
    /// A filer reached over HTTPS.
    secure: bool,
    local: Pane,
    remote: Pane,
    queue: Queue,
    split: f32 = 50,
    /// SFTP or SCP, for SSH hosts.
    method: usize = 0,
    pending: std.ArrayList(Pending) = .empty,
    replace_count: usize = 0,
    replace_alert: ui.OverlayState = .{},
    /// Server files open in the editor.
    editors: std.ArrayList(*RemoteFile) = .empty,
    /// 0 shows the panes; n the editor n - 1.
    showing: usize = 0,
    /// An editor with changes the user asked to close.
    closing_editor: ?*RemoteFile = null,
    discard_alert: ui.OverlayState = .{},
    /// The folder the terminal's shell is in, as it said; `~` not expanded.
    term_dir: std.ArrayList(u8) = .empty,
    /// The server's pane goes where the terminal does.
    follow: bool = false,
    /// A folder to `cd` the terminal to; the session's to take, in `gpa`.
    cd_request: ?[]u8 = null,

    pub fn create(gpa: std.mem.Allocator, io: std.Io, link: Link, start_dir: []const u8) !*FilesTab {
        const t = try gpa.create(FilesTab);
        errdefer gpa.destroy(t);
        const lb = try Browser.create(gpa, io, null);
        errdefer lb.destroy();
        const rb = try Browser.create(gpa, io, link);
        errdefer rb.destroy();
        t.* = .{
            .gpa = gpa,
            .io = io,
            .kind = link,
            .link = link,
            .secure = switch (link) {
                .seaweedfs => |w| std.ascii.startsWithIgnoreCase(std.mem.trim(u8, w.host, " "), "https://"),
                else => true,
            },
            .local = .init(gpa, .local, lb),
            .remote = .init(gpa, .remote, rb),
            .queue = .init(gpa, io, link),
        };
        const home = myzig.path(gpa, .home, "myconnection") catch null;
        defer if (home) |h| gpa.free(h);
        t.local.goTo(home orelse "");
        t.remote.terminal = link == .ssh;
        rb.goHome(start_dir);
        return t;
    }

    pub fn destroy(t: *FilesTab) void {
        for (t.editors.items) |f| f.destroy();
        t.editors.deinit(t.gpa);
        t.term_dir.deinit(t.gpa);
        if (t.cd_request) |p| t.gpa.free(p);
        t.queue.deinit();
        t.local.deinit();
        t.remote.deinit();
        t.clearPending();
        t.pending.deinit(t.gpa);
        t.gpa.destroy(t);
    }

    fn clearPending(t: *FilesTab) void {
        for (t.pending.items) |p| {
            t.gpa.free(p.local);
            t.gpa.free(p.remote);
        }
        t.pending.clearRetainingCapacity();
    }

    fn methodOf(t: *const FilesTab) transfers.Method {
        return switch (t.kind) {
            .ftp => .ftp,
            .seaweedfs => .seaweedfs,
            .ssh => if (t.method == 1) .scp else .sftp,
        };
    }

    /// Each frame, shown or not.
    pub fn poll(t: *FilesTab) void {
        t.local.poll();
        t.remote.poll();
        for (t.editors.items) |f| f.poll();
        // What arrived shows up where it landed.
        if (t.queue.takeFinished(.up)) t.remote.refresh();
        if (t.queue.takeFinished(.down)) t.local.refresh();
    }

    /// Asks before replacing anything, then queues what's chosen on `from`.
    fn transferChosen(t: *FilesTab, a: std.mem.Allocator, direction: transfers.Direction) void {
        const from = if (direction == .up) &t.local else &t.remote;
        const to = if (direction == .up) &t.remote else &t.local;
        if (!to.canReceive()) {
            to.fail(if (direction == .down) "Open a folder here to download into." else "The server's folder hasn't loaded yet.");
            return;
        }
        for (from.chosen(a)) |e| {
            const source = from.childPath(a, e.name) catch continue;
            // A name of the server's, about to become a local path.
            if (direction == .down and !types.isSafeName(e.name)) {
                to.fail(link_mod.describe(error.UnsafeName));
                continue;
            }
            // A drive's name isn't a file name: "D:\" lands as "D".
            const name = if (direction == .up) std.fs.path.basename(source) else e.name;
            if (name.len == 0) continue;
            const target = to.childPath(a, name) catch continue;
            t.queueOne(direction, if (direction == .up) source else target, if (direction == .up) target else source, e, to.has(name));
        }
        t.askIfPending();
    }

    /// Files dropped on the window from the system's file manager.
    pub fn uploadPaths(t: *FilesTab, a: std.mem.Allocator, paths: []const []const u8) void {
        if (!t.remote.canReceive()) {
            t.remote.fail("The server's folder hasn't loaded yet.");
            return;
        }
        for (paths) |path| {
            const name = std.fs.path.basename(path);
            if (name.len == 0) continue;
            const target = t.remote.childPath(a, name) catch continue;
            t.queueOne(.up, path, target, .{ .name = "" }, t.remote.has(name));
        }
        t.askIfPending();
    }

    fn queueOne(t: *FilesTab, direction: transfers.Direction, local: []const u8, remote: []const u8, entry: types.Entry, exists: bool) void {
        if (!exists) {
            t.queue.add(direction, t.methodOf(), local, remote, entry) catch |err| t.remote.fail(link_mod.describe(err));
            return;
        }
        const l = t.gpa.dupe(u8, local) catch return;
        const r = t.gpa.dupe(u8, remote) catch {
            t.gpa.free(l);
            return;
        };
        t.pending.append(t.gpa, .{ .direction = direction, .local = l, .remote = r, .entry = entry }) catch {
            t.gpa.free(l);
            t.gpa.free(r);
        };
    }

    fn askIfPending(t: *FilesTab) void {
        t.replace_count = t.pending.items.len;
        if (t.replace_count > 0) t.replace_alert.show();
    }

    fn startPending(t: *FilesTab) void {
        for (t.pending.items) |p| t.queue.add(p.direction, t.methodOf(), p.local, p.remote, p.entry) catch |err| t.remote.fail(link_mod.describe(err));
        t.clearPending();
    }

    /// Opens the server's file `path` in the editor, or shows it if it's open.
    pub fn edit(t: *FilesTab, path: []const u8) void {
        for (t.editors.items, 0..) |f, i| if (std.mem.eql(u8, f.path, path)) {
            t.showing = i + 1;
            return;
        };
        const f = RemoteFile.create(t.gpa, t.io, t.link, path) catch |err| return t.remote.fail(link_mod.describe(err));
        t.editors.append(t.gpa, f) catch {
            f.destroy();
            return;
        };
        t.showing = t.editors.items.len;
    }

    /// Where the terminal's shell is now. Main thread, each frame.
    pub fn noteTerminalFolder(t: *FilesTab, dir: []const u8) void {
        if (std.mem.eql(u8, dir, t.term_dir.items)) return;
        t.term_dir.clearRetainingCapacity();
        t.term_dir.appendSlice(t.gpa, dir) catch return;
        if (t.follow) t.goTerminalFolder();
    }

    /// The server's pane to the terminal's folder.
    fn goTerminalFolder(t: *FilesTab) void {
        const dir = t.term_dir.items;
        if (dir.len == 0) return;
        if (dir[0] != '~') return t.remote.goTo(dir);
        var hb: [1024]u8 = undefined;
        const home = t.remote.browser.homeDir(&hb) orelse return;
        var pb: [2048]u8 = undefined;
        const rest = std.mem.trimStart(u8, dir[1..], "/");
        const path = if (rest.len == 0) home else std.fmt.bufPrint(&pb, "{s}/{s}", .{ std.mem.trimEnd(u8, home, "/"), rest }) catch return;
        t.remote.goTo(path);
    }

    /// The folder to `cd` the terminal to, if one was asked for; in `gpa`.
    pub fn takeCd(t: *FilesTab) ?[]u8 {
        defer t.cd_request = null;
        return t.cd_request;
    }

    fn askCd(t: *FilesTab, path: []const u8) void {
        if (t.cd_request) |p| t.gpa.free(p);
        t.cd_request = t.gpa.dupe(u8, path) catch null;
    }

    /// Files open in the editor with changes not saved.
    pub fn unsaved(t: *const FilesTab) usize {
        var n: usize = 0;
        for (t.editors.items) |f| n += @intFromBool(f.dirty);
        return n;
    }

    fn closeEditor(t: *FilesTab, f: *RemoteFile) void {
        for (t.editors.items, 0..) |g, i| if (g == f) {
            _ = t.editors.orderedRemove(i);
            f.destroy();
            if (t.showing > i + 1 or t.showing > t.editors.items.len) t.showing -= 1;
            return;
        };
    }

    /// The strip over the tab: the panes, then each open file.
    fn editorStrip(t: *FilesTab, c: *ui.Context) void {
        const th = c.theme;
        ui.row(c, .{ .width = .fill, .padding = .{ .left = 8, .right = 8, .top = 6, .bottom = 4 }, .gap = 4, .align_items = .center, .clip = true });
        defer ui.end(c);
        if (ui.button(c, "Files", .{ .icon = "folder", .size = 11, .variant = if (t.showing == 0) .secondary else .ghost }).clicked) t.showing = 0;
        var close: ?*RemoteFile = null;
        for (t.editors.items, 0..) |f, i| {
            ui.keyed(c, @intFromPtr(f));
            const label = if (f.dirty) c.print("• {s}", .{f.name()}) else f.name();
            const b = ui.button(c, label, .{ .icon = "doc.text", .size = 11, .variant = if (t.showing == i + 1) .secondary else .ghost });
            if (b.clicked) t.showing = i + 1;
            ui.tooltip(c, b, f.path);
            const x = ui.button(c, "", .{ .icon = "xmark", .size = 8, .variant = .ghost });
            if (x.clicked) close = f;
            ui.tooltip(c, x, "Close");
        }
        _ = th;
        if (close) |f| {
            if (f.dirty or f.saving) {
                t.closing_editor = f;
                t.discard_alert.show();
            } else t.closeEditor(f);
        }
    }

    /// What carries the files, for the bar over an SSH connection.
    pub fn methodPicker(t: *FilesTab, c: *ui.Context) void {
        ui.text(c, "Transfer with", .{ .size = 12, .color = c.theme.muted });
        _ = ui.segmented(c, &.{ "SFTP", "SCP" }, &t.method);
    }

    pub fn view(t: *FilesTab, c: *ui.Context) void {
        const th = c.theme;
        const a = c.alloc();
        ui.column(c, .{ .width = .fill, .height = .fill });
        defer ui.end(c);

        if (t.editors.items.len > 0) t.editorStrip(c);
        const dq = if (t.closing_editor) |f| c.print("Close \"{s}\" without saving?", .{f.name()}) else "";
        switch (ui.alertDialog(c, &t.discard_alert, dq, "Your changes since the last save are lost.", &.{ "Cancel", "Close" })) {
            .chosen => |b| {
                if (b == 1) if (t.closing_editor) |f| t.closeEditor(f);
                t.closing_editor = null;
            },
            .dismissed => t.closing_editor = null,
            .none => {},
        }
        if (t.showing > 0 and t.showing <= t.editors.items.len) {
            remote_edit.view(c, t.editors.items[t.showing - 1]);
            return;
        }

        if (t.kind == .ftp) {
            ui.row(c, .{ .width = .fill, .padding = .xy(10, 6), .gap = 6, .align_items = .center, .background = th.warning.alpha(0.14) });
            ui.icon(c, "exclamationmark.triangle", .{ .size = 13, .frame = 18, .color = th.warning });
            ui.text(c, "FTP isn't encrypted: your password and files travel in the clear. Use SFTP where the server has it.", .{ .size = 12 });
            ui.end(c);
        } else if (t.kind == .seaweedfs) {
            if (!t.secure) {
                ui.row(c, .{ .width = .fill, .padding = .xy(10, 6), .gap = 6, .align_items = .center, .background = th.warning.alpha(0.14) });
                ui.icon(c, "exclamationmark.triangle", .{ .size = 12, .color = th.warning });
                ui.text(c, "Plain HTTP: files and any token travel in the clear. Reach the filer over HTTPS or a VPN outside a private network.", .{ .size = 12 });
                ui.end(c);
            }
        } else {
            ui.row(c, .{ .width = .fill, .padding = .xy(10, 6), .gap = 8, .align_items = .center });
            ui.spacer(c);
            const known = t.term_dir.items.len > 0;
            if (ui.checkbox(c, "Follow terminal", &t.follow) and t.follow) t.goTerminalFolder();
            const go = ui.button(c, "Terminal's Folder", .{ .icon = "terminal", .size = 11, .variant = .ghost, .disabled = !known });
            if (go.clicked) t.goTerminalFolder();
            ui.tooltip(c, go, if (known) t.term_dir.items else "The shell hasn't said which folder it's in: its prompt sets no title, and it sends no OSC 7.");
            const here = ui.button(c, "Open in Terminal", .{ .icon = "arrow.right", .size = 11, .variant = .ghost, .disabled = !t.remote.canReceive() });
            if (here.clicked) t.askCd(t.remote.currentPath());
            ui.tooltip(c, here, "cd the terminal to the server's folder shown here");
            ui.end(c);
        }

        var up = false;
        ui.column(c, .{ .width = .fill, .grow = 1, .clip = true });
        var sp = ui.split(c, &t.split, .{ .percent = true, .min = 240 });
        up = t.local.view(c, "This PC", "desktopcomputer") == .transfer;
        sp.second();
        const right = t.remote.view(c, "Server", "internaldrive");
        _ = sp.end();
        ui.end(c);
        if (up) t.transferChosen(a, .up);
        switch (right) {
            .transfer => t.transferChosen(a, .down),
            .edit => if (t.remote.currentEntry()) |e| {
                if (t.remote.childPath(a, e.name)) |path| t.edit(path) else |_| {}
            },
            .cd => if (t.remote.currentEntry()) |e| {
                if (t.remote.childPath(a, e.name)) |path| t.askCd(path) else |_| {}
            },
            .none => {},
        }

        t.transfersPanel(c);

        const n = t.replace_count;
        const q = if (n == 1) "Replace the item that's already there?" else c.print("Replace {d} items that are already there?", .{n});
        switch (ui.alertDialog(c, &t.replace_alert, q, "What's there now is overwritten; folders are merged.", &.{ "Cancel", "Replace" })) {
            .chosen => |b| if (b == 1) t.startPending() else t.clearPending(),
            .dismissed => t.clearPending(),
            .none => {},
        }
    }

    fn transfersPanel(t: *FilesTab, c: *ui.Context) void {
        const th = c.theme;
        const items = t.queue.items.items;
        if (items.len == 0) return;
        _ = c.leaf(.{ .width = .fill, .height = .{ .px = 1 }, .background = th.border }, .none, null);
        ui.column(c, .{ .width = .fill, .max_height = 170 });
        defer ui.end(c);
        ui.row(c, .{ .width = .fill, .padding = .xy(10, 5), .gap = 8, .align_items = .center });
        ui.text(c, "Transfers", .{ .size = 12, .weight = .semibold });
        ui.spacer(c);
        var clear = false;
        if (ui.button(c, "Clear Finished", .{ .size = 12, .variant = .ghost }).clicked) clear = true;
        ui.end(c);
        const now = std.Io.Timestamp.now(t.io, .awake).toMilliseconds();
        ui.scroll(c, .{ .width = .fill, .max_height = 130, .padding = .{ .left = 10, .right = 10, .bottom = 6 }, .gap = 4 });
        for (items) |it| {
            ui.keyed(c, @intFromPtr(it));
            t.itemRow(c, it, now);
            skippedRows(c, it);
        }
        ui.end(c);
        if (clear) t.queue.clearFinished();
    }

    /// What a transfer that ended left out, under its row.
    fn skippedRows(c: *ui.Context, it: *transfers.Item) void {
        switch (it.state.load(.acquire)) {
            .queued, .running => return,
            .done, .failed, .cancelled => {},
        }
        const th = c.theme;
        for (it.skipped.items) |line| {
            ui.row(c, .{ .width = .fill, .clip = true, .padding = .{ .left = 19 } });
            ui.text(c, line, .{ .size = 11, .color = th.muted });
            ui.end(c);
        }
        const more = it.skipped_count.load(.monotonic) -| @as(u32, @intCast(it.skipped.items.len));
        if (more > 0) {
            ui.row(c, .{ .width = .fill, .padding = .{ .left = 19 } });
            ui.text(c, c.print("and {d} more", .{more}), .{ .size = 11, .color = th.muted });
            ui.end(c);
        }
    }

    fn itemRow(_: *FilesTab, c: *ui.Context, it: *transfers.Item, now: i64) void {
        const th = c.theme;
        const a = c.alloc();
        const state = it.state.load(.acquire);
        const done = it.done.load(.monotonic);
        const total = it.total.load(.monotonic);
        ui.row(c, .{ .width = .fill, .gap = 8, .align_items = .center, .height = .{ .px = 26 } });
        defer ui.end(c);
        ui.icon(c, if (it.direction == .up) "upload" else "download", .{ .size = 13, .frame = 18, .color = th.muted });
        ui.badge(c, switch (it.method) {
            .sftp => "SFTP",
            .scp => "SCP",
            .ftp => "FTP",
            .seaweedfs => "SeaweedFS",
        }, th.accentInk());
        ui.column(c, .{ .width = .{ .px = 220 }, .clip = true });
        ui.text(c, it.name, .{ .size = 12 });
        ui.end(c);
        switch (state) {
            .queued => ui.text(c, "Waiting", .{ .size = 11, .color = th.muted }),
            .running => {
                if (total > 0) ui.progress(c, @floatCast(@as(f64, @floatFromInt(done)) / @as(f64, @floatFromInt(total))), .{ .px = 160 });
                const speed: u64 = @intFromFloat(it.speed(now));
                if (total > 0) {
                    ui.text(c, c.print("{s} of {s}, {s}/s", .{ format.size(a, done), format.size(a, total), format.size(a, speed) }), .{ .size = 11, .color = th.muted });
                } else {
                    ui.text(c, c.print("{s}, {s}/s", .{ format.size(a, done), format.size(a, speed) }), .{ .size = 11, .color = th.muted });
                }
            },
            .done => {
                const skipped = it.skipped_count.load(.monotonic);
                if (skipped > 0) {
                    ui.icon(c, "exclamationmark.triangle", .{ .size = 13, .frame = 18, .color = th.warning });
                    ui.text(c, c.print("{s}, {d} left out", .{ format.size(a, done), skipped }), .{ .size = 11, .color = th.warning });
                } else {
                    ui.icon(c, "checkmark", .{ .size = 13, .frame = 18, .color = th.success });
                    ui.text(c, c.print("{s}, {s}/s", .{ format.size(a, done), format.size(a, @intFromFloat(it.speed(now))) }), .{ .size = 11, .color = th.muted });
                }
            },
            .cancelled => ui.text(c, "Cancelled", .{ .size = 11, .color = th.muted }),
            .failed => ui.text(c, it.errorText(), .{ .size = 11, .color = th.danger }),
        }
        ui.spacer(c);
        if (state == .queued or state == .running) {
            if (widgets.iconButton(c, "xmark", "Cancel", .{ .side = 24 }).clicked) it.cancel.store(true, .release);
        }
    }
};
