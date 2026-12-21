//! One side of the files tab: a path, a table of what's there, and what can be
//! done to it. A pane runs its disk work through a `Browser`; what's transferred
//! is the files tab's to decide, since that takes both panes.
const std = @import("std");
const builtin = @import("builtin");
const myzig = @import("myzig");
const ui = myzig.ui;
const files = @import("files");
const types = files.types;
const Entry = types.Entry;
const browser_mod = @import("browser.zig");
const Browser = browser_mod.Browser;
const Listing = browser_mod.Listing;
const format = @import("format.zig");

pub const Side = enum { local, remote };

/// What the files tab is asked to do after a frame.
pub const Action = enum { none, transfer, edit, cd };

const columns: []const ui.TableColumn = &.{
    .{ .title = "Name", .sortable = true },
    .{ .title = "Size", .width = 84, .alignment = .end, .sortable = true },
    .{ .title = "Modified", .width = 132, .sortable = true },
};

pub const Pane = struct {
    gpa: std.mem.Allocator,
    side: Side,
    browser: *Browser,
    /// The directory shown (or being loaded when nothing is yet).
    path: std.ArrayList(u8) = .empty,
    path_field: ui.TextBuffer = .{},
    listing: ?Listing = null,
    /// Rows in the order shown: indexes into the listing.
    order: std.ArrayList(u32) = .empty,
    table: ui.TableState = .{ .sort = .{ .column = 0, .descending = false } },
    selection: ui.Selection,
    failure: ?[]u8 = null,
    loading: bool = true,
    /// The menu's choice: acted on after the frame's table.
    menu_action: enum { none, open, transfer, edit, cd, rename, delete, new_folder, refresh } = .none,
    name_dialog: ui.OverlayState = .{},
    name_field: ui.TextBuffer = .{},
    /// What the name dialog does: rename this entry, or make a folder.
    renaming: ?[]u8 = null,
    delete_alert: ui.OverlayState = .{},
    /// The server has a terminal to send to a folder.
    terminal: bool = false,

    pub fn init(gpa: std.mem.Allocator, side: Side, b: *Browser) Pane {
        return .{ .gpa = gpa, .side = side, .browser = b, .selection = .init(gpa) };
    }

    pub fn deinit(p: *Pane) void {
        p.browser.destroy();
        p.path.deinit(p.gpa);
        if (p.listing) |*l| l.deinit();
        p.order.deinit(p.gpa);
        p.selection.deinit();
        if (p.failure) |f| p.gpa.free(f);
        if (p.renaming) |r| p.gpa.free(r);
    }

    pub fn currentPath(p: *const Pane) []const u8 {
        return p.path.items;
    }

    pub fn goTo(p: *Pane, path: []const u8) void {
        p.loading = true;
        p.clearFailure();
        p.browser.list(path);
    }

    pub fn refresh(p: *Pane) void {
        p.goTo(p.path.items);
    }

    fn clearFailure(p: *Pane) void {
        if (p.failure) |f| p.gpa.free(f);
        p.failure = null;
    }

    pub fn fail(p: *Pane, text: []const u8) void {
        p.clearFailure();
        p.failure = p.gpa.dupe(u8, text) catch null;
    }

    fn parentOf(p: *const Pane) []const u8 {
        return if (p.side == .local) browser_mod.localParent(p.path.items) else types.parent(p.path.items);
    }

    /// `name` in the directory shown. In `a`.
    pub fn childPath(p: *const Pane, a: std.mem.Allocator, name: []const u8) ![]u8 {
        if (p.side == .remote) return types.join(a, p.path.items, name);
        // On the list of drives, a name is already a whole path.
        if (browser_mod.isDriveList(p.path.items)) return a.dupe(u8, name);
        return std.fs.path.join(a, &.{ p.path.items, name });
    }

    fn entries(p: *const Pane) []const Entry {
        return if (p.listing) |l| l.entries else &.{};
    }

    /// Whether a transfer can land in the directory shown.
    pub fn canReceive(p: *const Pane) bool {
        return p.listing != null and !(p.side == .local and browser_mod.isDriveList(p.path.items));
    }

    pub fn has(p: *const Pane, name: []const u8) bool {
        for (p.entries()) |e| if (std.mem.eql(u8, e.name, name)) return true;
        return false;
    }

    /// The entries chosen, in the order shown. In `a`.
    pub fn chosen(p: *Pane, a: std.mem.Allocator) []const Entry {
        var out: std.ArrayList(Entry) = .empty;
        const es = p.entries();
        for (p.order.items, 0..) |i, row| {
            if (p.table.rowChosen(row)) out.append(a, es[i]) catch {};
        }
        return out.items;
    }

    fn keyOf(p: *const Pane, row: usize) u64 {
        if (row >= p.order.items.len) return 0;
        return std.hash.Wyhash.hash(0, p.entries()[p.order.items[row]].name);
    }

    /// Folders first, then as the table's header says.
    fn sort(p: *Pane) void {
        p.order.clearRetainingCapacity();
        for (0..p.entries().len) |i| p.order.append(p.gpa, @intCast(i)) catch return;
        const Ctx = struct {
            es: []const Entry,
            column: usize,
            descending: bool,

            fn less(x: @This(), a: u32, b: u32) bool {
                const ea = x.es[a];
                const eb = x.es[b];
                if (ea.is_dir != eb.is_dir) return ea.is_dir;
                const order: std.math.Order = switch (x.column) {
                    1 => std.math.order(ea.size, eb.size),
                    2 => std.math.order(ea.mtime, eb.mtime),
                    else => std.ascii.orderIgnoreCase(ea.name, eb.name),
                };
                const tied = order == .eq;
                if (tied) return std.ascii.lessThanIgnoreCase(ea.name, eb.name);
                return if (x.descending) order == .gt else order == .lt;
            }
        };
        const s = p.table.sort orelse ui.TableSort{ .column = 0, .descending = false };
        std.mem.sort(u32, p.order.items, Ctx{ .es = p.entries(), .column = s.column, .descending = s.descending }, Ctx.less);
    }

    /// Takes in what the browser found. Each frame, also for a pane not shown.
    pub fn poll(p: *Pane) void {
        if (p.browser.takeListing()) |l| {
            const same = std.mem.eql(u8, l.path, p.path.items);
            if (p.listing) |*old| old.deinit();
            p.listing = l;
            p.path.clearRetainingCapacity();
            p.path.appendSlice(p.gpa, l.path) catch {};
            p.path_field.set(l.path);
            p.loading = false;
            p.clearFailure();
            p.sort();
            // A refresh keeps the choice, a new place doesn't.
            if (!same) {
                p.selection.clear();
                p.table.selected = null;
                p.table.anchor = null;
            }
        }
        if (p.browser.takeFailure()) |f| {
            p.clearFailure();
            p.failure = f;
            p.loading = false;
            // Back to the place that's showing.
            p.path_field.set(p.path.items);
        }
        if (p.browser.takeChanged()) p.refresh();
    }

    fn openEntry(p: *Pane, e: Entry, a: std.mem.Allocator) Action {
        if (!e.is_dir) return .transfer;
        p.goTo(p.childPath(a, e.name) catch return .none);
        return .none;
    }

    /// The row the selection is on.
    pub fn currentEntry(p: *const Pane) ?Entry {
        const row = p.table.selected orelse return null;
        return if (row < p.order.items.len) p.entries()[p.order.items[row]] else null;
    }

    fn startRename(p: *Pane, e: Entry) void {
        if (p.renaming) |r| p.gpa.free(r);
        p.renaming = p.gpa.dupe(u8, e.name) catch null;
        p.name_field.set(e.name);
        p.name_dialog.show();
    }

    fn startNewFolder(p: *Pane) void {
        if (p.renaming) |r| p.gpa.free(r);
        p.renaming = null;
        p.name_field.set("");
        p.name_dialog.show();
    }

    fn validName(p: *const Pane, name: []const u8) bool {
        if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
        if (std.mem.indexOfScalar(u8, name, '/') != null) return false;
        return p.side == .remote or std.mem.indexOfAny(u8, name, "\\:*?\"<>|") == null;
    }

    fn cellMenu(ctx: *anyopaque, m: *ui.MenuPanel, row: usize, _: usize) void {
        const p: *Pane = @ptrCast(@alignCast(ctx));
        const is_dir = row < p.order.items.len and p.entries()[p.order.items[row]].is_dir;
        if (is_dir and m.item("Open", .{ .icon = "folder" })) p.menu_action = .open;
        if (m.item(if (p.side == .local) "Upload" else "Download", .{ .icon = if (p.side == .local) "arrow.right" else "chevron.left" })) p.menu_action = .transfer;
        if (p.side == .remote and !is_dir and m.item("Edit", .{ .icon = "doc.text" })) p.menu_action = .edit;
        if (p.side == .remote and is_dir and p.terminal and m.item("Open in Terminal", .{ .icon = "terminal" })) p.menu_action = .cd;
        m.separator();
        if (m.item("Rename…", .{ .icon = "pencil" })) p.menu_action = .rename;
        if (m.item("New Folder…", .{ .icon = "folder" })) p.menu_action = .new_folder;
        if (m.item("Refresh", .{ .icon = "arrow.clockwise" })) p.menu_action = .refresh;
        m.separator();
        if (m.item(if (p.side == .local) "Move to Recycle Bin…" else "Delete…", .{ .icon = "trash" })) p.menu_action = .delete;
    }

    /// Draws it. What it needs from the other pane, it asks for in the answer.
    pub fn view(p: *Pane, c: *ui.Context, title: []const u8, icon: []const u8) Action {
        const th = c.theme;
        var action: Action = .none;
        ui.column(c, .{ .width = .fill, .height = .fill, .clip = true });
        defer ui.end(c);

        ui.row(c, .{ .width = .fill, .padding = .xy(10, 6), .gap = 4, .align_items = .center });
        ui.icon(c, icon, .{ .size = 13, .color = th.muted });
        ui.text(c, title, .{ .size = 12, .weight = .semibold });
        ui.spacer(c);
        const some = p.table.selected != null and p.order.items.len > 0;
        if (ui.button(c, if (p.side == .local) "Upload" else "Download", .{ .icon = if (p.side == .local) "arrow.right" else "chevron.left", .size = 11, .variant = .primary, .disabled = !some }).clicked) action = .transfer;
        if (p.side == .remote) {
            const ed = ui.button(c, "", .{ .icon = "doc.text", .size = 11, .variant = .ghost, .disabled = !some or p.currentEntry() == null or p.currentEntry().?.is_dir });
            if (ed.clicked) p.menu_action = .edit;
            ui.tooltip(c, ed, "Edit");
        }
        const rn = ui.button(c, "", .{ .icon = "pencil", .size = 11, .variant = .ghost, .disabled = !some });
        if (rn.clicked) p.menu_action = .rename;
        ui.tooltip(c, rn, "Rename");
        const del = ui.button(c, "", .{ .icon = "trash", .size = 11, .variant = .ghost, .disabled = !some });
        if (del.clicked) p.menu_action = .delete;
        ui.tooltip(c, del, if (p.side == .local) "Move to the Recycle Bin" else "Delete");
        ui.end(c);

        ui.row(c, .{ .width = .fill, .padding = .{ .left = 10, .right = 10, .bottom = 6 }, .gap = 4, .align_items = .center });
        const up = ui.button(c, "", .{ .icon = "arrow.up", .size = 11, .variant = .ghost, .disabled = browser_mod.isDriveList(p.path.items) and p.side == .local });
        if (up.clicked) p.goTo(p.parentOf());
        ui.tooltip(c, up, "Up one level");
        const res = ui.textField(c, &p.path_field, .{ .width = .fill, .size = 12, .label = "Path", .placeholder = if (p.side == .local) "This PC" else "/" });
        if (res.submitted) p.goTo(std.mem.trim(u8, p.path_field.text(), " "));
        const again = ui.button(c, "", .{ .icon = "arrow.clockwise", .size = 11, .variant = .ghost });
        if (again.clicked) p.refresh();
        ui.tooltip(c, again, "Refresh");
        const nf = ui.button(c, "", .{ .icon = "plus", .size = 11, .variant = .ghost });
        if (nf.clicked) p.menu_action = .new_folder;
        ui.tooltip(c, nf, "New folder");
        ui.end(c);

        if (p.failure) |f| {
            ui.row(c, .{ .width = .fill, .padding = .xy(10, 6), .gap = 6, .align_items = .center, .background = th.danger.alpha(0.12) });
            ui.icon(c, "exclamationmark.triangle", .{ .size = 12, .color = th.danger });
            ui.text(c, f, .{ .size = 12, .color = th.danger, .wrap = true });
            ui.end(c);
        }

        const es = p.entries();
        if (p.listing == null) {
            ui.column(c, .{ .width = .fill, .grow = 1, .align_items = .center, .justify = .center, .gap = 8 });
            if (p.loading) ui.spinner(c, .{ .size = 18 });
            ui.end(c);
        } else {
            p.table.selection = &p.selection;
            p.table.key = .of(@as(*const Pane, p), Pane.keyOf);
            var tb = ui.table(c, &p.table, columns, p.order.items.len, .{
                .row_height = 24,
                .header_height = 24,
                .striped = false,
                .cell_menu = .{ .ctx = p, .build = cellMenu },
            });
            while (tb.next()) |row| {
                const e = es[p.order.items[row]];
                while (tb.cell()) |col| switch (col) {
                    0 => {
                        ui.row(c, .{ .gap = 6, .align_items = .center, .clip = true });
                        ui.icon(c, if (e.is_dir) "folder" else "doc", .{ .size = 13, .color = if (e.is_dir) th.accent else th.muted });
                        ui.text(c, e.name, .{ .size = 12, .color = tb.textColor() });
                        ui.end(c);
                    },
                    1 => if (!e.is_dir) ui.text(c, format.size(c.alloc(), e.size), .{ .size = 11, .color = tb.textColor() }),
                    else => if (e.mtime != 0) ui.text(c, format.date(c.alloc(), e.mtime), .{ .size = 11, .color = if (p.table.rowChosen(row)) tb.textColor() else th.muted }),
                };
            }
            const r = tb.end();
            if (r.sorted) p.sort();
            if (r.submitted) p.menu_action = .open;
        }
        action = p.afterFrame(c, action);
        return action;
    }

    /// What the frame's clicks asked for, then the dialogs.
    fn afterFrame(p: *Pane, c: *ui.Context, action_in: Action) Action {
        var action = action_in;
        const what = p.menu_action;
        p.menu_action = .none;
        const a = c.alloc();
        const current = p.currentEntry();
        switch (what) {
            .none => {},
            .open => if (current) |e| {
                if (p.openEntry(e, a) == .transfer) action = .transfer;
            },
            .transfer => action = .transfer,
            .edit => if (current) |e| {
                if (!e.is_dir) action = .edit;
            },
            .cd => if (current) |e| {
                if (e.is_dir) action = .cd;
            },
            .rename => if (current) |e| p.startRename(e),
            .new_folder => p.startNewFolder(),
            .refresh => p.refresh(),
            .delete => if (p.chosen(a).len > 0) p.delete_alert.show(),
        }
        p.nameDialog(c);
        const list = p.chosen(a);
        const n = list.len;
        const question = if (n == 1) c.print("Delete \"{s}\"?", .{list[0].name}) else c.print("Delete {d} items?", .{n});
        const detail: []const u8 = if (p.side == .local)
            "They go to the Recycle Bin, where you can restore them."
        else if (hasDir(list))
            "This removes the folders and everything in them from the server. It can't be undone."
        else
            "This removes them from the server. It can't be undone.";
        switch (ui.alertDialog(c, &p.delete_alert, question, detail, &.{ "Cancel", "Delete" })) {
            .chosen => |b| if (b == 1) p.deleteChosen(a, list),
            else => {},
        }
        return action;
    }

    fn deleteChosen(p: *Pane, a: std.mem.Allocator, list: []const Entry) void {
        for (list) |e| {
            const path = p.childPath(a, e.name) catch continue;
            if (p.side == .remote) {
                p.browser.remove(path, e);
            } else if (!myzig.shell.trash(path)) {
                p.fail("Couldn't move it to the Recycle Bin. Network drives and very large items have none, so it was left alone.");
            }
        }
        if (p.side == .local) p.refresh();
    }

    fn nameDialog(p: *Pane, c: *ui.Context) void {
        const d = ui.dialog(c, &p.name_dialog, .{ .width = .{ .px = 380 } }) orelse return;
        defer d.end();
        ui.text(c, if (p.renaming != null) "Rename" else "New folder", .{ .size = 15, .weight = .semibold });
        const r = ui.textField(c, &p.name_field, .{ .width = .fill, .label = "Name", .placeholder = "Name" });
        const name = std.mem.trim(u8, p.name_field.text(), " ");
        const ok = p.validName(name);
        ui.row(c, .{ .gap = 8, .justify = .end, .width = .fill });
        if (ui.button(c, "Cancel", .{ .size = 12 }).clicked) p.name_dialog.close();
        const go = ui.button(c, if (p.renaming != null) "Rename" else "Create", .{ .size = 12, .variant = .primary, .disabled = !ok }).clicked;
        ui.end(c);
        if ((go or r.submitted) and ok) {
            const a = c.alloc();
            const to = p.childPath(a, name) catch return;
            if (p.renaming) |old| {
                const from = p.childPath(a, old) catch return;
                if (!std.mem.eql(u8, from, to)) p.browser.rename(from, to);
            } else {
                p.browser.mkdir(to);
            }
            p.name_dialog.close();
        }
    }
};

fn hasDir(list: []const Entry) bool {
    for (list) |e| if (e.is_dir and !e.is_link) return true;
    return false;
}
