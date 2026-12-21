//! Snippets: commands kept to type into a terminal with a click. A button in
//! the terminal's bar lists them; a dialog adds and removes them.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const store_mod = @import("store.zig");
const Store = store_mod.Store;

pub const SnippetsView = struct {
    dialog: ui.OverlayState = .{},
    list: ui.OverlayState = .{},
    name: ui.TextBuffer = .{},
    command: ui.TextBuffer = .{},
    problem: []const u8 = "",

    pub fn show(v: *SnippetsView) void {
        v.name.set("");
        v.command.set("");
        v.problem = "";
        v.dialog.show();
    }

    /// The button for the terminal's bar, and its list. The snippet to type,
    /// by its index, when one is chosen.
    pub fn button(v: *SnippetsView, c: *ui.Context, store: *Store, enabled: bool) ?usize {
        const th = c.theme;
        const b = ui.button(c, "Snippets", .{ .icon = "chevron.left.forwardslash.chevron.right", .size = 11, .variant = .ghost, .disabled = !enabled });
        if (b.clicked) v.list.toggle();
        const p = ui.popover(c, &v.list, b, .{ .width = .{ .px = 300 } }) orelse return null;
        defer p.end();
        var chosen: ?usize = null;
        if (store.snippets.items.len == 0) {
            ui.text(c, "No snippets yet. Keep the commands you type often, then run them with a click.", .{ .size = 12, .color = th.muted, .wrap = true });
        }
        for (store.snippets.items, 0..) |sn, i| {
            ui.keyed(c, i);
            const row = ui.pressable(c, .{ .direction = .column, .width = .fill, .padding = .xy(8, 5), .radius = 6, .gap = 1, .clip = true }, th.surface_hover);
            ui.text(c, sn.name, .{ .size = 12, .weight = .medium });
            ui.text(c, sn.command, .{ .size = 11, .mono = true, .color = th.muted });
            ui.end(c);
            if (row.clicked) chosen = i;
        }
        ui.divider(c);
        if (ui.button(c, "Manage Snippets…", .{ .icon = "list.bullet", .size = 11, .variant = .ghost }).clicked) {
            v.list.close();
            v.show();
        }
        if (chosen != null) v.list.close();
        return chosen;
    }

    pub fn view(v: *SnippetsView, c: *ui.Context, store: *Store) void {
        const th = c.theme;
        const d = ui.dialog(c, &v.dialog, .{ .width = .{ .px = 520 } }) orelse return;
        defer d.end();
        ui.text(c, "Snippets", .{ .size = 16, .weight = .bold });
        ui.text(c, "Commands to type into the terminal with a click, from its Snippets button or the command palette (Ctrl+Shift+P).", .{ .size = 12, .color = th.muted, .wrap = true });

        ui.scroll(c, .{ .width = .fill, .max_height = 260, .gap = 4 });
        var remove: ?usize = null;
        for (store.snippets.items, 0..) |sn, i| {
            ui.keyed(c, i);
            ui.row(c, .{ .width = .fill, .padding = .xy(10, 6), .gap = 8, .align_items = .center, .radius = 6, .background = th.surface, .border = th.border });
            ui.column(c, .{ .width = .fill, .grow = 1, .gap = 1, .clip = true });
            ui.text(c, sn.name, .{ .size = 12, .weight = .medium });
            ui.text(c, sn.command, .{ .size = 11, .mono = true, .color = th.muted });
            ui.end(c);
            const del = ui.button(c, "", .{ .icon = "trash", .size = 10, .variant = .ghost });
            ui.tooltip(c, del, "Delete");
            if (del.clicked) remove = i;
            ui.end(c);
        }
        ui.end(c);
        if (remove) |i| {
            store.removeSnippet(i);
            store.save();
        }

        ui.text(c, "New snippet", .{ .size = 12, .weight = .semibold });
        ui.row(c, .{ .width = .fill, .gap = 8 });
        ui.column(c, .{ .width = .{ .px = 150 } });
        const n = ui.textField(c, &v.name, .{ .width = .fill, .size = 12, .label = "Name", .placeholder = "Disk usage" });
        ui.end(c);
        ui.column(c, .{ .width = .fill, .grow = 1 });
        const m = ui.textField(c, &v.command, .{ .width = .fill, .size = 12, .label = "Command", .placeholder = "df -h" });
        ui.end(c);
        ui.end(c);
        if (v.problem.len > 0) ui.text(c, v.problem, .{ .size = 12, .color = th.danger });

        ui.row(c, .{ .width = .fill, .gap = 8, .justify = .end });
        const add = ui.button(c, "Add", .{ .size = 12, .icon = "plus" }).clicked;
        if (ui.button(c, "Done", .{ .size = 12, .variant = .primary }).clicked) v.dialog.close();
        ui.end(c);
        if (add or n.submitted or m.submitted) {
            const command = std.mem.trim(u8, v.command.text(), " ");
            if (command.len == 0) {
                v.problem = "Write the command.";
                return;
            }
            const name = std.mem.trim(u8, v.name.text(), " ");
            store.addSnippet(.{ .name = if (name.len > 0) name else command, .command = command }) catch {
                v.problem = "Couldn't keep the snippet.";
                return;
            };
            store.save();
            v.name.set("");
            v.command.set("");
            v.problem = "";
        }
    }
};
