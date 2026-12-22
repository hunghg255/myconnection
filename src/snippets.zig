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
    /// The snippet the form changes; a new one when null.
    editing: ?usize = null,

    pub fn show(v: *SnippetsView) void {
        v.clearForm();
        v.dialog.show();
    }

    fn clearForm(v: *SnippetsView) void {
        v.name.set("");
        v.command.set("");
        v.problem = "";
        v.editing = null;
    }

    /// Keeps what the form holds: a new snippet, or the one being changed.
    /// False when there's nothing to keep or it couldn't.
    fn keep(v: *SnippetsView, store: *Store) bool {
        const command = std.mem.trim(u8, v.command.text(), " ");
        if (command.len == 0) {
            v.problem = "Write the command.";
            return false;
        }
        const name = std.mem.trim(u8, v.name.text(), " ");
        const x: store_mod.Snippet = .{ .name = if (name.len > 0) name else command, .command = command };
        const ok = if (v.editing) |i| store.replaceSnippet(i, x) else store.addSnippet(x);
        ok catch {
            v.problem = "Couldn't keep the snippet.";
            return false;
        };
        store.save();
        v.clearForm();
        return true;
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
            const this = v.editing == i;
            ui.row(c, .{ .width = .fill, .padding = .xy(10, 6), .gap = 8, .align_items = .center, .radius = 6, .background = th.surface, .border = if (this) th.accent else th.border });
            ui.column(c, .{ .width = .fill, .grow = 1, .gap = 1, .clip = true });
            ui.text(c, sn.name, .{ .size = 12, .weight = .medium });
            ui.text(c, sn.command, .{ .size = 11, .mono = true, .color = th.muted });
            ui.end(c);
            const ed = ui.button(c, "", .{ .icon = "pencil", .size = 10, .variant = .ghost });
            ui.tooltip(c, ed, "Change");
            if (ed.clicked) {
                v.editing = i;
                v.name.set(sn.name);
                v.command.set(sn.command);
                v.problem = "";
            }
            const del = ui.button(c, "", .{ .icon = "trash", .size = 10, .variant = .ghost });
            ui.tooltip(c, del, "Delete");
            if (del.clicked) remove = i;
            ui.end(c);
        }
        ui.end(c);
        if (remove) |i| {
            store.removeSnippet(i);
            store.save();
            if (v.editing) |e| {
                if (e == i) v.clearForm() else if (e > i) v.editing = e - 1;
            }
        }

        ui.text(c, if (v.editing != null) "Change snippet" else "New snippet", .{ .size = 12, .weight = .semibold });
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
        if (v.editing != null and ui.button(c, "Cancel", .{ .size = 12, .variant = .ghost }).clicked) v.clearForm();
        const add = ui.button(c, if (v.editing != null) "Save Changes" else "Add", .{ .size = 12, .icon = if (v.editing != null) "checkmark" else "plus" }).clicked;
        const done = ui.button(c, "Done", .{ .size = 12, .variant = .primary }).clicked;
        ui.end(c);
        if (add or n.submitted or m.submitted) _ = v.keep(store);
        if (done) {
            // What's typed and not added yet is kept too, not lost.
            const typed = std.mem.trim(u8, v.command.text(), " ").len > 0;
            if (!typed or v.keep(store)) {
                v.clearForm();
                v.dialog.close();
            }
        }
    }
};
