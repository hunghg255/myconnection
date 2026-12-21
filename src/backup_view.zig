//! The dialog that writes a backup, or restores one: a file, a passphrase,
//! and whether the passwords go too.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const backup = @import("backup.zig");
const Store = @import("store.zig").Store;
const keys = @import("keys.zig");

pub const BackupView = struct {
    dialog: ui.OverlayState = .{},
    mode: enum { save, restore } = .save,
    path: ui.TextBuffer = .{},
    pass: ui.TextBuffer = .{},
    pass2: ui.TextBuffer = .{},
    with_secrets: bool = true,
    problem: []const u8 = "",
    /// What it did: shown in place of the form.
    done_buf: [400]u8 = undefined,
    done: ?[]const u8 = null,

    pub fn startSave(v: *BackupView) void {
        v.reset(.save);
        var buf: [1024]u8 = undefined;
        const name = "myconnection." ++ backup.extension;
        v.path.set(if (keys.home) |h| std.fmt.bufPrint(&buf, "{s}{c}{s}", .{ h, std.fs.path.sep, name }) catch name else name);
        v.dialog.show();
    }

    pub fn startRestore(v: *BackupView) void {
        v.reset(.restore);
        v.dialog.show();
    }

    fn reset(v: *BackupView, mode: @TypeOf(v.mode)) void {
        v.mode = mode;
        v.path.set("");
        v.wipe();
        v.problem = "";
        v.done = null;
    }

    fn wipe(v: *BackupView) void {
        std.crypto.secureZero(u8, &v.pass.buf);
        std.crypto.secureZero(u8, &v.pass2.buf);
        v.pass.set("");
        v.pass2.set("");
    }

    pub fn view(v: *BackupView, c: *ui.Context, store: *Store) void {
        const th = c.theme;
        const d = ui.dialog(c, &v.dialog, .{ .width = .{ .px = 480 } }) orelse return;
        defer d.end();
        const saving = v.mode == .save;
        ui.text(c, if (saving) "Back Up Hosts" else "Restore from a Backup", .{ .size = 16, .weight = .bold });
        if (v.done) |msg| {
            ui.row(c, .{ .gap = 8, .align_items = .center });
            ui.icon(c, "checkmark.circle.fill", .{ .size = 16, .color = th.success });
            ui.text(c, msg, .{ .size = 13, .wrap = true });
            ui.end(c);
            ui.row(c, .{ .width = .fill, .padding = .{ .top = 4 } });
            ui.spacer(c);
            if (ui.button(c, "Done", .{ .size = 12, .variant = .primary }).clicked) v.dialog.close();
            ui.end(c);
            return;
        }
        ui.text(c, if (saving)
            "Hosts, snippets, port forwarding rules and accepted host keys, in one file sealed with a passphrase. Keep the passphrase: without it the file can't be opened."
        else
            "Adds the hosts, snippets and rules this app doesn't have yet. Hosts saved here already stay as they are.", .{ .size = 12, .color = th.muted, .wrap = true });

        ui.row(c, .{ .width = .fill, .gap = 6, .align_items = .end });
        _ = ui.textField(c, &v.path, .{ .label = "File", .placeholder = if (saving) "Where to save it" else "The backup file", .width = .fill });
        if (ui.button(c, "Choose…", .{ .size = 12 }).clicked) v.choose();
        ui.end(c);
        const a = ui.textField(c, &v.pass, .{ .password = true, .label = "Passphrase", .placeholder = if (saving) "At least 8 characters" else "The backup's passphrase", .width = .fill });
        var submitted = a.submitted;
        if (saving) {
            submitted = ui.textField(c, &v.pass2, .{ .password = true, .label = "Passphrase again", .placeholder = "The same again", .width = .fill }).submitted;
            _ = ui.checkbox(c, "Include saved passwords and 2FA secrets", &v.with_secrets);
        }
        if (v.problem.len > 0) ui.text(c, v.problem, .{ .size = 12, .color = th.danger, .wrap = true });
        ui.row(c, .{ .width = .fill, .gap = 8, .padding = .{ .top = 4 } });
        ui.spacer(c);
        if (ui.button(c, "Cancel", .{ .size = 12 }).clicked) {
            v.wipe();
            v.dialog.close();
        }
        const go = ui.button(c, if (saving) "Back Up" else "Restore", .{ .size = 12, .variant = .primary }).clicked;
        ui.end(c);
        if (go or submitted) {
            if (saving) v.save(store) else v.restore(store);
        }
    }

    fn choose(v: *BackupView) void {
        const gpa = std.heap.page_allocator;
        const dir = keys.home orelse "";
        if (v.mode == .save) {
            const got = myzig.dialog.save(gpa, .{ .title = "Save the backup", .button = "Save", .directory = dir, .name = "myconnection." ++ backup.extension, .extensions = &.{backup.extension} }) catch return orelse return;
            defer gpa.free(got);
            v.path.set(got);
        } else {
            const got = myzig.dialog.open(gpa, .{ .title = "Choose a backup", .button = "Choose", .directory = dir, .extensions = &.{backup.extension} }) catch return orelse return;
            defer myzig.dialog.freePaths(gpa, got);
            if (got.len > 0) v.path.set(got[0]);
        }
    }

    /// The path, with a leading `~` made the home folder.
    fn fullPath(v: *BackupView, buf: []u8) ?[]const u8 {
        const p = std.mem.trim(u8, v.path.text(), " ");
        if (p.len == 0) return null;
        if (p[0] == '~') if (keys.home) |h| return std.fmt.bufPrint(buf, "{s}{s}", .{ h, p[1..] }) catch null;
        return p;
    }

    fn save(v: *BackupView, store: *Store) void {
        var pbuf: [1100]u8 = undefined;
        const path = v.fullPath(&pbuf) orelse {
            v.problem = "Say where to save it.";
            return;
        };
        if (!std.mem.eql(u8, v.pass.text(), v.pass2.text())) {
            v.problem = "The two passphrases differ.";
            return;
        }
        var missed: usize = 0;
        const data = backup.write(store.gpa, store.io, store, v.pass.text(), v.with_secrets, &missed) catch |e| {
            v.problem = backup.describe(e);
            return;
        };
        defer store.gpa.free(data);
        writePrivate(store.io, path, data) catch {
            v.problem = "Couldn't write that file. Check the folder exists and you can write there.";
            return;
        };
        v.wipe();
        v.done = std.fmt.bufPrint(&v.done_buf, "Saved {d} hosts, {d} snippets and {d} rules to {s}.{s}", .{
            store.hosts.items.len,
            store.snippets.items.len,
            store.forwards.items.len,
            path,
            if (v.with_secrets and missed > 0) " The system's credential store didn't give the saved passwords, so they aren't in it." else if (!v.with_secrets) " Passwords aren't in it." else "",
        }) catch "Saved.";
    }

    fn restore(v: *BackupView, store: *Store) void {
        var pbuf: [1100]u8 = undefined;
        const path = v.fullPath(&pbuf) orelse {
            v.problem = "Choose the backup file.";
            return;
        };
        const data = std.Io.Dir.cwd().readFileAlloc(store.io, path, store.gpa, .limited(64 << 20)) catch {
            v.problem = "Couldn't read that file.";
            return;
        };
        defer store.gpa.free(data);
        const r = backup.restore(store.gpa, store.io, store, data, v.pass.text()) catch |e| {
            v.problem = backup.describe(e);
            return;
        };
        v.wipe();
        v.done = std.fmt.bufPrint(&v.done_buf, "Added {d} hosts ({d} were here already), {d} snippets, {d} rules and {d} saved passwords.{s}", .{
            r.hosts_added,
            r.hosts_kept,
            r.snippets,
            r.forwards,
            r.secrets,
            if (r.secrets_missed > 0) " The system's credential store refused some passwords: each asks the first time." else "",
        }) catch "Restored.";
    }
};

/// Writes `data` to `path` readable by the user alone: to a new file beside
/// it first, which then takes its place.
fn writePrivate(io: std.Io, path: []const u8, data: []const u8) !void {
    var tbuf: [1200]u8 = undefined;
    const tmp = try std.fmt.bufPrint(&tbuf, "{s}.part", .{path});
    const cwd = std.Io.Dir.cwd();
    cwd.deleteFile(io, tmp) catch {};
    const perms: std.Io.File.Permissions = if (@import("builtin").os.tag == .windows) .default_file else .fromMode(0o600);
    {
        const f = try cwd.createFile(io, tmp, .{ .exclusive = true, .permissions = perms });
        defer f.close(io);
        var wbuf: [4096]u8 = undefined;
        var w = f.writer(io, &wbuf);
        try w.interface.writeAll(data);
        try w.interface.flush();
    }
    errdefer cwd.deleteFile(io, tmp) catch {};
    try cwd.rename(tmp, cwd, path, io);
}
