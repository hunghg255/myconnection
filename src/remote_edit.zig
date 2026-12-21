//! A file on the server open in the app's own editor: read over the link,
//! edited here, written back on Save. Each open file has a task of its own
//! with its own file system on the link, so a slow save of one doesn't hold
//! up the others or the file panes.
//!
//! Before writing, it looks at the file on the server again: if its size or
//! time changed since it was read, someone else changed it, and the user is
//! asked before it's overwritten.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const files = @import("files");
const types = files.types;
const remote = files.remote;
const link_mod = @import("link.zig");
const Link = link_mod.Link;
const wake = @import("wake.zig");
const Io = std.Io;
const Dir = Io.Dir;

/// Larger files are for downloading: the editor holds the whole text.
pub const max_size = 5 << 20;

/// What the file was when it was read or last written.
const Stamp = struct {
    size: u64 = 0,
    mtime: i64 = 0,

    fn of(e: types.Entry) Stamp {
        return .{ .size = e.size, .mtime = e.mtime };
    }

    fn eql(a: Stamp, b: Stamp) bool {
        return a.size == b.size and a.mtime == b.mtime;
    }
};

const Job = union(enum) {
    load,
    /// The text, in `gpa`; `force` writes over a change made on the server.
    save: struct { text: []u8, force: bool },
};

pub const State = enum { loading, ready, failed };

pub const RemoteFile = struct {
    gpa: std.mem.Allocator,
    io: Io,
    link: Link,
    /// The file's full path on the server.
    path: []u8,
    // Main thread.
    state: State = .loading,
    editor: ?ui.CodeEditor = null,
    /// Changed since it was read or last saved.
    dirty: bool = false,
    saving: bool = false,
    /// Shown under the bar until the next save; in `gpa`.
    message: ?[]u8 = null,
    message_bad: bool = false,
    conflict_alert: ui.OverlayState = .{},
    // The task and what passes between it and the main thread, under `lock`.
    lock: Io.Mutex = .init,
    cond: Io.Condition = .init,
    task: ?Io.Future(void) = null,
    closing: bool = false,
    job: ?Job = null,
    fs: ?remote.Fs = null,
    stamp: Stamp = .{},
    answer: ?Answer = null,

    const Answer = union(enum) {
        loaded: []u8,
        saved,
        /// Changed on the server since it was read.
        conflict,
        /// The words, in `gpa`.
        failed: []u8,
    };

    pub fn create(gpa: std.mem.Allocator, io: Io, link: Link, path: []const u8) !*RemoteFile {
        const f = try gpa.create(RemoteFile);
        errdefer gpa.destroy(f);
        const p = try gpa.dupe(u8, path);
        errdefer gpa.free(p);
        f.* = .{ .gpa = gpa, .io = io, .link = link, .path = p, .job = .load };
        f.task = try io.concurrent(run, .{f});
        return f;
    }

    pub fn destroy(f: *RemoteFile) void {
        f.lock.lockUncancelable(f.io);
        f.closing = true;
        f.cond.broadcast(f.io);
        if (f.fs) |fs| link_mod.markStopping(fs);
        f.lock.unlock(f.io);
        if (f.task) |*t| t.cancel(f.io);
        if (f.fs) |fs| fs.deinit();
        if (f.job) |j| switch (j) {
            .save => |s| f.gpa.free(s.text),
            .load => {},
        };
        if (f.answer) |a| freeAnswer(f.gpa, a);
        if (f.editor) |*e| e.deinit();
        if (f.message) |m| f.gpa.free(m);
        f.gpa.free(f.path);
        f.gpa.destroy(f);
    }

    fn freeAnswer(gpa: std.mem.Allocator, a: Answer) void {
        switch (a) {
            .loaded, .failed => |s| gpa.free(s),
            .saved, .conflict => {},
        }
    }

    pub fn name(f: *const RemoteFile) []const u8 {
        return types.baseName(f.path);
    }

    /// Writes the text back; `force` over a change made on the server.
    pub fn save(f: *RemoteFile, force: bool) void {
        if (f.state != .ready or f.saving) return;
        const ed = &(f.editor orelse return);
        const text = ed.area.text(f.gpa);
        f.lock.lockUncancelable(f.io);
        defer f.lock.unlock(f.io);
        if (f.job != null) {
            f.gpa.free(text);
            return;
        }
        f.job = .{ .save = .{ .text = text, .force = force } };
        f.saving = true;
        f.cond.signal(f.io);
    }

    /// Reads it from the server again, dropping what wasn't saved.
    pub fn reload(f: *RemoteFile) void {
        if (f.saving) return;
        f.lock.lockUncancelable(f.io);
        defer f.lock.unlock(f.io);
        if (f.job != null) return;
        f.job = .load;
        f.state = .loading;
        f.cond.signal(f.io);
    }

    /// Takes what the task answered. Main thread, each frame.
    pub fn poll(f: *RemoteFile) void {
        f.lock.lockUncancelable(f.io);
        const answer = f.answer;
        f.answer = null;
        f.lock.unlock(f.io);
        const a = answer orelse return;
        switch (a) {
            .loaded => |text| {
                defer f.gpa.free(text);
                if (f.editor) |*e| {
                    e.area.reset(text);
                } else {
                    f.editor = .init(f.gpa, text, f.name());
                }
                f.editor.?.focus_next = .editor;
                f.state = .ready;
                f.dirty = false;
                f.setMessage(null, false);
            },
            .saved => {
                f.saving = false;
                f.dirty = false;
                f.setMessage("Saved to the server.", false);
            },
            .conflict => {
                f.saving = false;
                f.conflict_alert.show();
            },
            .failed => |said| {
                f.saving = false;
                if (f.editor == null) f.state = .failed;
                if (f.state == .loading) f.state = .ready;
                if (f.message) |m| f.gpa.free(m);
                f.message = said;
                f.message_bad = true;
            },
        }
    }

    fn setMessage(f: *RemoteFile, text: ?[]const u8, bad: bool) void {
        if (f.message) |m| f.gpa.free(m);
        f.message = if (text) |t| f.gpa.dupe(u8, t) catch null else null;
        f.message_bad = bad;
    }

    fn run(f: *RemoteFile) void {
        while (true) {
            f.lock.lockUncancelable(f.io);
            while ((f.job == null or f.answer != null) and !f.closing) f.cond.waitUncancelable(f.io, &f.lock);
            if (f.closing) {
                f.lock.unlock(f.io);
                return;
            }
            const job = f.job.?;
            f.lock.unlock(f.io);
            const answer: Answer = f.perform(job) catch |err| .{ .failed = f.words(err) catch {
                f.finish(job, null);
                continue;
            } };
            f.finish(job, answer);
        }
    }

    fn finish(f: *RemoteFile, job: Job, answer: ?Answer) void {
        switch (job) {
            .save => |s| f.gpa.free(s.text),
            .load => {},
        }
        f.lock.lockUncancelable(f.io);
        f.job = null;
        f.answer = answer orelse .{ .failed = &.{} };
        f.lock.unlock(f.io);
        wake.post();
    }

    fn words(f: *RemoteFile, err: anyerror) ![]u8 {
        const said = if (f.fs) |fs| link_mod.wordsFor(err, fs.errorText()) else "";
        const what = describe(err);
        // A failure may have closed the file system: open it again next time.
        if (f.fs) |fs| {
            if (isBroken(err)) {
                f.lock.lockUncancelable(f.io);
                f.fs = null;
                f.lock.unlock(f.io);
                fs.deinit();
            }
        }
        return if (said.len > 0)
            std.fmt.allocPrint(f.gpa, "{s} ({s})", .{ what, said })
        else
            f.gpa.dupe(u8, what);
    }

    fn ensureFs(f: *RemoteFile) !remote.Fs {
        if (f.fs) |fs| return fs;
        const fs = try f.link.open(f.gpa, f.io);
        f.lock.lockUncancelable(f.io);
        defer f.lock.unlock(f.io);
        f.fs = fs;
        return fs;
    }

    fn perform(f: *RemoteFile, job: Job) !Answer {
        const fs = try f.ensureFs();
        switch (job) {
            .load => {
                const e = try entryOf(fs, f.gpa, f.path);
                if (e.is_dir) return error.IsDir;
                if (e.size > max_size) return error.FileTooBig;
                const text = try f.download(fs);
                errdefer f.gpa.free(text);
                try checkText(text);
                f.stamp = .of(e);
                return .{ .loaded = text };
            },
            .save => |s| {
                if (!s.force) {
                    const now = entryOf(fs, f.gpa, f.path) catch |err| switch (err) {
                        // Removed meanwhile: writing it makes it again.
                        error.NoSuchFile, error.FileNotFound => null,
                        else => return err,
                    };
                    if (now == null or !Stamp.of(now.?).eql(f.stamp)) return .conflict;
                }
                try f.upload(fs, s.text);
                if (entryOf(fs, f.gpa, f.path)) |e| f.stamp = .of(e) else |_| {}
                return .saved;
            },
        }
    }

    /// A temporary file of this computer's for the transfer, readable by the
    /// user alone, removed afterwards.
    fn tempPath(f: *RemoteFile, buf: []u8) ![]const u8 {
        const dir = try myzig.path(f.gpa, .cache, "myconnection");
        defer f.gpa.free(dir);
        var r: [8]u8 = undefined;
        f.io.random(&r);
        return std.fmt.bufPrint(buf, "{s}{c}edit-{x}.tmp", .{ dir, std.fs.path.sep, std.mem.readInt(u64, &r, .little) });
    }

    fn createTemp(f: *RemoteFile, path: []const u8) !Io.File {
        const perms: Io.File.Permissions = if (@import("builtin").os.tag == .windows) .default_file else .fromMode(0o600);
        return Dir.cwd().createFile(f.io, path, .{ .exclusive = true, .read = true, .permissions = perms });
    }

    fn download(f: *RemoteFile, fs: remote.Fs) ![]u8 {
        var buf: [1024]u8 = undefined;
        const tmp = try f.tempPath(&buf);
        defer Dir.cwd().deleteFile(f.io, tmp) catch {};
        {
            const file = try f.createTemp(tmp);
            defer file.close(f.io);
            try fs.download(f.path, file, .{});
        }
        return Dir.cwd().readFileAlloc(f.io, tmp, f.gpa, .limited(max_size + 1)) catch |err| switch (err) {
            error.StreamTooLong => error.FileTooBig,
            else => err,
        };
    }

    fn upload(f: *RemoteFile, fs: remote.Fs, text: []const u8) !void {
        var buf: [1024]u8 = undefined;
        const tmp = try f.tempPath(&buf);
        defer Dir.cwd().deleteFile(f.io, tmp) catch {};
        {
            const file = try f.createTemp(tmp);
            defer file.close(f.io);
            var wbuf: [16 << 10]u8 = undefined;
            var w = file.writer(f.io, &wbuf);
            try w.interface.writeAll(text);
            try w.interface.flush();
        }
        const file = try Dir.cwd().openFile(f.io, tmp, .{});
        defer file.close(f.io);
        try fs.upload(file, f.path, .{});
    }
};

/// The listing's entry for `path`, from its folder's listing: every kind of
/// link lists, not every one has a stat.
fn entryOf(fs: remote.Fs, gpa: std.mem.Allocator, path: []const u8) !types.Entry {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const dir = types.parent(path);
    const base = types.baseName(path);
    const list = try fs.list(arena.allocator(), if (dir.len == 0) "/" else dir);
    for (list) |e| if (std.mem.eql(u8, e.name, base)) {
        var out = e;
        out.name = "";
        return out;
    };
    return error.NoSuchFile;
}

/// Text the editor can hold and write back unchanged: UTF-8 with no NULs.
fn checkText(text: []const u8) !void {
    if (std.mem.indexOfScalar(u8, text, 0) != null) return error.NotText;
    if (!std.unicode.utf8ValidateSlice(text)) return error.NotText;
}

fn isBroken(err: anyerror) bool {
    return switch (err) {
        error.NoSuchFile, error.FileNotFound, error.IsDir, error.FileTooBig, error.NotText, error.ServerDenied, error.SftpFailure, error.FtpRefused, error.SeaweedRefused => false,
        else => true,
    };
}

pub fn describe(err: anyerror) []const u8 {
    return switch (err) {
        error.IsDir => "That's a folder.",
        error.FileTooBig => "The file is over 5 MB: download it to work on it.",
        error.NotText => "The file isn't UTF-8 text, so it can't be edited here: download it instead.",
        else => link_mod.describe(err),
    };
}

/// The bar over an open file and the editor under it.
pub fn view(c: *ui.Context, f: *RemoteFile) void {
    const th = c.theme;
    ui.column(c, .{ .width = .fill, .height = .fill, .clip = true });
    defer ui.end(c);

    ui.row(c, .{ .width = .fill, .padding = .xy(10, 6), .gap = 8, .align_items = .center });
    ui.icon(c, "doc.text", .{ .size = 13, .color = th.muted });
    ui.column(c, .{ .grow = 1, .clip = true });
    ui.text(c, f.path, .{ .size = 12, .color = th.muted });
    ui.end(c);
    if (f.saving) {
        ui.spinner(c, .{ .size = 12 });
        ui.text(c, "Saving…", .{ .size = 11, .color = th.muted });
    } else if (f.dirty) {
        ui.text(c, "Not saved", .{ .size = 11, .color = th.warning });
    }
    const again = ui.button(c, "", .{ .icon = "arrow.clockwise", .size = 11, .variant = .ghost, .disabled = f.saving or f.state == .loading });
    if (again.clicked) f.reload();
    ui.tooltip(c, again, if (f.dirty) "Read it from the server again (drops your changes)" else "Read it from the server again");
    const save_clicked = ui.button(c, "Save", .{ .size = 11, .variant = .primary, .disabled = f.state != .ready or f.saving or !f.dirty }).clicked;
    ui.end(c);

    if (f.message) |m| {
        ui.row(c, .{ .width = .fill, .padding = .xy(10, 5), .gap = 6, .align_items = .center, .background = if (f.message_bad) th.danger.alpha(0.12) else th.success.alpha(0.1) });
        ui.icon(c, if (f.message_bad) "exclamationmark.triangle" else "checkmark", .{ .size = 12, .color = if (f.message_bad) th.danger else th.success });
        ui.text(c, m, .{ .size = 12, .wrap = true, .color = if (f.message_bad) th.danger else th.text });
        ui.end(c);
    }

    switch (f.state) {
        .loading => {
            ui.column(c, .{ .width = .fill, .grow = 1, .align_items = .center, .justify = .center });
            ui.spinner(c, .{ .size = 18 });
            ui.end(c);
        },
        .failed => {},
        .ready => if (f.editor) |*ed| {
            ed.read_only = f.saving;
            const r = ui.codeEditor(c, ed, .{ .height = .fill, .size = 13 });
            if (r.changed) {
                f.dirty = true;
                if (!f.message_bad) f.setMessage(null, false);
            }
        },
    }
    if (save_clicked or (f.dirty and c.shortcut(.{ .key = 's', .ctrl = true }))) f.save(false);

    switch (ui.alertDialog(c, &f.conflict_alert, "The file changed on the server", "Someone changed it since you opened it here. Saving replaces their changes with yours.", &.{ "Cancel", "Replace" })) {
        .chosen => |b| if (b == 1) f.save(true),
        else => {},
    }
}

test "what the editor takes" {
    try checkText("plain text\r\nwith ti\u{1ebf}ng vi\u{1ec7}t\n");
    try checkText("");
    try std.testing.expectError(error.NotText, checkText("ELF\x00\x01"));
    try std.testing.expectError(error.NotText, checkText("caf\xe9"));
}
