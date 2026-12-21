//! What a file pane asks of a disk, off the main thread: a task that runs
//! listings and changes in order, for the remote side over its own `Fs`, and
//! for the local side on this computer. The pane reads the answers each frame.
const std = @import("std");
const builtin = @import("builtin");
const files = @import("files");
const types = files.types;
const remote = files.remote;
const Entry = types.Entry;
const Link = @import("link.zig").Link;
const link_mod = @import("link.zig");
const wake = @import("wake.zig");
const Io = std.Io;
const Dir = Io.Dir;

pub const Listing = struct {
    arena: std.heap.ArenaAllocator,
    path: []const u8,
    entries: []Entry,

    pub fn deinit(l: *Listing) void {
        l.arena.deinit();
    }
};

const Job = union(enum) {
    /// Where a login starts, then its listing.
    home: []u8,
    list: []u8,
    mkdir: []u8,
    rename: [2][]u8,
    remove: struct { path: []u8, entry: Entry },

    fn deinit(j: Job, gpa: std.mem.Allocator) void {
        switch (j) {
            .home, .list, .mkdir => |p| gpa.free(p),
            .rename => |r| {
                gpa.free(r[0]);
                gpa.free(r[1]);
            },
            .remove => |r| gpa.free(r.path),
        }
    }
};

/// Whether `path` is the list of drives, above each drive's root on Windows.
pub fn isDriveList(path: []const u8) bool {
    return builtin.os.tag == .windows and path.len == 0;
}

/// The directory above a local path: on Windows, a drive's root leads to the
/// list of drives.
pub fn localParent(path: []const u8) []const u8 {
    if (isDriveList(path)) return path;
    return std.fs.path.dirname(path) orelse (if (builtin.os.tag == .windows) "" else path);
}

extern "kernel32" fn GetLogicalDrives() callconv(.winapi) u32;

fn listDrives(a: std.mem.Allocator) ![]Entry {
    if (builtin.os.tag != .windows) return &.{};
    var out: std.ArrayList(Entry) = .empty;
    const mask = GetLogicalDrives();
    for (0..26) |i| {
        if (mask & (@as(u32, 1) << @intCast(i)) == 0) continue;
        const name = try std.fmt.allocPrint(a, "{c}:\\", .{@as(u8, @intCast('A' + i))});
        try out.append(a, .{ .name = name, .is_dir = true });
    }
    return out.toOwnedSlice(a);
}

const FileAttributeData = extern struct {
    attributes: u32,
    created: [2]u32,
    accessed: [2]u32,
    written: [2]u32,
    size_high: u32,
    size_low: u32,
};
extern "kernel32" fn GetFileAttributesExW(name: [*:0]const u16, level: u32, data: *FileAttributeData) callconv(.winapi) i32;

const attribute_directory = 0x10;
const attribute_reparse_point = 0x400;
/// Seconds between the Windows epoch (1601) and Unix's (1970).
const epoch_difference = 11644473600;

/// Fills in `entry` without opening the file. `Dir.statFile` opens it, and for
/// one another program holds exclusively (NTUSER.DAT in every home folder)
/// std retries for seconds before giving up.
fn statWindows(a: std.mem.Allocator, dir: []const u8, entry: *Entry) void {
    const full = std.fs.path.join(a, &.{ dir, entry.name }) catch return;
    const wide = std.unicode.utf8ToUtf16LeAllocZ(a, full) catch return;
    var data: FileAttributeData = undefined;
    if (GetFileAttributesExW(wide, 0, &data) == 0) return;
    entry.is_dir = data.attributes & attribute_directory != 0;
    if (data.attributes & attribute_reparse_point != 0) entry.is_link = true;
    entry.size = if (entry.is_dir) 0 else (@as(u64, data.size_high) << 32) | data.size_low;
    const ticks = (@as(u64, data.written[1]) << 32) | data.written[0];
    entry.mtime = @as(i64, @intCast(ticks / 10_000_000)) - epoch_difference;
}

fn listLocal(a: std.mem.Allocator, io: Io, path: []const u8) ![]Entry {
    if (isDriveList(path)) return listDrives(a);
    var dir = try Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer dir.close(io);
    var out: std.ArrayList(Entry) = .empty;
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        var entry: Entry = .{ .name = try a.dupe(u8, e.name), .is_dir = e.kind == .directory, .is_link = e.kind == .sym_link };
        if (builtin.os.tag == .windows) {
            statWindows(a, path, &entry);
        } else if (dir.statFile(io, e.name, .{})) |st| {
            entry.size = if (st.kind == .directory) 0 else st.size;
            entry.is_dir = st.kind == .directory;
            entry.mtime = @intCast(@divFloor(st.mtime.nanoseconds, std.time.ns_per_s));
        } else |_| {}
        try out.append(a, entry);
    }
    return out.toOwnedSlice(a);
}

pub const Browser = struct {
    gpa: std.mem.Allocator,
    io: Io,
    /// Null for this computer's disks.
    link: ?Link,
    fs: ?remote.Fs = null,
    lock: Io.Mutex = .init,
    cond: Io.Condition = .init,
    queue: std.ArrayList(Job) = .empty,
    closing: bool = false,
    busy: bool = false,
    task: ?Io.Future(void) = null,
    // Answers, under `lock`, until the pane takes them.
    listing: ?Listing = null,
    /// Allocated with `gpa`.
    failure: ?[]u8 = null,
    /// Something changed on disk: list again.
    changed: bool = false,
    /// The login's own folder on the server, once known; in `gpa`.
    home: ?[]u8 = null,

    /// Starts it. It must not move.
    pub fn create(gpa: std.mem.Allocator, io: Io, link: ?Link) !*Browser {
        const b = try gpa.create(Browser);
        errdefer gpa.destroy(b);
        b.* = .{ .gpa = gpa, .io = io, .link = link };
        b.task = try io.concurrent(run, .{b});
        return b;
    }

    /// Stops and frees it, cancelling what it waits on.
    pub fn destroy(b: *Browser) void {
        b.lock.lockUncancelable(b.io);
        b.closing = true;
        b.cond.broadcast(b.io);
        if (b.fs) |fs| link_mod.markStopping(fs);
        b.lock.unlock(b.io);
        if (b.task) |*t| t.cancel(b.io);
        if (b.fs) |fs| fs.deinit();
        for (b.queue.items) |j| j.deinit(b.gpa);
        b.queue.deinit(b.gpa);
        if (b.listing) |*l| l.deinit();
        if (b.failure) |f| b.gpa.free(f);
        if (b.home) |h| b.gpa.free(h);
        b.gpa.destroy(b);
    }

    fn push(b: *Browser, job: Job) void {
        b.lock.lockUncancelable(b.io);
        defer b.lock.unlock(b.io);
        b.queue.append(b.gpa, job) catch {
            job.deinit(b.gpa);
            return;
        };
        b.cond.signal(b.io);
    }

    pub fn goHome(b: *Browser, fallback: []const u8) void {
        const p = b.gpa.dupe(u8, fallback) catch return;
        b.push(.{ .home = p });
    }

    pub fn list(b: *Browser, path: []const u8) void {
        const p = b.gpa.dupe(u8, path) catch return;
        b.push(.{ .list = p });
    }

    pub fn mkdir(b: *Browser, path: []const u8) void {
        const p = b.gpa.dupe(u8, path) catch return;
        b.push(.{ .mkdir = p });
    }

    pub fn rename(b: *Browser, from: []const u8, to: []const u8) void {
        const f = b.gpa.dupe(u8, from) catch return;
        const t = b.gpa.dupe(u8, to) catch {
            b.gpa.free(f);
            return;
        };
        b.push(.{ .rename = .{ f, t } });
    }

    pub fn remove(b: *Browser, path: []const u8, entry: Entry) void {
        const p = b.gpa.dupe(u8, path) catch return;
        var e = entry;
        e.name = "";
        b.push(.{ .remove = .{ .path = p, .entry = e } });
    }

    pub fn isBusy(b: *Browser) bool {
        b.lock.lockUncancelable(b.io);
        defer b.lock.unlock(b.io);
        return b.busy or b.queue.items.len > 0;
    }

    /// The newest listing, now the caller's.
    pub fn takeListing(b: *Browser) ?Listing {
        b.lock.lockUncancelable(b.io);
        defer b.lock.unlock(b.io);
        defer b.listing = null;
        return b.listing;
    }

    /// The newest failure, now the caller's (`gpa`).
    pub fn takeFailure(b: *Browser) ?[]u8 {
        b.lock.lockUncancelable(b.io);
        defer b.lock.unlock(b.io);
        defer b.failure = null;
        return b.failure;
    }

    /// The login's own folder on the server, into `buf`, once known.
    pub fn homeDir(b: *Browser, buf: []u8) ?[]const u8 {
        b.lock.lockUncancelable(b.io);
        defer b.lock.unlock(b.io);
        const h = b.home orelse return null;
        if (h.len > buf.len) return null;
        @memcpy(buf[0..h.len], h);
        return buf[0..h.len];
    }

    pub fn takeChanged(b: *Browser) bool {
        b.lock.lockUncancelable(b.io);
        defer b.lock.unlock(b.io);
        defer b.changed = false;
        return b.changed;
    }

    fn run(b: *Browser) void {
        while (true) {
            b.lock.lockUncancelable(b.io);
            b.busy = false;
            while (b.queue.items.len == 0 and !b.closing) b.cond.waitUncancelable(b.io, &b.lock);
            if (b.closing) {
                b.lock.unlock(b.io);
                return;
            }
            const job = b.queue.orderedRemove(0);
            b.busy = true;
            b.lock.unlock(b.io);
            defer job.deinit(b.gpa);
            b.perform(job) catch |err| b.report(err);
            wake.post();
        }
    }

    fn report(b: *Browser, err: anyerror) void {
        const words = if (b.fs) |fs| link_mod.wordsFor(err, fs.errorText()) else "";
        const text = if (words.len > 0)
            std.fmt.allocPrint(b.gpa, "{s} ({s})", .{ link_mod.describe(err), words }) catch return
        else
            b.gpa.dupe(u8, link_mod.describe(err)) catch return;
        b.lock.lockUncancelable(b.io);
        defer b.lock.unlock(b.io);
        if (b.failure) |old| b.gpa.free(old);
        b.failure = text;
    }

    /// The remote file system, opened when first needed, and again after a
    /// failure closed it. Null on this computer.
    fn ensureFs(b: *Browser) !?remote.Fs {
        const link = b.link orelse return null;
        if (b.fs) |fs| return fs;
        const fs = try link.open(b.gpa, b.io);
        b.lock.lockUncancelable(b.io);
        defer b.lock.unlock(b.io);
        b.fs = fs;
        return fs;
    }

    fn perform(b: *Browser, job: Job) !void {
        const fs = try b.ensureFs();
        switch (job) {
            .home => |fallback| {
                var arena: std.heap.ArenaAllocator = .init(b.gpa);
                defer arena.deinit();
                const home: ?[]u8 = if (fs) |f| f.home(arena.allocator()) catch |err| if (fallback.len > 0) null else return err else null;
                if (home) |h| if (b.gpa.dupe(u8, h)) |own| {
                    b.lock.lockUncancelable(b.io);
                    defer b.lock.unlock(b.io);
                    if (b.home) |old| b.gpa.free(old);
                    b.home = own;
                } else |_| {};
                const start = if (fallback.len > 0) fallback else home orelse fallback;
                try b.doList(fs, start);
            },
            .list => |path| try b.doList(fs, path),
            .mkdir => |path| {
                if (fs) |f| try f.mkdir(path) else try Dir.cwd().createDir(b.io, path, .default_dir);
                b.markChanged();
            },
            .rename => |r| {
                if (fs) |f| {
                    try f.rename(r[0], r[1]);
                } else {
                    const cwd = Dir.cwd();
                    try cwd.rename(r[0], cwd, r[1], b.io);
                }
                b.markChanged();
            },
            .remove => |r| {
                if (fs) |f| try remote.removeTree(f, b.gpa, r.path, r.entry, .{});
                b.markChanged();
            },
        }
    }

    fn markChanged(b: *Browser) void {
        b.lock.lockUncancelable(b.io);
        defer b.lock.unlock(b.io);
        b.changed = true;
    }

    fn doList(b: *Browser, fs: ?remote.Fs, path: []const u8) !void {
        var l: Listing = .{ .arena = .init(b.gpa), .path = "", .entries = &.{} };
        errdefer l.arena.deinit();
        const a = l.arena.allocator();
        l.path = try a.dupe(u8, path);
        l.entries = if (fs) |f| try f.list(a, path) else try listLocal(a, b.io, path);
        b.lock.lockUncancelable(b.io);
        defer b.lock.unlock(b.io);
        if (b.listing) |*old| old.deinit();
        b.listing = l;
    }
};

test "going up a local path" {
    if (builtin.os.tag != .windows) return error.SkipZigTest;
    try std.testing.expectEqualStrings("C:\\a", localParent("C:\\a\\b"));
    try std.testing.expectEqualStrings("C:\\", localParent("C:\\a"));
    try std.testing.expectEqualStrings("", localParent("C:\\"));
    try std.testing.expectEqualStrings("", localParent(""));
}

test "a local listing has names, kinds, sizes and times" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "t\u{1ec7}p.txt", .data = "12345" });
    try tmp.dir.createDir(io, "sub", .default_dir);
    var buf: [1024]u8 = undefined;
    const n = try tmp.dir.realPath(io, &buf);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const list = try listLocal(arena.allocator(), io, buf[0..n]);
    try std.testing.expectEqual(2, list.len);
    var seen: usize = 0;
    for (list) |e| {
        // This century, whichever clock wrote it.
        try std.testing.expect(e.mtime > 1_000_000_000);
        if (std.mem.eql(u8, e.name, "sub")) {
            try std.testing.expect(e.is_dir);
            seen += 1;
        } else {
            try std.testing.expectEqualStrings("t\u{1ec7}p.txt", e.name);
            try std.testing.expectEqual(5, e.size);
            try std.testing.expect(!e.is_dir);
            seen += 1;
        }
    }
    try std.testing.expectEqual(2, seen);
}
