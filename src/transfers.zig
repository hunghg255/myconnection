//! The transfer queue of a session: a few tasks take items in order, each with
//! a file system of its own on the session's link, so one big file doesn't
//! hold up the next or the listings. Main thread adds and reads; atomics carry
//! the progress.
const std = @import("std");
const files = @import("files");
const types = files.types;
const remote = files.remote;
const scp = files.scp;
const link_mod = @import("link.zig");
const Link = link_mod.Link;
const wake = @import("wake.zig");
const Io = std.Io;

pub const Direction = enum { up, down };
pub const Method = enum { sftp, scp, ftp, seaweedfs };
pub const State = enum(u8) { queued, running, done, failed, cancelled };

const workers = 3;
/// Lines of "left out" kept per transfer.
const max_skipped_shown = 50;

pub const Item = struct {
    gpa: std.mem.Allocator,
    name: []u8,
    local: []u8,
    remote_path: []u8,
    entry: types.Entry,
    direction: Direction,
    method: Method,
    state: std.atomic.Value(State) = .init(.queued),
    total: std.atomic.Value(u64) = .init(0),
    done: std.atomic.Value(u64) = .init(0),
    cancel: std.atomic.Value(bool) = .init(false),
    started_ms: std.atomic.Value(i64) = .init(0),
    ended_ms: std.atomic.Value(i64) = .init(0),
    /// Why it failed. Written before `state` becomes `.failed`.
    err: [240]u8 = undefined,
    err_len: usize = 0,
    /// What was left out of a folder. Its task adds to the list; others read
    /// it once `state` says the item ended. The count goes on past the list.
    skipped_count: std.atomic.Value(u32) = .init(0),
    skipped: std.ArrayList([]u8) = .empty,

    fn destroy(it: *Item) void {
        for (it.skipped.items) |s| it.gpa.free(s);
        it.skipped.deinit(it.gpa);
        it.gpa.free(it.name);
        it.gpa.free(it.local);
        it.gpa.free(it.remote_path);
        it.gpa.destroy(it);
    }

    pub fn errorText(it: *const Item) []const u8 {
        return it.err[0..it.err_len];
    }

    fn setError(it: *Item, err: anyerror, words: []const u8) void {
        const line = if (words.len > 0)
            std.fmt.bufPrint(&it.err, "{s} ({s})", .{ link_mod.describe(err), words }) catch link_mod.describe(err)
        else
            link_mod.describe(err);
        if (line.ptr != &it.err) {
            const n = @min(line.len, it.err.len);
            @memcpy(it.err[0..n], line[0..n]);
            it.err_len = n;
        } else it.err_len = line.len;
    }

    fn progress(it: *Item) types.Progress {
        return .{ .ctx = it, .add_fn = onAdd, .cancelled_fn = onCancelled, .skipped_fn = onSkipped };
    }

    fn onSkipped(ctx: ?*anyopaque, what: []const u8) void {
        const it: *Item = @ptrCast(@alignCast(ctx.?));
        _ = it.skipped_count.fetchAdd(1, .monotonic);
        if (it.skipped.items.len >= max_skipped_shown) return;
        const copy = it.gpa.dupe(u8, what) catch return;
        it.skipped.append(it.gpa, copy) catch it.gpa.free(copy);
    }

    fn onAdd(ctx: ?*anyopaque, n: u64) void {
        const it: *Item = @ptrCast(@alignCast(ctx.?));
        _ = it.done.fetchAdd(n, .monotonic);
        wake.progress();
    }

    fn onCancelled(ctx: ?*anyopaque) bool {
        const it: *Item = @ptrCast(@alignCast(ctx.?));
        return it.cancel.load(.acquire);
    }

    /// Bytes a second, since it started.
    pub fn speed(it: *const Item, now_ms: i64) f64 {
        const started = it.started_ms.load(.monotonic);
        if (started == 0) return 0;
        const ended = it.ended_ms.load(.monotonic);
        const until = if (ended != 0) ended else now_ms;
        const ms = @max(until - started, 1);
        return @as(f64, @floatFromInt(it.done.load(.monotonic))) * 1000 / @as(f64, @floatFromInt(ms));
    }
};

pub const Queue = struct {
    gpa: std.mem.Allocator,
    io: Io,
    link: Link,
    lock: Io.Mutex = .init,
    cond: Io.Condition = .init,
    /// Added and removed on the main thread, under `lock`.
    items: std.ArrayList(*Item) = .empty,
    closing: bool = false,
    tasks: [workers]?Io.Future(void) = @splat(null),
    /// File systems in use, so that closing can reach them.
    fs_slots: [workers]?remote.Fs = @splat(null),
    started: usize = 0,
    /// A transfer ended since the panes last looked.
    finished_up: std.atomic.Value(bool) = .init(false),
    finished_down: std.atomic.Value(bool) = .init(false),

    pub fn init(gpa: std.mem.Allocator, io: Io, link: Link) Queue {
        return .{ .gpa = gpa, .io = io, .link = link };
    }

    /// Stops what's running and frees all. The queue's tasks return as their
    /// file systems fail or see `cancel`.
    pub fn deinit(q: *Queue) void {
        q.lock.lockUncancelable(q.io);
        q.closing = true;
        for (q.items.items) |it| it.cancel.store(true, .release);
        for (q.fs_slots) |s| if (s) |fs| link_mod.markStopping(fs);
        q.cond.broadcast(q.io);
        q.lock.unlock(q.io);
        for (&q.tasks) |*t| if (t.*) |*f| {
            f.cancel(q.io);
            t.* = null;
        };
        for (q.items.items) |it| it.destroy();
        q.items.deinit(q.gpa);
    }

    /// Queues a transfer. Main thread.
    pub fn add(q: *Queue, direction: Direction, method: Method, local: []const u8, remote_path: []const u8, entry: types.Entry) !void {
        const it = try q.gpa.create(Item);
        errdefer q.gpa.destroy(it);
        const name = try q.gpa.dupe(u8, if (direction == .up) std.fs.path.basename(local) else types.baseName(remote_path));
        errdefer q.gpa.free(name);
        const l = try q.gpa.dupe(u8, local);
        errdefer q.gpa.free(l);
        const r = try q.gpa.dupe(u8, remote_path);
        errdefer q.gpa.free(r);
        var e = entry;
        e.name = "";
        it.* = .{ .gpa = q.gpa, .name = name, .local = l, .remote_path = r, .entry = e, .direction = direction, .method = method };
        q.lock.lockUncancelable(q.io);
        defer q.lock.unlock(q.io);
        try q.items.append(q.gpa, it);
        if (q.started < workers) {
            const slot = q.started;
            q.tasks[slot] = q.io.concurrent(run, .{ q, slot }) catch |err| {
                _ = q.items.pop();
                it.destroy();
                return err;
            };
            q.started += 1;
        }
        q.cond.signal(q.io);
    }

    /// Removes those that ended. Main thread.
    pub fn clearFinished(q: *Queue) void {
        q.lock.lockUncancelable(q.io);
        defer q.lock.unlock(q.io);
        var i: usize = 0;
        while (i < q.items.items.len) {
            const it = q.items.items[i];
            switch (it.state.load(.acquire)) {
                .done, .failed, .cancelled => {
                    _ = q.items.orderedRemove(i);
                    it.destroy();
                },
                else => i += 1,
            }
        }
    }

    pub fn takeFinished(q: *Queue, direction: Direction) bool {
        const flag = if (direction == .up) &q.finished_up else &q.finished_down;
        return flag.swap(false, .acq_rel);
    }

    fn nowMs(q: *Queue) i64 {
        return Io.Timestamp.now(q.io, .awake).toMilliseconds();
    }

    /// The next queued item, now running; null when closing.
    fn next(q: *Queue) ?*Item {
        q.lock.lockUncancelable(q.io);
        defer q.lock.unlock(q.io);
        while (true) {
            if (q.closing) return null;
            for (q.items.items) |it| {
                if (it.state.load(.acquire) != .queued) continue;
                if (it.cancel.load(.acquire)) {
                    it.state.store(.cancelled, .release);
                    continue;
                }
                it.state.store(.running, .release);
                return it;
            }
            q.cond.waitUncancelable(q.io, &q.lock);
        }
    }

    fn setSlot(q: *Queue, slot: usize, fs: ?remote.Fs) void {
        q.lock.lockUncancelable(q.io);
        defer q.lock.unlock(q.io);
        q.fs_slots[slot] = fs;
    }

    fn run(q: *Queue, slot: usize) void {
        var fs: ?remote.Fs = null;
        defer if (fs) |f| {
            q.setSlot(slot, null);
            f.deinit();
        };
        while (q.next()) |it| {
            it.started_ms.store(q.nowMs(), .monotonic);
            const result = q.perform(it, &fs, slot);
            it.ended_ms.store(q.nowMs(), .monotonic);
            if (result) |_| {
                it.state.store(.done, .release);
            } else |err| {
                if (err == error.Cancelled) {
                    it.state.store(.cancelled, .release);
                } else {
                    const words = if (it.err_len > 0) it.errorText() else if (fs) |f| link_mod.wordsFor(err, f.errorText()) else "";
                    var copy: [160]u8 = undefined;
                    const n = @min(words.len, copy.len);
                    @memcpy(copy[0..n], words[0..n]);
                    it.setError(err, copy[0..n]);
                    it.state.store(.failed, .release);
                }
                // A failure may have left it out of step: the next opens anew.
                if (err != error.Cancelled) if (fs) |f| {
                    q.setSlot(slot, null);
                    f.deinit();
                    fs = null;
                };
            }
            (if (it.direction == .up) &q.finished_up else &q.finished_down).store(true, .release);
            wake.post();
        }
    }

    fn perform(q: *Queue, it: *Item, fs_slot: *?remote.Fs, slot: usize) !void {
        const p = it.progress();
        if (it.method == .scp) {
            var failure: scp.Failure = .{};
            const conn = q.link.ssh;
            if (it.direction == .up) {
                it.total.store(try remote.localSize(q.gpa, q.io, it.local, p), .monotonic);
                scp.upload(q.gpa, q.io, conn, it.local, it.remote_path, p, &failure) catch |err| {
                    q.noteScp(it, &failure);
                    return err;
                };
            } else {
                it.total.store(it.entry.size, .monotonic);
                scp.download(q.gpa, q.io, conn, it.remote_path, it.local, p, &failure) catch |err| {
                    q.noteScp(it, &failure);
                    return err;
                };
            }
            return;
        }
        const fs = fs_slot.* orelse blk: {
            const opened = try q.link.open(q.gpa, q.io);
            fs_slot.* = opened;
            q.setSlot(slot, opened);
            break :blk opened;
        };
        if (it.direction == .up) {
            it.total.store(try remote.localSize(q.gpa, q.io, it.local, p), .monotonic);
            try remote.uploadTree(fs, q.gpa, q.io, it.local, it.remote_path, p);
        } else {
            it.total.store(try remote.remoteSize(fs, q.gpa, it.remote_path, it.entry, p), .monotonic);
            try remote.downloadTree(fs, q.gpa, q.io, it.remote_path, it.local, it.entry, p);
        }
    }

    fn noteScp(q: *Queue, it: *Item, failure: *const scp.Failure) void {
        _ = q;
        const t = failure.text();
        const n = @min(t.len, it.err.len);
        @memcpy(it.err[0..n], t[0..n]);
        it.err_len = n;
    }
};
