//! A remote file system over SFTP, FTP or a SeaweedFS filer, and the recursive
//! operations all get from it: whole directories uploaded, downloaded and removed.
const std = @import("std");
const types = @import("remote_types.zig");
const Sftp = @import("sftp.zig").Sftp;
const Ftp = @import("ftp.zig").Ftp;
const Seaweed = @import("seaweed.zig").Seaweed;
const Entry = types.Entry;
const Progress = types.Progress;
const Io = std.Io;
const Dir = Io.Dir;

pub const Fs = union(enum) {
    sftp: *Sftp,
    ftp: *Ftp,
    seaweed: *Seaweed,

    pub fn deinit(fs: Fs) void {
        switch (fs) {
            inline else => |x| x.deinit(),
        }
    }

    /// The server's words for the last failure, if it gave any.
    pub fn errorText(fs: Fs) []const u8 {
        return switch (fs) {
            inline else => |x| x.errorText(),
        };
    }

    /// Where a login starts, in `a`.
    pub fn home(fs: Fs, a: std.mem.Allocator) ![]u8 {
        return switch (fs) {
            .sftp => |s| s.realpath(a, "."),
            .ftp => |f| f.pwd(a),
            .seaweed => |w| w.home(a),
        };
    }

    pub fn list(fs: Fs, a: std.mem.Allocator, path: []const u8) ![]Entry {
        return switch (fs) {
            inline else => |x| x.list(a, path),
        };
    }

    pub fn mkdir(fs: Fs, path: []const u8) !void {
        return switch (fs) {
            inline else => |x| x.mkdir(path),
        };
    }

    pub fn remove(fs: Fs, path: []const u8) !void {
        return switch (fs) {
            inline else => |x| x.remove(path),
        };
    }

    pub fn rmdir(fs: Fs, path: []const u8) !void {
        return switch (fs) {
            inline else => |x| x.rmdir(path),
        };
    }

    pub fn rename(fs: Fs, from: []const u8, to: []const u8) !void {
        return switch (fs) {
            inline else => |x| x.rename(from, to),
        };
    }

    pub fn isDir(fs: Fs, path: []const u8) !bool {
        return switch (fs) {
            .sftp => |s| (try s.stat(path)).is_dir,
            .ftp => |f| f.isDir(path),
            .seaweed => |w| w.isDir(path),
        };
    }

    pub fn download(fs: Fs, path: []const u8, file: Io.File, progress: Progress) !void {
        return switch (fs) {
            inline else => |x| x.download(path, file, progress),
        };
    }

    pub fn upload(fs: Fs, file: Io.File, path: []const u8, progress: Progress) !void {
        return switch (fs) {
            .sftp => |s| s.upload(file, path, 0o644, progress),
            .ftp => |f| f.upload(file, path, progress),
            .seaweed => |w| w.upload(file, path, progress),
        };
    }
};

/// Makes the directory, if it isn't there already.
fn ensureDir(fs: Fs, path: []const u8) !void {
    fs.mkdir(path) catch |err| {
        const there = fs.isDir(path) catch return err;
        if (!there) return err;
    };
}

/// Removes a file, a link, or a directory and all that's in it. A link is
/// removed as a link: what it points to isn't touched.
pub fn removeTree(fs: Fs, gpa: std.mem.Allocator, path: []const u8, entry: Entry, progress: Progress) anyerror!void {
    try progress.check();
    if (entry.is_link or !entry.is_dir) return fs.remove(path);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    for (try fs.list(a, path)) |e| {
        const child = try types.join(a, path, e.name);
        try removeTree(fs, gpa, child, e, progress);
    }
    return fs.rmdir(path);
}

/// Bytes under a remote file or directory. Links to directories are skipped,
/// as a recursive download skips them: they can loop.
pub fn remoteSize(fs: Fs, gpa: std.mem.Allocator, path: []const u8, entry: Entry, progress: Progress) anyerror!u64 {
    try progress.check();
    if (!entry.is_dir) return entry.size;
    if (entry.is_link) return 0;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var total: u64 = 0;
    for (try fs.list(a, path)) |e| {
        const child = try types.join(a, path, e.name);
        // The download that follows reports it, and goes on without it.
        total += remoteSize(fs, gpa, child, e, progress) catch |err| if (isRefusal(err)) 0 else return err;
    }
    return total;
}

/// Whether the server turned down one item and can go on with the next. A
/// folder on a server often holds something this user can't read, such as a
/// service's data owned by root, or a dangling link: neither is worth losing
/// the rest for. Lost connections and this computer's own errors aren't this.
fn isRefusal(err: anyerror) bool {
    return switch (err) {
        error.ServerDenied, error.NoSuchFile, error.SftpFailure => true,
        else => false,
    };
}

/// Bytes under a local file or directory.
pub fn localSize(gpa: std.mem.Allocator, io: Io, path: []const u8, progress: Progress) anyerror!u64 {
    try progress.check();
    const st = try Dir.cwd().statFile(io, path, .{});
    if (st.kind != .directory) return st.size;
    var dir = try Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer dir.close(io);
    var total: u64 = 0;
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        if (e.kind == .sym_link) continue;
        const child = try std.fs.path.join(gpa, &.{ path, e.name });
        defer gpa.free(child);
        total += try localSize(gpa, io, child, progress);
    }
    return total;
}

/// Downloads to `<local>.part` and renames it over `local` once it's whole,
/// so a failure leaves any file that was there as it was.
fn downloadFile(fs: Fs, gpa: std.mem.Allocator, io: Io, remote: []const u8, local: []const u8, progress: Progress) !void {
    const part = try std.mem.concat(gpa, u8, &.{ local, ".part" });
    defer gpa.free(part);
    const cwd = Dir.cwd();
    var ok = false;
    defer if (!ok) cwd.deleteFile(io, part) catch {};
    {
        const file = try cwd.createFile(io, part, .{ .read = true });
        defer file.close(io);
        try fs.download(remote, file, progress);
    }
    try cwd.rename(part, cwd, local, io);
    ok = true;
}

/// Downloads a remote file or directory to become `local`. What the server
/// refuses inside a directory is reported to `progress` and left out; a refusal
/// of `remote` itself is the error, as nothing was transferred.
pub fn downloadTree(fs: Fs, gpa: std.mem.Allocator, io: Io, remote: []const u8, local: []const u8, entry: Entry, progress: Progress) anyerror!void {
    try progress.check();
    if (!entry.is_dir) return downloadFile(fs, gpa, io, remote, local, progress);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    // Listed first: a folder that can't be read leaves no empty one here.
    const entries = try fs.list(a, remote);
    try Dir.cwd().createDirPath(io, local);
    for (entries) |e| {
        if (e.is_link and e.is_dir) continue;
        // These names are the server's: they must not choose where files go.
        if (!types.isSafeName(e.name)) return error.UnsafeName;
        const r = try types.join(a, remote, e.name);
        const l = try std.fs.path.join(a, &.{ local, e.name });
        downloadTree(fs, gpa, io, r, l, e, progress) catch |err| {
            if (!isRefusal(err)) return err;
            const what = try std.fmt.allocPrint(a, "{s}: {s}", .{ r, fs.errorText() });
            progress.skipped(what);
        };
    }
}

/// Uploads a local file or directory to become `remote`.
pub fn uploadTree(fs: Fs, gpa: std.mem.Allocator, io: Io, local: []const u8, remote: []const u8, progress: Progress) anyerror!void {
    try progress.check();
    const st = try Dir.cwd().statFile(io, local, .{});
    if (st.kind != .directory) {
        const file = try Dir.cwd().openFile(io, local, .{});
        defer file.close(io);
        return fs.upload(file, remote, progress);
    }
    try ensureDir(fs, remote);
    var dir = try Dir.cwd().openDir(io, local, .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        if (e.kind == .sym_link) continue;
        const l = try std.fs.path.join(gpa, &.{ local, e.name });
        defer gpa.free(l);
        const r = try types.join(gpa, remote, e.name);
        defer gpa.free(r);
        try uploadTree(fs, gpa, io, l, r, progress);
    }
}
