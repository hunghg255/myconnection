//! What the file protocols share: directory entries, progress, and paths on
//! the remote side, which are always POSIX's.
const std = @import("std");

pub const Entry = struct {
    name: []const u8,
    size: u64 = 0,
    /// Seconds since the epoch; 0 when unknown.
    mtime: i64 = 0,
    /// POSIX permission bits, 0 when unknown.
    mode: u32 = 0,
    is_dir: bool = false,
    is_link: bool = false,
};

/// How a transfer reports. Any thread.
pub const Progress = struct {
    ctx: ?*anyopaque = null,
    add_fn: ?*const fn (ctx: ?*anyopaque, bytes: u64) void = null,
    cancelled_fn: ?*const fn (ctx: ?*anyopaque) bool = null,
    skipped_fn: ?*const fn (ctx: ?*anyopaque, what: []const u8) void = null,

    pub fn add(p: Progress, bytes: u64) void {
        if (p.add_fn) |f| f(p.ctx, bytes);
    }

    /// Something inside a folder wasn't transferred, and the rest goes on.
    /// `what` says which and why, valid during the call.
    pub fn skipped(p: Progress, what: []const u8) void {
        if (p.skipped_fn) |f| f(p.ctx, what);
    }

    pub fn check(p: Progress) error{Cancelled}!void {
        if (p.cancelled_fn) |f| if (f(p.ctx)) return error.Cancelled;
    }
};

/// `dir/name`, in `a`.
pub fn join(a: std.mem.Allocator, dir: []const u8, name: []const u8) ![]u8 {
    if (dir.len == 0) return a.dupe(u8, name);
    if (dir[dir.len - 1] == '/') return std.mem.concat(a, u8, &.{ dir, name });
    return std.mem.concat(a, u8, &.{ dir, "/", name });
}

/// The directory above `path`: "/" stays "/".
pub fn parent(path: []const u8) []const u8 {
    const t = std.mem.trimEnd(u8, path, "/");
    if (t.len == 0) return "/";
    const i = std.mem.lastIndexOfScalar(u8, t, '/') orelse return ".";
    if (i == 0) return "/";
    return t[0..i];
}

/// The last component of `path`.
pub fn baseName(path: []const u8) []const u8 {
    const t = std.mem.trimEnd(u8, path, "/");
    const i = std.mem.lastIndexOfScalar(u8, t, '/') orelse return t;
    return t[i + 1 ..];
}

/// Whether a name a server gave is safe to create locally. A hostile server
/// could otherwise name a file `..\..\Startup\x.exe` in a listing and have a
/// recursive download write it anywhere (as CVE-2018-20685 did to scp).
pub fn isSafeName(name: []const u8) bool {
    if (name.len == 0 or name.len > 255) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    for (name) |b| switch (b) {
        '/', '\\', ':', 0 => return false,
        else => if (b < 32) return false,
    };
    return true;
}

/// Days since the epoch of a date in the Gregorian calendar.
pub fn daysFromCivil(year: i64, month: i64, day: i64) i64 {
    const y = if (month <= 2) year - 1 else year;
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const mp = @mod(month + 9, 12);
    const doy = @divFloor(153 * mp + 2, 5) + day - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

/// A word for a POSIX shell: single quotes, which keep everything but
/// themselves. In `a`.
pub fn shellQuote(a: std.mem.Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.append(a, '\'');
    for (s) |b| {
        if (b == '\'') {
            try out.appendSlice(a, "'\\''");
        } else {
            try out.append(a, b);
        }
    }
    try out.append(a, '\'');
    return out.toOwnedSlice(a);
}

test "paths" {
    const a = std.testing.allocator;
    const j = try join(a, "/home/u", "x");
    defer a.free(j);
    try std.testing.expectEqualStrings("/home/u/x", j);
    const r = try join(a, "/", "x");
    defer a.free(r);
    try std.testing.expectEqualStrings("/x", r);
    try std.testing.expectEqualStrings("/home", parent("/home/u/"));
    try std.testing.expectEqualStrings("/", parent("/home"));
    try std.testing.expectEqualStrings("/", parent("/"));
    try std.testing.expectEqualStrings("x", baseName("/home/x/"));
}

test "names that would leave the target are unsafe" {
    for ([_][]const u8{ "..", ".", "", "a/b", "..\\x", "C:evil", "a\x00b", "a\nb" }) |bad| try std.testing.expect(!isSafeName(bad));
    for ([_][]const u8{ "notes.txt", "..hidden", "a b", "tệp.txt" }) |good| try std.testing.expect(isSafeName(good));
}

test "a shell word keeps quotes and metacharacters inert" {
    const a = std.testing.allocator;
    const q = try shellQuote(a, "it's; rm -rf $HOME");
    defer a.free(q);
    try std.testing.expectEqualStrings("'it'\\''s; rm -rf $HOME'", q);
}
