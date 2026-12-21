//! Numbers as the UI shows them.
const std = @import("std");
const builtin = @import("builtin");

/// `1.5 MB`, in `a`.
pub fn size(a: std.mem.Allocator, bytes: u64) []const u8 {
    const units = [_][]const u8{ "B", "KB", "MB", "GB", "TB", "PB" };
    if (bytes < 1024) return std.fmt.allocPrint(a, "{d} B", .{bytes}) catch "";
    var v: f64 = @floatFromInt(bytes);
    var u: usize = 0;
    while (v >= 1024 and u + 1 < units.len) : (u += 1) v /= 1024;
    return std.fmt.allocPrint(a, "{d:.1} {s}", .{ v, units[u] }) catch "";
}

/// `2026-01-05 12:00`, in the computer's time zone, in `a`.
pub fn date(a: std.mem.Allocator, seconds: i64) []const u8 {
    return formatDate(a, seconds + localOffset());
}

fn formatDate(a: std.mem.Allocator, seconds: i64) []const u8 {
    if (seconds < 0) return "";
    const es: std.time.epoch.EpochSeconds = .{ .secs = @intCast(seconds) };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.allocPrint(a, "{d}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}", .{ yd.year, md.month.numeric(), md.day_index + 1, ds.getHoursIntoDay(), ds.getMinutesIntoHour() }) catch "";
}

const SystemTime = extern struct { v: [8]u16 };
const TimeZoneInformation = extern struct {
    bias: i32,
    standard_name: [32]u16,
    standard_date: SystemTime,
    standard_bias: i32,
    daylight_name: [32]u16,
    daylight_date: SystemTime,
    daylight_bias: i32,
};
extern "kernel32" fn GetTimeZoneInformation(info: *TimeZoneInformation) callconv(.winapi) u32;

pub fn localOffsetSeconds() i64 {
    return localOffset();
}

/// Seconds east of UTC. Elsewhere than Windows: UTC, for now.
fn localOffset() i64 {
    if (builtin.os.tag != .windows) return 0;
    var info: TimeZoneInformation = undefined;
    const r = GetTimeZoneInformation(&info);
    var bias: i64 = info.bias;
    if (r == 1) bias += info.standard_bias;
    if (r == 2) bias += info.daylight_bias;
    return -bias * 60;
}

test "sizes" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualStrings("0 B", size(a, 0));
    try std.testing.expectEqualStrings("1023 B", size(a, 1023));
    try std.testing.expectEqualStrings("1.0 KB", size(a, 1024));
    try std.testing.expectEqualStrings("1.5 MB", size(a, 3 << 19));
}

test "dates" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqualStrings("2026-01-05 12:00", formatDate(arena.allocator(), 1767614400));
}
