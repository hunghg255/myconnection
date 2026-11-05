//! SSH's data types (RFC 4251 section 5): what packets are made of.
const std = @import("std");

pub const Error = error{Truncated};

/// Reads fields from a packet's payload. Strings point into the payload.
pub const Reader = struct {
    buf: []const u8,
    pos: usize = 0,

    pub fn rest(r: *const Reader) []const u8 {
        return r.buf[r.pos..];
    }

    pub fn byte(r: *Reader) Error!u8 {
        if (r.pos >= r.buf.len) return error.Truncated;
        defer r.pos += 1;
        return r.buf[r.pos];
    }

    pub fn boolean(r: *Reader) Error!bool {
        return try r.byte() != 0;
    }

    pub fn int(r: *Reader, comptime T: type) Error!T {
        const n = @sizeOf(T);
        if (r.buf.len - r.pos < n) return error.Truncated;
        defer r.pos += n;
        return std.mem.readInt(T, r.buf[r.pos..][0..n], .big);
    }

    pub fn string(r: *Reader) Error![]const u8 {
        const n = try r.int(u32);
        if (r.buf.len - r.pos < n) return error.Truncated;
        defer r.pos += n;
        return r.buf[r.pos..][0..n];
    }

    pub fn take(r: *Reader, n: usize) Error![]const u8 {
        if (r.buf.len - r.pos < n) return error.Truncated;
        defer r.pos += n;
        return r.buf[r.pos..][0..n];
    }
};

/// Builds a packet's payload.
pub const Writer = struct {
    gpa: std.mem.Allocator,
    list: std.ArrayList(u8) = .empty,

    pub fn init(gpa: std.mem.Allocator) Writer {
        return .{ .gpa = gpa };
    }

    pub fn deinit(w: *Writer) void {
        w.list.deinit(w.gpa);
    }

    pub fn bytes(w: *const Writer) []const u8 {
        return w.list.items;
    }

    pub fn byte(w: *Writer, b: u8) !void {
        try w.list.append(w.gpa, b);
    }

    pub fn boolean(w: *Writer, b: bool) !void {
        try w.byte(@intFromBool(b));
    }

    pub fn int(w: *Writer, comptime T: type, v: T) !void {
        var b: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &b, v, .big);
        try w.list.appendSlice(w.gpa, &b);
    }

    pub fn raw(w: *Writer, s: []const u8) !void {
        try w.list.appendSlice(w.gpa, s);
    }

    pub fn string(w: *Writer, s: []const u8) !void {
        try w.int(u32, @intCast(s.len));
        try w.raw(s);
    }

    /// An unsigned big-endian number as an mpint: no leading zeros, and a
    /// zero byte first when the top bit is set.
    pub fn mpint(w: *Writer, be: []const u8) !void {
        var v = be;
        while (v.len > 0 and v[0] == 0) v = v[1..];
        const pad = v.len > 0 and v[0] & 0x80 != 0;
        try w.int(u32, @intCast(v.len + @intFromBool(pad)));
        if (pad) try w.byte(0);
        try w.raw(v);
    }
};

/// The first name of `ours` that `theirs` (a comma-separated list) also has.
pub fn negotiate(ours: []const []const u8, theirs: []const u8) ?[]const u8 {
    for (ours) |name| {
        if (listHas(theirs, name)) return name;
    }
    return null;
}

pub fn listHas(list: []const u8, name: []const u8) bool {
    var it = std.mem.splitScalar(u8, list, ',');
    while (it.next()) |t| if (std.mem.eql(u8, t, name)) return true;
    return false;
}

test "reads back what it wrote" {
    var w = Writer.init(std.testing.allocator);
    defer w.deinit();
    try w.byte(7);
    try w.int(u32, 0xdeadbeef);
    try w.string("hello");
    try w.boolean(true);
    var r: Reader = .{ .buf = w.bytes() };
    try std.testing.expectEqual(7, try r.byte());
    try std.testing.expectEqual(0xdeadbeef, try r.int(u32));
    try std.testing.expectEqualStrings("hello", try r.string());
    try std.testing.expect(try r.boolean());
    try std.testing.expectError(error.Truncated, r.byte());
}

test "a length beyond the packet is refused" {
    var r: Reader = .{ .buf = &.{ 0xff, 0xff, 0xff, 0xff, 1 } };
    try std.testing.expectError(error.Truncated, r.string());
}

test "mpints as RFC 4251 writes them" {
    const gpa = std.testing.allocator;
    const cases = [_]struct { in: []const u8, out: []const u8 }{
        .{ .in = &.{0}, .out = &.{ 0, 0, 0, 0 } },
        .{ .in = &.{ 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7 }, .out = &.{ 0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7 } },
        .{ .in = &.{0x80}, .out = &.{ 0, 0, 0, 2, 0, 0x80 } },
        .{ .in = &.{ 0, 0, 0x7f }, .out = &.{ 0, 0, 0, 1, 0x7f } },
    };
    for (cases) |k| {
        var w = Writer.init(gpa);
        defer w.deinit();
        try w.mpint(k.in);
        try std.testing.expectEqualSlices(u8, k.out, w.bytes());
    }
}

test "the first of ours the server has wins" {
    try std.testing.expectEqualStrings("b", negotiate(&.{ "x", "b", "a" }, "a,b").?);
    try std.testing.expect(negotiate(&.{"x"}, "a,b") == null);
    try std.testing.expect(negotiate(&.{"ab"}, "abc,a") == null);
}
