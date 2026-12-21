//! PuTTY's saved sessions on Windows: the keys under
//! HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions.
const std = @import("std");
const importers = @import("importers.zig");

const HKEY = *opaque {};
const HKCU: HKEY = @ptrFromInt(0x80000001);
const KEY_READ: u32 = 0x20019;
const RRF_RT_REG_SZ: u32 = 0x2;
const RRF_RT_REG_DWORD: u32 = 0x10;

extern "advapi32" fn RegOpenKeyExW(key: HKEY, sub: [*:0]const u16, options: u32, sam: u32, out: *?HKEY) callconv(.winapi) i32;
extern "advapi32" fn RegEnumKeyExW(key: HKEY, index: u32, name: [*]u16, name_len: *u32, reserved: ?*u32, class: ?[*]u16, class_len: ?*u32, time: ?*anyopaque) callconv(.winapi) i32;
extern "advapi32" fn RegGetValueW(key: HKEY, sub: ?[*:0]const u16, name: ?[*:0]const u16, flags: u32, kind: ?*u32, data: ?*anyopaque, size: ?*u32) callconv(.winapi) i32;
extern "advapi32" fn RegCloseKey(key: HKEY) callconv(.winapi) i32;

const sessions_key = std.unicode.utf8ToUtf16LeStringLiteral("Software\\SimonTatham\\PuTTY\\Sessions");

pub fn sessions(a: std.mem.Allocator) !importers.Found {
    var out: std.ArrayList(importers.Session) = .empty;
    var skipped: usize = 0;
    var root: ?HKEY = null;
    if (RegOpenKeyExW(HKCU, sessions_key, 0, KEY_READ, &root) != 0) return .{ .sessions = &.{} };
    defer _ = RegCloseKey(root.?);
    var i: u32 = 0;
    while (i < 10000) : (i += 1) {
        var name: [256:0]u16 = undefined;
        var len: u32 = name.len;
        if (RegEnumKeyExW(root.?, i, &name, &len, null, null, null, null) != 0) break;
        name[len] = 0;
        const sub: [*:0]const u16 = name[0..len :0];
        var text: std.ArrayList(u8) = .empty;
        inline for (.{ "HostName", "UserName", "Protocol", "PublicKeyFile" }) |v| {
            if (string(a, root.?, sub, v)) |s| try text.print(a, "{s}={s}\n", .{ v, s });
        }
        if (number(root.?, sub, "PortNumber")) |p| try text.print(a, "PortNumber={d}\n", .{p});
        const encoded = try std.unicode.utf16LeToUtf8Alloc(a, name[0..len]);
        try importers.parsePuttyFile(a, &out, &skipped, encoded, text.items);
    }
    return .{ .sessions = out.items, .skipped = skipped };
}

fn string(a: std.mem.Allocator, key: HKEY, sub: [*:0]const u16, comptime name: []const u8) ?[]u8 {
    var buf: [2048]u16 = undefined;
    var size: u32 = @sizeOf(@TypeOf(buf));
    const wname = comptime std.unicode.utf8ToUtf16LeStringLiteral(name);
    if (RegGetValueW(key, sub, wname, RRF_RT_REG_SZ, null, &buf, &size) != 0) return null;
    var n: usize = size / 2;
    if (n > 0 and buf[n - 1] == 0) n -= 1;
    return std.unicode.utf16LeToUtf8Alloc(a, buf[0..n]) catch null;
}

fn number(key: HKEY, sub: [*:0]const u16, comptime name: []const u8) ?u32 {
    var v: u32 = 0;
    var size: u32 = 4;
    const wname = comptime std.unicode.utf8ToUtf16LeStringLiteral(name);
    if (RegGetValueW(key, sub, wname, RRF_RT_REG_DWORD, null, &v, &size) != 0) return null;
    return v;
}
