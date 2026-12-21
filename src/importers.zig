//! Hosts from other SSH clients: PuTTY's saved sessions (the registry on
//! Windows, ~/.putty/sessions elsewhere, or a .reg file exported from
//! regedit) and MobaXterm's bookmarks (MobaXterm.ini or a .mxtsessions
//! export). SSH sessions only: the others are counted and left out.
const std = @import("std");
const builtin = @import("builtin");
const store_mod = @import("store.zig");
const Store = store_mod.Store;

/// One saved session, as the other client had it.
pub const Session = struct {
    name: []const u8,
    group: []const u8 = "",
    host: []const u8,
    port: u16 = 22,
    user: []const u8 = "",
    key: []const u8 = "",
};

pub const Found = struct {
    sessions: []Session,
    /// Sessions of another kind (telnet, RDP, serial...).
    skipped: usize = 0,
};

pub const Result = struct {
    found: usize,
    added: usize,
    skipped: usize,
    /// Of those added, how many have a PuTTY key (.ppk), which needs converting.
    ppk: usize = 0,
};

/// Saves the sessions the store hasn't got, in `group` unless they bring
/// their own.
pub fn save(store: *Store, found: Found, group: []const u8) Result {
    var added: usize = 0;
    var ppk: usize = 0;
    for (found.sessions) |s| {
        const user = if (s.user.len > 0) s.user else "root";
        if (store.hasHost(s.host, s.port, user)) continue;
        _ = store.put(.{
            .name = if (std.mem.eql(u8, s.name, s.host)) "" else s.name,
            .group = if (s.group.len > 0) s.group else group,
            .host = s.host,
            .port = s.port,
            .user = user,
            .auth = if (s.key.len > 0) .key else .password,
            .key_path = s.key,
        }) catch continue;
        added += 1;
        if (std.ascii.endsWithIgnoreCase(s.key, ".ppk")) ppk += 1;
    }
    return .{ .found = found.sessions.len, .added = added, .skipped = found.skipped, .ppk = ppk };
}

// PuTTY

/// PuTTY's settings of one session, by name.
const PuttyValues = struct {
    host: []const u8 = "",
    user: []const u8 = "",
    port: u16 = 22,
    protocol: []const u8 = "ssh",
    key: []const u8 = "",

    fn set(v: *PuttyValues, name: []const u8, value: []const u8) void {
        if (std.mem.eql(u8, name, "HostName")) v.host = value;
        if (std.mem.eql(u8, name, "UserName")) v.user = value;
        if (std.mem.eql(u8, name, "Protocol")) v.protocol = value;
        if (std.mem.eql(u8, name, "PublicKeyFile")) v.key = value;
        if (std.mem.eql(u8, name, "PortNumber")) v.port = std.fmt.parseInt(u16, value, 10) catch v.port;
    }
};

/// Adds the session `encoded_name` (as PuTTY stores it: %XX escapes) unless
/// it's empty or not SSH.
fn addPutty(a: std.mem.Allocator, out: *std.ArrayList(Session), skipped: *usize, encoded_name: []const u8, v: PuttyValues) !void {
    const name = try unescape(a, encoded_name);
    if (std.mem.eql(u8, name, "Default Settings")) return;
    var host = std.mem.trim(u8, v.host, " ");
    if (host.len == 0) return;
    if (!std.mem.eql(u8, v.protocol, "ssh")) {
        skipped.* += 1;
        return;
    }
    var user = v.user;
    if (std.mem.lastIndexOfScalar(u8, host, '@')) |at| {
        if (user.len == 0) user = host[0..at];
        host = host[at + 1 ..];
    }
    try out.append(a, .{ .name = name, .host = host, .port = v.port, .user = user, .key = v.key });
}

/// "%20" and the like, as PuTTY writes session names.
fn unescape(a: std.mem.Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '%' and i + 2 < s.len) {
            if (std.fmt.parseInt(u8, s[i + 1 .. i + 3], 16)) |b| {
                try out.append(a, b);
                i += 2;
                continue;
            } else |_| {}
        }
        try out.append(a, s[i]);
    }
    return out.items;
}

/// A .reg file exported from regedit: UTF-16 (version 5) or 8-bit (REGEDIT4).
pub fn parsePuttyReg(a: std.mem.Allocator, data: []const u8) !Found {
    const text = try asUtf8(a, data);
    var out: std.ArrayList(Session) = .empty;
    var skipped: usize = 0;
    const prefix = "\\Software\\SimonTatham\\PuTTY\\Sessions\\";
    var name: ?[]const u8 = null;
    var v: PuttyValues = .{};
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len > 1 and line[0] == '[') {
            if (name) |n| try addPutty(a, &out, &skipped, n, v);
            name = null;
            v = .{};
            const key = line[1 .. line.len - 1];
            const at = std.ascii.findIgnoreCase(key, prefix) orelse continue;
            const rest = key[at + prefix.len ..];
            if (rest.len == 0 or std.mem.indexOfScalar(u8, rest, '\\') != null) continue;
            name = rest;
            continue;
        }
        if (name == null or line.len == 0 or line[0] != '"') continue;
        const close = std.mem.indexOfScalarPos(u8, line, 1, '"') orelse continue;
        const vname = line[1..close];
        const rest = line[close + 1 ..];
        if (rest.len == 0 or rest[0] != '=') continue;
        const value = rest[1..];
        if (std.mem.startsWith(u8, value, "dword:")) {
            const n = std.fmt.parseInt(u32, value[6..], 16) catch continue;
            v.set(vname, try std.fmt.allocPrint(a, "{d}", .{n}));
        } else if (value.len >= 2 and value[0] == '"' and value[value.len - 1] == '"') {
            v.set(vname, try regString(a, value[1 .. value.len - 1]));
        }
    }
    if (name) |n| try addPutty(a, &out, &skipped, n, v);
    return .{ .sessions = out.items, .skipped = skipped };
}

/// A .reg string's text: `\\` and `\"` escaped.
fn regString(a: std.mem.Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '\\' and i + 1 < s.len) i += 1;
        try out.append(a, s[i]);
    }
    return out.items;
}

/// One file of ~/.putty/sessions: "Key=Value" lines.
pub fn parsePuttyFile(a: std.mem.Allocator, out: *std.ArrayList(Session), skipped: *usize, encoded_name: []const u8, text: []const u8) !void {
    var v: PuttyValues = .{};
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        v.set(line[0..eq], try a.dupe(u8, line[eq + 1 ..]));
    }
    try addPutty(a, out, skipped, encoded_name, v);
}

/// PuTTY's own sessions: the registry on Windows, ~/.putty/sessions
/// elsewhere. Empty when PuTTY isn't there.
pub fn puttySessions(a: std.mem.Allocator, io: std.Io, home: ?[]const u8) !Found {
    if (builtin.os.tag == .windows) return @import("putty_windows.zig").sessions(a);
    var out: std.ArrayList(Session) = .empty;
    var skipped: usize = 0;
    const dir_path = try std.fs.path.join(a, &.{ home orelse return .{ .sessions = &.{} }, ".putty", "sessions" });
    var dir = std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch return .{ .sessions = &.{} };
    defer dir.close(io);
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        if (e.kind != .file) continue;
        const text = dir.readFileAlloc(io, e.name, a, .limited(1 << 20)) catch continue;
        try parsePuttyFile(a, &out, &skipped, try a.dupe(u8, e.name), text);
    }
    return .{ .sessions = out.items, .skipped = skipped };
}

// MobaXterm

/// MobaXterm.ini, or a .mxtsessions export. `home` stands for its
/// `_ProfileDir_` in key paths.
pub fn parseMobaXterm(a: std.mem.Allocator, data: []const u8, home: ?[]const u8) !Found {
    const text = try asUtf8(a, data);
    var out: std.ArrayList(Session) = .empty;
    var skipped: usize = 0;
    var in_bookmarks = false;
    var group: []const u8 = "";
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len > 1 and line[0] == '[') {
            const section = line[1 .. line.len - 1];
            in_bookmarks = std.ascii.eqlIgnoreCase(section, "Bookmarks") or std.ascii.startsWithIgnoreCase(section, "Bookmarks_");
            group = "";
            continue;
        }
        if (!in_bookmarks) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = std.mem.trim(u8, line[0..eq], " ");
        const value = std.mem.trim(u8, line[eq + 1 ..], " ");
        if (std.mem.eql(u8, key, "SubRep")) {
            group = try a.dupe(u8, value);
            std.mem.replaceScalar(u8, @constCast(group), '\\', '/');
            continue;
        }
        if (std.mem.eql(u8, key, "ImgNum") or value.len == 0 or value[0] != '#') continue;
        // "#109#0%host%port%user%...#font...#..."
        var parts = std.mem.splitScalar(u8, value[1..], '#');
        const kind = parts.next() orelse continue;
        const fields_text = parts.next() orelse continue;
        // 109: SSH; 140: SFTP, which logs in the same way.
        if (!std.mem.eql(u8, kind, "109") and !std.mem.eql(u8, kind, "140")) {
            skipped += 1;
            continue;
        }
        var fields: [32][]const u8 = undefined;
        var n: usize = 0;
        var fit = std.mem.splitScalar(u8, fields_text, '%');
        while (fit.next()) |f| {
            if (n == fields.len) break;
            fields[n] = f;
            n += 1;
        }
        if (n < 4 or fields[1].len == 0) continue;
        var key_path: []const u8 = "";
        for (fields[4..n]) |f| if (keyPath(a, f, home)) |p| {
            key_path = p;
            break;
        };
        try out.append(a, .{
            .name = key,
            .group = group,
            .host = fields[1],
            .port = std.fmt.parseInt(u16, fields[2], 10) catch 22,
            .user = fields[3],
            .key = key_path,
        });
    }
    return .{ .sessions = out.items, .skipped = skipped };
}

/// A field that names a private key file, with `_ProfileDir_` made `home`.
/// Null for any other field, or a path MobaXterm resolves another way.
fn keyPath(a: std.mem.Allocator, f: []const u8, home: ?[]const u8) ?[]const u8 {
    if (std.mem.indexOfAny(u8, f, "\\/") == null) return null;
    const base = std.fs.path.basenameWindows(f);
    const looks = std.ascii.endsWithIgnoreCase(base, ".ppk") or std.ascii.endsWithIgnoreCase(base, ".pem") or
        std.ascii.endsWithIgnoreCase(base, ".key") or std.mem.startsWith(u8, base, "id_");
    if (!looks) return null;
    const profile = "_ProfileDir_";
    if (std.mem.startsWith(u8, f, profile)) {
        const h = home orelse return null;
        return std.mem.concat(a, u8, &.{ h, f[profile.len..] }) catch null;
    }
    // _CurrentDrive_, _MyDocuments_ and the like: MobaXterm's own places.
    if (std.mem.indexOfScalar(u8, f, '_') == 0) return null;
    return f;
}

/// Text as UTF-8: from UTF-16 with its byte order mark, or 8-bit Windows
/// text taken as Latin-1 when it isn't UTF-8 already.
fn asUtf8(a: std.mem.Allocator, data: []const u8) ![]const u8 {
    if (data.len >= 2 and data[0] == 0xff and data[1] == 0xfe) {
        const units = (data.len - 2) / 2;
        const wide = try a.alloc(u16, units);
        for (wide, 0..) |*u, i| u.* = std.mem.readInt(u16, data[2 + 2 * i ..][0..2], .little);
        return std.unicode.utf16LeToUtf8Alloc(a, wide) catch error.BadText;
    }
    var text = data;
    if (std.mem.startsWith(u8, text, "\xef\xbb\xbf")) text = text[3..];
    if (std.unicode.utf8ValidateSlice(text)) return text;
    var out: std.ArrayList(u8) = .empty;
    for (text) |b| {
        var buf: [4]u8 = undefined;
        const n = std.unicode.utf8Encode(b, &buf) catch unreachable;
        try out.appendSlice(a, buf[0..n]);
    }
    return out.items;
}

test "PuTTY sessions from a .reg export" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const reg =
        \\Windows Registry Editor Version 5.00
        \\
        \\[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions]
        \\
        \\[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Default%20Settings]
        \\"HostName"=""
        \\
        \\[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Web%20Server]
        \\"HostName"="deploy@203.0.113.5"
        \\"PortNumber"=dword:00000899
        \\"Protocol"="ssh"
        \\"PublicKeyFile"="C:\\Users\\me\\keys\\web.ppk"
        \\
        \\[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\router]
        \\"HostName"="192.0.2.1"
        \\"Protocol"="telnet"
        \\
        \\[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\db]
        \\"HostName"="db.example.com"
        \\"UserName"="admin"
        \\
    ;
    // As regedit writes it: UTF-16 with a byte order mark, CRLF.
    var wide: std.ArrayList(u8) = .empty;
    try wide.appendSlice(a, "\xff\xfe");
    for (reg) |b| {
        if (b == '\n') try wide.appendSlice(a, "\r\x00");
        try wide.appendSlice(a, &.{ b, 0 });
    }
    for ([_][]const u8{ reg, wide.items }) |data| {
        const f = try parsePuttyReg(a, data);
        try std.testing.expectEqual(2, f.sessions.len);
        try std.testing.expectEqual(1, f.skipped);
        const web = f.sessions[0];
        try std.testing.expectEqualStrings("Web Server", web.name);
        try std.testing.expectEqualStrings("203.0.113.5", web.host);
        try std.testing.expectEqualStrings("deploy", web.user);
        try std.testing.expectEqual(2201, web.port);
        try std.testing.expectEqualStrings("C:\\Users\\me\\keys\\web.ppk", web.key);
        try std.testing.expectEqualStrings("admin", f.sessions[1].user);
        try std.testing.expectEqual(22, f.sessions[1].port);
    }
}

test "a PuTTY session file, as on Linux" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var out: std.ArrayList(Session) = .empty;
    var skipped: usize = 0;
    try parsePuttyFile(a, &out, &skipped, "my%20box", "HostName=10.0.0.7\nPortNumber=2222\nUserName=pi\nProtocol=ssh\n");
    try parsePuttyFile(a, &out, &skipped, "serial", "HostName=\nProtocol=serial\n");
    try std.testing.expectEqual(1, out.items.len);
    try std.testing.expectEqualStrings("my box", out.items[0].name);
    try std.testing.expectEqual(2222, out.items[0].port);
    try std.testing.expectEqualStrings("pi", out.items[0].user);
}

test "MobaXterm bookmarks, in their folders" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ini =
        \\[Misc]
        \\Foo=#109#0%not%22%a%session
        \\[Bookmarks]
        \\SubRep=
        \\ImgNum=42
        \\gateway= #109#0%198.51.100.2%22%ops%%-1%-1%%%%%0%0%0%%%-1%0%0%0%%1080%%0%0%1#MobaFont%10%0%0%-1%15#0# #-1
        \\[Bookmarks_1]
        \\SubRep=Prod\Web
        \\ImgNum=41
        \\web1=#109#0%web1.example.com%2200%deploy%%-1%-1%%%%%0%0%0%_ProfileDir_\.ssh\id_ed25519%%-1%0%0%0%%1080%%0%0%1#MobaFont#0# #-1
        \\desk=#91#4%10.0.0.9%3389%%-1%1#MobaFont#0# #-1
        \\
    ;
    const f = try parseMobaXterm(a, ini, "C:\\Users\\me");
    try std.testing.expectEqual(2, f.sessions.len);
    try std.testing.expectEqual(1, f.skipped);
    try std.testing.expectEqualStrings("gateway", f.sessions[0].name);
    try std.testing.expectEqualStrings("198.51.100.2", f.sessions[0].host);
    try std.testing.expectEqualStrings("ops", f.sessions[0].user);
    try std.testing.expectEqualStrings("", f.sessions[0].group);
    try std.testing.expectEqualStrings("", f.sessions[0].key);
    const web = f.sessions[1];
    try std.testing.expectEqualStrings("Prod/Web", web.group);
    try std.testing.expectEqual(2200, web.port);
    try std.testing.expectEqualStrings("C:\\Users\\me\\.ssh\\id_ed25519", web.key);
}

test "8-bit text becomes UTF-8" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const t = try asUtf8(arena.allocator(), "Caf\xe9");
    try std.testing.expectEqualStrings("Café", t);
}
