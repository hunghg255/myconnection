//! Hosts from an OpenSSH client config (`~/.ssh/config`): each `Host` alias
//! that names one machine, with its HostName, User and Port. Patterns
//! (`*`, `?`, `!`) and `Match` blocks describe many hosts, not one, so they
//! become none; `Host *` gives the others its User and Port when they have
//! none. A host's first IdentityFile makes it log in with that key.
//! Include and ProxyJump are not read.
const std = @import("std");
const Store = @import("store.zig").Store;

pub const Entry = struct {
    alias: []const u8,
    host: []const u8,
    user: []const u8 = "",
    port: u16 = 22,
    /// IdentityFile, as written (`~/` and all).
    key: []const u8 = "",
};

const Block = struct {
    aliases: std.ArrayList([]const u8) = .empty,
    hostname: ?[]const u8 = null,
    user: ?[]const u8 = null,
    port: ?u16 = null,
    key: ?[]const u8 = null,
    /// `Host *`, or another all-pattern line: defaults, not hosts.
    defaults: bool = false,
    skip: bool = false,
};

fn isPattern(s: []const u8) bool {
    return std.mem.indexOfAny(u8, s, "*?!") != null;
}

/// Splits `Keyword value`, `Keyword=value` and `Keyword = "value"`.
fn split(line: []const u8) ?struct { key: []const u8, value: []const u8 } {
    const t = std.mem.trim(u8, line, " \t\r");
    if (t.len == 0 or t[0] == '#') return null;
    const end = std.mem.indexOfAny(u8, t, " \t=") orelse return .{ .key = t, .value = "" };
    var rest = std.mem.trimStart(u8, t[end..], " \t");
    if (rest.len > 0 and rest[0] == '=') rest = std.mem.trimStart(u8, rest[1..], " \t");
    return .{ .key = t[0..end], .value = std.mem.trim(u8, rest, "\"") };
}

/// The hosts in `text`, in its order; strings point into `text` or are in `a`.
pub fn parse(a: std.mem.Allocator, text: []const u8) ![]Entry {
    var blocks: std.ArrayList(Block) = .empty;
    var cur: ?*Block = null;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const kv = split(line) orelse continue;
        if (std.ascii.eqlIgnoreCase(kv.key, "Host")) {
            const b = try blocks.addOne(a);
            b.* = .{};
            var all_patterns = true;
            var it = std.mem.tokenizeAny(u8, kv.value, " \t");
            while (it.next()) |w| {
                if (isPattern(w)) continue;
                all_patterns = false;
                try b.aliases.append(a, w);
            }
            b.defaults = all_patterns and std.mem.eql(u8, std.mem.trim(u8, kv.value, " \t"), "*");
            b.skip = all_patterns and !b.defaults;
            cur = b;
        } else if (std.ascii.eqlIgnoreCase(kv.key, "Match")) {
            const b = try blocks.addOne(a);
            b.* = .{ .skip = true };
            cur = b;
        } else if (cur) |b| {
            // The first value given wins, as in ssh.
            if (std.ascii.eqlIgnoreCase(kv.key, "HostName")) {
                if (b.hostname == null) b.hostname = kv.value;
            } else if (std.ascii.eqlIgnoreCase(kv.key, "User")) {
                if (b.user == null) b.user = kv.value;
            } else if (std.ascii.eqlIgnoreCase(kv.key, "Port")) {
                if (b.port == null) b.port = std.fmt.parseInt(u16, kv.value, 10) catch null;
            } else if (std.ascii.eqlIgnoreCase(kv.key, "IdentityFile")) {
                if (b.key == null) b.key = kv.value;
            }
        }
    }

    var default_user: []const u8 = "";
    var default_port: u16 = 22;
    var default_key: []const u8 = "";
    for (blocks.items) |b| if (b.defaults) {
        if (b.user) |u| default_user = u;
        if (b.port) |p| default_port = p;
        if (b.key) |k| default_key = k;
        break;
    };

    var out: std.ArrayList(Entry) = .empty;
    for (blocks.items) |b| {
        if (b.skip or b.defaults) continue;
        for (b.aliases.items) |alias| {
            const host = b.hostname orelse alias;
            // %h and the like stand for the alias.
            const real = if (std.mem.indexOfScalar(u8, host, '%') != null) alias else host;
            try out.append(a, .{ .alias = alias, .host = real, .user = b.user orelse default_user, .port = b.port orelse default_port, .key = b.key orelse default_key });
        }
    }
    return out.items;
}

/// Adds the hosts of the file at `path` that `store` doesn't have yet (same
/// address, port and user), to the group "SSH config". A host with no User
/// logs in as root.
pub fn importFile(a: std.mem.Allocator, io: std.Io, path: []const u8, store: *Store) !struct { found: usize, added: usize } {
    const text = try std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(1 << 20));
    const entries = try parse(a, text);
    var added: usize = 0;
    for (entries) |e| {
        const user = if (e.user.len > 0) e.user else "root";
        if (store.hasHost(e.host, e.port, user)) continue;
        _ = store.put(.{ .name = if (std.mem.eql(u8, e.alias, e.host)) "" else e.alias, .group = "SSH config", .host = e.host, .port = e.port, .user = user, .auth = if (e.key.len > 0) .key else .password, .key_path = e.key }) catch continue;
        added += 1;
    }
    return .{ .found = entries.len, .added = added };
}

test "importing twice adds each host once" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "config", .data = "Host a\n  HostName 10.0.0.1\nHost b\n  User u\n" });
    var buf: [1024]u8 = undefined;
    const n = try tmp.dir.realPath(io, &buf);
    const path = try std.fs.path.join(gpa, &.{ buf[0..n], "config" });
    defer gpa.free(path);
    var store: Store = .init(gpa, io, null);
    defer store.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const first = try importFile(arena.allocator(), io, path, &store);
    try std.testing.expectEqual(2, first.added);
    try std.testing.expectEqualStrings("root", store.hosts.items[0].user);
    try std.testing.expectEqualStrings("a", store.hosts.items[0].name);
    try std.testing.expectEqualStrings("", store.hosts.items[1].name);
    const again = try importFile(arena.allocator(), io, path, &store);
    try std.testing.expectEqual(0, again.added);
    try std.testing.expectEqual(2, store.hosts.items.len);
}

test "hosts, their settings and the defaults of Host *" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const text =
        \\# a comment
        \\Host web prod-web
        \\    HostName 203.0.113.10
        \\    User deploy
        \\    Port=2222
        \\Host db
        \\  hostname = "db.internal"
        \\  IdentityFile ~/.ssh/db_key
        \\  IdentityFile ~/.ssh/other
        \\Host *.example.com
        \\  User nobody
        \\Match host foo
        \\  User nobody
        \\Host plain
        \\Host *
        \\  User root
        \\  Port 2200
    ;
    const e = try parse(arena.allocator(), text);
    try std.testing.expectEqual(4, e.len);
    try std.testing.expectEqualStrings("web", e[0].alias);
    try std.testing.expectEqualStrings("203.0.113.10", e[0].host);
    try std.testing.expectEqualStrings("deploy", e[0].user);
    try std.testing.expectEqual(2222, e[0].port);
    try std.testing.expectEqualStrings("prod-web", e[1].alias);
    try std.testing.expectEqualStrings("db.internal", e[2].host);
    try std.testing.expectEqualStrings("root", e[2].user);
    try std.testing.expectEqual(2200, e[2].port);
    try std.testing.expectEqualStrings("~/.ssh/db_key", e[2].key);
    try std.testing.expectEqualStrings("", e[0].key);
    try std.testing.expectEqualStrings("plain", e[3].host);
}
