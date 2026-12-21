//! Hosts from an OpenSSH client config (`~/.ssh/config`): each `Host` alias
//! that names one machine, with its HostName, User and Port. Patterns
//! (`*`, `?`, `!`) and `Match` blocks describe many hosts, not one, so they
//! become none; `Host *` gives the others its User and Port when they have
//! none. A host's first IdentityFile makes it log in with that key.
//! A ProxyJump of one hop becomes the host's jump host. Include is not
//! read.
const std = @import("std");
const Store = @import("store.zig").Store;

pub const Entry = struct {
    alias: []const u8,
    host: []const u8,
    user: []const u8 = "",
    port: u16 = 22,
    /// IdentityFile, as written (`~/` and all).
    key: []const u8 = "",
    /// ProxyJump: an alias, or `[user@]host[:port]`; empty for none.
    jump: []const u8 = "",
};

const Block = struct {
    aliases: std.ArrayList([]const u8) = .empty,
    hostname: ?[]const u8 = null,
    user: ?[]const u8 = null,
    port: ?u16 = null,
    key: ?[]const u8 = null,
    jump: ?[]const u8 = null,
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
            } else if (std.ascii.eqlIgnoreCase(kv.key, "ProxyJump")) {
                if (b.jump == null) b.jump = kv.value;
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
            try out.append(a, .{ .alias = alias, .host = real, .user = b.user orelse default_user, .port = b.port orelse default_port, .key = b.key orelse default_key, .jump = jumpOf(b.jump orelse "") });
        }
    }
    return out.items;
}

/// One hop, or none: `none`, and chains of several, which this can't make.
fn jumpOf(v: []const u8) []const u8 {
    if (std.ascii.eqlIgnoreCase(v, "none") or std.mem.indexOfScalar(u8, v, ',') != null) return "";
    return v;
}

/// `[user@]host[:port]` of a ProxyJump.
fn splitJump(v: []const u8) struct { user: []const u8, host: []const u8, port: u16 } {
    var rest = v;
    var user: []const u8 = "";
    if (std.mem.lastIndexOfScalar(u8, rest, '@')) |at| {
        user = rest[0..at];
        rest = rest[at + 1 ..];
    }
    var port: u16 = 22;
    if (std.mem.lastIndexOfScalar(u8, rest, ':')) |colon| if (std.mem.indexOfScalar(u8, rest, ']') == null or colon > std.mem.indexOfScalar(u8, rest, ']').?) {
        if (std.fmt.parseInt(u16, rest[colon + 1 ..], 10)) |p| {
            port = p;
            rest = rest[0..colon];
        } else |_| {}
    };
    return .{ .user = user, .host = std.mem.trim(u8, rest, "[]"), .port = port };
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
        var jump_id: u64 = 0;
        if (e.jump.len > 0) jump_id = jumpHost(entries, e.jump, store) catch 0;
        _ = store.put(.{ .name = if (std.mem.eql(u8, e.alias, e.host)) "" else e.alias, .group = "SSH config", .host = e.host, .port = e.port, .user = user, .auth = if (e.key.len > 0) .key else .password, .key_path = e.key, .jump_host = jump_id }) catch continue;
        added += 1;
    }
    return .{ .found = entries.len, .added = added };
}

/// The saved host a ProxyJump names: an alias of the file (imported now if
/// it isn't yet), or an address, saved when no host has it.
fn jumpHost(entries: []const Entry, value: []const u8, store: *Store) !u64 {
    for (entries) |o| if (std.mem.eql(u8, o.alias, value)) {
        const user = if (o.user.len > 0) o.user else "root";
        if (find(store, o.host, o.port, user)) |id| return id;
        return store.put(.{ .name = if (std.mem.eql(u8, o.alias, o.host)) "" else o.alias, .group = "SSH config", .host = o.host, .port = o.port, .user = user, .auth = if (o.key.len > 0) .key else .password, .key_path = o.key });
    };
    const j = splitJump(value);
    const user = if (j.user.len > 0) j.user else "root";
    if (find(store, j.host, j.port, user)) |id| return id;
    return store.put(.{ .group = "SSH config", .host = j.host, .port = j.port, .user = user });
}

fn find(store: *Store, host: []const u8, port: u16, user: []const u8) ?u64 {
    for (store.hosts.items) |h| {
        if (h.port == port and std.ascii.eqlIgnoreCase(h.host, host) and std.mem.eql(u8, h.user, user)) return h.id;
    }
    return null;
}

test "a ProxyJump's parts" {
    const a = splitJump("admin@bastion.example.com:2200");
    try std.testing.expectEqualStrings("admin", a.user);
    try std.testing.expectEqualStrings("bastion.example.com", a.host);
    try std.testing.expectEqual(2200, a.port);
    const b = splitJump("bastion");
    try std.testing.expectEqualStrings("", b.user);
    try std.testing.expectEqual(22, b.port);
    try std.testing.expectEqualStrings("", jumpOf("a,b"));
    try std.testing.expectEqualStrings("", jumpOf("none"));
}

test "a host behind a jump host from the same file" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "config", .data = "Host inner\n  HostName 10.0.0.9\n  ProxyJump bastion\nHost bastion\n  HostName 203.0.113.1\n  User ops\nHost other\n  ProxyJump me@198.51.100.7:2222\n" });
    var buf: [1024]u8 = undefined;
    const n = try tmp.dir.realPath(io, &buf);
    const path = try std.fs.path.join(gpa, &.{ buf[0..n], "config" });
    defer gpa.free(path);
    var store: Store = .init(gpa, io, null);
    defer store.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    _ = try importFile(arena.allocator(), io, path, &store);
    // bastion, inner, other and other's jump host: the bastion once.
    try std.testing.expectEqual(4, store.hosts.items.len);
    var inner_jump: u64 = 0;
    var bastion: u64 = 0;
    var other_jump: u64 = 0;
    for (store.hosts.items) |h| {
        if (std.mem.eql(u8, h.host, "10.0.0.9")) inner_jump = h.jump_host;
        if (std.mem.eql(u8, h.host, "203.0.113.1")) bastion = h.id;
        if (std.mem.eql(u8, h.host, "other")) other_jump = h.jump_host;
    }
    try std.testing.expect(bastion != 0);
    try std.testing.expectEqual(bastion, inner_jump);
    const j = store.find(other_jump).?;
    try std.testing.expectEqualStrings("198.51.100.7", j.host);
    try std.testing.expectEqualStrings("me", j.user);
    try std.testing.expectEqual(2222, j.port);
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
