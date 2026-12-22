//! What the app keeps between launches: the hosts and the host keys it has
//! seen, as one JSON file in the app's data directory. Passwords never go in
//! it: they're in the system's keychain (`myzig.secrets`; the Credential
//! Manager on Windows), by the host's id.
const std = @import("std");
const myzig = @import("myzig");

pub const Protocol = enum { ssh, ftp, seaweedfs };

pub const Host = struct {
    id: u64 = 0,
    /// What the list shows; the address when empty.
    name: []const u8 = "",
    group: []const u8 = "",
    host: []const u8 = "",
    port: u16 = 22,
    user: []const u8 = "",
    protocol: Protocol = .ssh,
    /// Where the files tab starts; the login's directory when empty.
    start_dir: []const u8 = "",
    last_used_ms: i64 = 0,
    /// A label color, by name (`label_colors`); none when empty.
    color: []const u8 = "",
    /// Words to find it by, separated by commas.
    tags: []const u8 = "",
    /// SSH only: how it logs in. With a key, the saved secret is the key's
    /// passphrase; with an agent there is none.
    auth: Auth = .password,
    /// The private key's file; empty for the usual ones in ~/.ssh.
    key_path: []const u8 = "",
    /// SSH only: the id of the saved host to go through (`ssh -J`); 0 for
    /// none.
    jump_host: u64 = 0,

    pub fn label(h: Host) []const u8 {
        return if (h.name.len > 0) h.name else h.host;
    }

    pub fn secretAccount(h: Host, buf: []u8) []const u8 {
        return std.fmt.bufPrint(buf, "host-{d}", .{h.id}) catch "";
    }

    /// Where its one-time codes' secret (base32) is kept, if it has one.
    pub fn otpAccount(h: Host, buf: []u8) []const u8 {
        return std.fmt.bufPrint(buf, "host-{d}-otp", .{h.id}) catch "";
    }
};

/// The colors a host can be labelled with, as the file names them.
pub const label_colors = [_][]const u8{ "red", "orange", "yellow", "green", "teal", "blue", "purple", "gray" };

/// A command kept to type into a terminal with a click.
pub const Snippet = struct {
    name: []const u8 = "",
    command: []const u8 = "",
};

/// With `agent`, the keys of a running SSH agent (ssh-agent, Pageant).
pub const Auth = enum { password, key, agent };

pub const ForwardKind = enum { local, remote, dynamic };

/// A port forwarding rule of a host, started on its SSH connection.
pub const Forward = struct {
    id: u64 = 0,
    host_id: u64 = 0,
    /// `ForwardKind` by name: one this version doesn't know reads as local.
    kind: []const u8 = "local",
    /// Where it listens: on this computer (local, dynamic) or on the server
    /// (remote).
    bind_host: []const u8 = "127.0.0.1",
    bind_port: u16 = 0,
    /// Where connections go: as the server reaches it (local), or as this
    /// computer does (remote). Dynamic asks each client.
    dest_host: []const u8 = "",
    dest_port: u16 = 0,
    /// Starts as the host connects.
    auto_start: bool = false,

    pub fn kindOf(f: Forward) ForwardKind {
        return std.meta.stringToEnum(ForwardKind, f.kind) orelse .local;
    }
};

/// A host key the user accepted, trust on first use, as ~/.ssh/known_hosts.
pub const KnownHost = struct {
    /// `host:port`.
    address: []const u8,
    algorithm: []const u8,
    fingerprint: []const u8,
};

pub const Accent = enum { blue, purple, pink, red, orange, green, teal };

/// The terminal's color themes offered, by the names Ghostty ships them under.
/// The first follows the app's light or dark.
pub const terminal_themes = [_][]const u8{
    "Follow the App",
    "Catppuccin Mocha",
    "Catppuccin Latte",
    "Dracula",
    "Nord",
    "TokyoNight",
    "Gruvbox Dark",
    "Gruvbox Light",
    "One Half Dark",
    "One Half Light",
    "Rose Pine",
    "Monokai Pro",
    "Night Owl",
    "GitHub Dark Default",
    "GitHub Light Default",
};

/// How the app looks.
pub const Prefs = struct {
    appearance: myzig.Appearance = .system,
    accent: Accent = .blue,
    /// An index into `terminal_themes`.
    terminal: usize = 0,
    /// A dropped SSH connection connects again by itself.
    auto_reconnect: bool = true,
    /// Each terminal's output goes to a text file in the logs folder.
    log_sessions: bool = false,
};

/// `Prefs` in the file: as words, so that a value this version doesn't know
/// falls back to the default rather than costing the whole file its hosts.
const FilePrefs = struct {
    appearance: []const u8 = "system",
    accent: []const u8 = "blue",
    terminal: []const u8 = "",
    auto_reconnect: bool = true,
    log_sessions: bool = false,
};

const File = struct {
    hosts: []const Host = &.{},
    known_hosts: []const KnownHost = &.{},
    settings: FilePrefs = .{},
    snippets: []const Snippet = &.{},
    forwards: []const Forward = &.{},
};

fn prefsFromFile(f: FilePrefs) Prefs {
    var p: Prefs = .{};
    if (std.meta.stringToEnum(myzig.Appearance, f.appearance)) |a| p.appearance = a;
    if (std.meta.stringToEnum(Accent, f.accent)) |a| p.accent = a;
    p.auto_reconnect = f.auto_reconnect;
    p.log_sessions = f.log_sessions;
    for (terminal_themes[1..], 1..) |name, i| {
        if (std.mem.eql(u8, name, f.terminal)) p.terminal = i;
    }
    return p;
}

fn prefsToFile(p: Prefs) FilePrefs {
    return .{
        .appearance = @tagName(p.appearance),
        .accent = @tagName(p.accent),
        .terminal = if (p.terminal == 0) "" else terminal_themes[p.terminal],
        .auto_reconnect = p.auto_reconnect,
        .log_sessions = p.log_sessions,
    };
}

/// Where passwords go. A headless run has its own: its hosts file is temporary,
/// so its ids start over and would replace the passwords of real hosts.
pub var secret_service: []const u8 = "myconnection";

/// What a key is to us.
pub const Trust = enum { unknown, trusted, changed };

pub const Store = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    path: ?[]const u8,
    /// Each host's strings are its own, allocated with `gpa`.
    hosts: std.ArrayList(Host) = .empty,
    known: std.ArrayList(KnownHost) = .empty,
    snippets: std.ArrayList(Snippet) = .empty,
    forwards: std.ArrayList(Forward) = .empty,
    next_forward_id: u64 = 1,
    next_id: u64 = 1,
    prefs: Prefs = .{},

    pub fn init(gpa: std.mem.Allocator, io: std.Io, path: ?[]const u8) Store {
        return .{ .gpa = gpa, .io = io, .path = path };
    }

    pub fn deinit(s: *Store) void {
        for (s.hosts.items) |h| s.freeHost(h);
        s.hosts.deinit(s.gpa);
        for (s.known.items) |k| s.freeKnown(k);
        s.known.deinit(s.gpa);
        for (s.snippets.items) |x| s.freeSnippet(x);
        s.snippets.deinit(s.gpa);
        for (s.forwards.items) |f| s.freeForward(f);
        s.forwards.deinit(s.gpa);
    }

    fn freeForward(s: *Store, f: Forward) void {
        s.gpa.free(f.kind);
        s.gpa.free(f.bind_host);
        s.gpa.free(f.dest_host);
    }

    fn dupeForward(s: *Store, f: Forward) !Forward {
        var o = f;
        o.kind = try s.gpa.dupe(u8, f.kind);
        errdefer s.gpa.free(o.kind);
        o.bind_host = try s.gpa.dupe(u8, f.bind_host);
        errdefer s.gpa.free(o.bind_host);
        o.dest_host = try s.gpa.dupe(u8, f.dest_host);
        return o;
    }

    /// Adds `f` as a new rule, or replaces the rule with its id, and saves.
    /// The id it has now.
    pub fn putForward(s: *Store, f: Forward) !u64 {
        var copy = try s.dupeForward(f);
        errdefer s.freeForward(copy);
        if (copy.id != 0) {
            if (s.findForward(copy.id)) |old| {
                s.freeForward(old.*);
                old.* = copy;
                s.save();
                return copy.id;
            }
        }
        copy.id = s.next_forward_id;
        s.next_forward_id += 1;
        try s.forwards.append(s.gpa, copy);
        s.save();
        return copy.id;
    }

    pub fn findForward(s: *Store, id: u64) ?*Forward {
        for (s.forwards.items) |*f| if (f.id == id) return f;
        return null;
    }

    pub fn removeForward(s: *Store, id: u64) void {
        for (s.forwards.items, 0..) |f, i| if (f.id == id) {
            s.freeForward(s.forwards.orderedRemove(i));
            s.save();
            return;
        };
    }

    fn freeSnippet(s: *Store, x: Snippet) void {
        s.gpa.free(x.name);
        s.gpa.free(x.command);
    }

    fn freeHost(s: *Store, h: Host) void {
        s.gpa.free(h.name);
        s.gpa.free(h.group);
        s.gpa.free(h.host);
        s.gpa.free(h.user);
        s.gpa.free(h.start_dir);
        s.gpa.free(h.color);
        s.gpa.free(h.tags);
        s.gpa.free(h.key_path);
    }

    fn freeKnown(s: *Store, k: KnownHost) void {
        s.gpa.free(k.address);
        s.gpa.free(k.algorithm);
        s.gpa.free(k.fingerprint);
    }

    fn dupeHost(s: *Store, h: Host) !Host {
        var o = h;
        o.name = try s.gpa.dupe(u8, h.name);
        o.group = try s.gpa.dupe(u8, h.group);
        o.host = try s.gpa.dupe(u8, h.host);
        o.user = try s.gpa.dupe(u8, h.user);
        o.start_dir = try s.gpa.dupe(u8, h.start_dir);
        o.color = try s.gpa.dupe(u8, h.color);
        o.tags = try s.gpa.dupe(u8, h.tags);
        o.key_path = try s.gpa.dupe(u8, h.key_path);
        return o;
    }

    /// Reads the file, if there is one. A file it can't read leaves the store
    /// empty, and is kept aside rather than overwritten by the next save.
    pub fn load(s: *Store) void {
        const path = s.path orelse return;
        const bytes = std.Io.Dir.cwd().readFileAlloc(s.io, path, s.gpa, .limited(16 << 20)) catch return;
        defer s.gpa.free(bytes);
        s.loadFrom(bytes) catch |e| {
            if (!@import("builtin").is_test) std.log.warn("{s}: {s}", .{ path, @errorName(e) });
            const aside = std.mem.concat(s.gpa, u8, &.{ path, ".broken" }) catch return;
            defer s.gpa.free(aside);
            const cwd = std.Io.Dir.cwd();
            cwd.rename(path, cwd, aside, s.io) catch {};
        };
    }

    pub fn loadFrom(s: *Store, bytes: []const u8) !void {
        var arena: std.heap.ArenaAllocator = .init(s.gpa);
        defer arena.deinit();
        const f = try std.json.parseFromSliceLeaky(File, arena.allocator(), bytes, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
        for (f.hosts) |h| {
            try s.hosts.append(s.gpa, try s.dupeHost(h));
            s.next_id = @max(s.next_id, h.id + 1);
        }
        for (f.known_hosts) |k| try s.remember(k.address, k.algorithm, k.fingerprint);
        for (f.snippets) |x| try s.addSnippet(x);
        for (f.forwards) |x| {
            try s.forwards.append(s.gpa, try s.dupeForward(x));
            s.next_forward_id = @max(s.next_forward_id, x.id + 1);
        }
        s.prefs = prefsFromFile(f.settings);
    }

    pub fn toJson(s: *Store, gpa: std.mem.Allocator) ![]u8 {
        return std.json.Stringify.valueAlloc(gpa, File{ .hosts = s.hosts.items, .known_hosts = s.known.items, .settings = prefsToFile(s.prefs), .snippets = s.snippets.items, .forwards = s.forwards.items }, .{ .whitespace = .indent_2 });
    }

    /// Writes the file: to a temporary one first, so a crash can't leave half.
    pub fn save(s: *Store) void {
        const path = s.path orelse return;
        const json = s.toJson(s.gpa) catch return;
        defer s.gpa.free(json);
        const tmp = std.mem.concat(s.gpa, u8, &.{ path, ".tmp" }) catch return;
        defer s.gpa.free(tmp);
        const cwd = std.Io.Dir.cwd();
        cwd.writeFile(s.io, .{ .sub_path = tmp, .data = json }) catch |e| {
            std.log.warn("saving hosts: {s}", .{@errorName(e)});
            return;
        };
        cwd.rename(tmp, cwd, path, s.io) catch |e| std.log.warn("saving hosts: {s}", .{@errorName(e)});
    }

    pub fn find(s: *Store, id: u64) ?*Host {
        for (s.hosts.items) |*h| if (h.id == id) return h;
        return null;
    }

    /// Adds `h` as a new host, or replaces the host with its id. The id it
    /// has now. The strings are copied.
    pub fn put(s: *Store, h: Host) !u64 {
        var copy = try s.dupeHost(h);
        errdefer s.freeHost(copy);
        if (copy.id != 0) {
            if (s.find(copy.id)) |old| {
                s.freeHost(old.*);
                old.* = copy;
                s.save();
                return copy.id;
            }
        }
        copy.id = s.next_id;
        s.next_id += 1;
        try s.hosts.append(s.gpa, copy);
        s.save();
        return copy.id;
    }

    /// Removes a host and its password.
    pub fn remove(s: *Store, id: u64) void {
        for (s.hosts.items, 0..) |h, i| if (h.id == id) {
            var buf: [32]u8 = undefined;
            _ = myzig.secrets.delete(secret_service, h.secretAccount(&buf)) catch {};
            _ = myzig.secrets.delete(secret_service, h.otpAccount(&buf)) catch {};
            s.freeHost(h);
            _ = s.hosts.orderedRemove(i);
            // Hosts that went through it now connect directly.
            for (s.hosts.items) |*o| if (o.jump_host == id) {
                o.jump_host = 0;
            };
            // Its forwarding rules go with it.
            var j: usize = 0;
            while (j < s.forwards.items.len) {
                if (s.forwards.items[j].host_id == id) {
                    s.freeForward(s.forwards.orderedRemove(j));
                } else j += 1;
            }
            s.save();
            return;
        };
    }

    /// Whether a host with this address, port and user is saved already.
    pub fn hasHost(s: *const Store, host: []const u8, port: u16, user: []const u8) bool {
        for (s.hosts.items) |h| {
            if (h.port == port and std.ascii.eqlIgnoreCase(h.host, host) and std.mem.eql(u8, h.user, user)) return true;
        }
        return false;
    }

    /// Keeps a copy of `x`, after the others. Not saved: `save` does.
    pub fn addSnippet(s: *Store, x: Snippet) !void {
        const name = try s.gpa.dupe(u8, x.name);
        errdefer s.gpa.free(name);
        const command = try s.gpa.dupe(u8, x.command);
        errdefer s.gpa.free(command);
        try s.snippets.append(s.gpa, .{ .name = name, .command = command });
    }

    /// Puts a copy of `x` in place of snippet `i`. Not saved: `save` does.
    pub fn replaceSnippet(s: *Store, i: usize, x: Snippet) !void {
        if (i >= s.snippets.items.len) return s.addSnippet(x);
        const name = try s.gpa.dupe(u8, x.name);
        errdefer s.gpa.free(name);
        const command = try s.gpa.dupe(u8, x.command);
        s.freeSnippet(s.snippets.items[i]);
        s.snippets.items[i] = .{ .name = name, .command = command };
    }

    pub fn removeSnippet(s: *Store, i: usize) void {
        if (i >= s.snippets.items.len) return;
        s.freeSnippet(s.snippets.orderedRemove(i));
    }

    pub fn trust(s: *const Store, address: []const u8, algorithm: []const u8, fingerprint: []const u8) Trust {
        var seen = false;
        for (s.known.items) |k| {
            if (!std.mem.eql(u8, k.address, address)) continue;
            seen = true;
            if (std.mem.eql(u8, k.algorithm, algorithm) and std.mem.eql(u8, k.fingerprint, fingerprint)) return .trusted;
        }
        return if (seen) .changed else .unknown;
    }

    /// Keeps a key the user accepted. One that was there for this address
    /// goes: this is the key now.
    pub fn remember(s: *Store, address: []const u8, algorithm: []const u8, fingerprint: []const u8) !void {
        const k: KnownHost = .{
            .address = try s.gpa.dupe(u8, address),
            .algorithm = try s.gpa.dupe(u8, algorithm),
            .fingerprint = try s.gpa.dupe(u8, fingerprint),
        };
        var i: usize = 0;
        while (i < s.known.items.len) {
            if (std.mem.eql(u8, s.known.items[i].address, address)) {
                s.freeKnown(s.known.orderedRemove(i));
            } else i += 1;
        }
        try s.known.append(s.gpa, k);
    }
};

test "hosts and keys survive a round trip, without passwords" {
    const gpa = std.testing.allocator;
    var a: Store = .init(gpa, std.testing.io, null);
    defer a.deinit();
    const id = try a.put(.{ .name = "web", .host = "1.2.3.4", .port = 2200, .user = "root", .group = "prod", .auth = .key, .key_path = "~/.ssh/web" });
    try a.remember("1.2.3.4:2200", "ssh-ed25519", "SHA256:abc");
    const json = try a.toJson(gpa);
    defer gpa.free(json);
    // No field holds a password ("auth" may name the method).
    try std.testing.expect(std.mem.indexOf(u8, json, "\"password\":") == null);

    var b: Store = .init(gpa, std.testing.io, null);
    defer b.deinit();
    try b.loadFrom(json);
    const h = b.find(id).?;
    try std.testing.expectEqualStrings("web", h.name);
    try std.testing.expectEqual(2200, h.port);
    try std.testing.expectEqual(.key, h.auth);
    try std.testing.expectEqualStrings("~/.ssh/web", h.key_path);
    try std.testing.expectEqual(.trusted, b.trust("1.2.3.4:2200", "ssh-ed25519", "SHA256:abc"));
    // New ids don't reuse old ones.
    const next = try b.put(.{ .host = "x" });
    try std.testing.expect(next > id);
}

test "settings survive a round trip" {
    const gpa = std.testing.allocator;
    var a: Store = .init(gpa, std.testing.io, null);
    defer a.deinit();
    a.prefs = .{ .appearance = .dark, .accent = .teal, .terminal = 4, .auto_reconnect = false, .log_sessions = true };
    const json = try a.toJson(gpa);
    defer gpa.free(json);
    var b: Store = .init(gpa, std.testing.io, null);
    defer b.deinit();
    try b.loadFrom(json);
    try std.testing.expectEqual(.dark, b.prefs.appearance);
    try std.testing.expectEqual(.teal, b.prefs.accent);
    try std.testing.expectEqual(4, b.prefs.terminal);
    try std.testing.expect(!b.prefs.auto_reconnect);
    try std.testing.expect(b.prefs.log_sessions);
}

test "a file from before settings loads, and unknown settings keep the hosts" {
    const gpa = std.testing.allocator;
    var old: Store = .init(gpa, std.testing.io, null);
    defer old.deinit();
    try old.loadFrom("{\"hosts\":[{\"id\":1,\"host\":\"h\"}],\"known_hosts\":[]}");
    try std.testing.expectEqual(1, old.hosts.items.len);
    try std.testing.expectEqual(.system, old.prefs.appearance);

    var odd: Store = .init(gpa, std.testing.io, null);
    defer odd.deinit();
    try odd.loadFrom("{\"hosts\":[{\"id\":1,\"host\":\"h\"}],\"settings\":{\"appearance\":\"sepia\",\"accent\":\"gold\",\"terminal\":\"Gone\"}}");
    try std.testing.expectEqual(1, odd.hosts.items.len);
    try std.testing.expectEqual(.system, odd.prefs.appearance);
    try std.testing.expectEqual(.blue, odd.prefs.accent);
    try std.testing.expectEqual(0, odd.prefs.terminal);
}

test "what's saved to disk loads again, and a broken file is kept aside" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [1024]u8 = undefined;
    const n = try tmp.dir.realPath(io, &buf);
    const path = try std.fs.path.join(gpa, &.{ buf[0..n], "hosts.json" });
    defer gpa.free(path);

    var a: Store = .init(gpa, io, path);
    a.prefs.appearance = .dark;
    const id = try a.put(.{ .name = "t\u{1ec7}p", .host = "h", .user = "root" });
    a.deinit();

    var b: Store = .init(gpa, io, path);
    b.load();
    try std.testing.expectEqualStrings("t\u{1ec7}p", b.find(id).?.name);
    try std.testing.expectEqual(.dark, b.prefs.appearance);
    b.deinit();

    try tmp.dir.writeFile(io, .{ .sub_path = "hosts.json", .data = "{ not json" });
    var c: Store = .init(gpa, io, path);
    c.load();
    try std.testing.expectEqual(0, c.hosts.items.len);
    c.deinit();
    const kept = try tmp.dir.readFileAlloc(io, "hosts.json.broken", gpa, .limited(1024));
    defer gpa.free(kept);
    try std.testing.expectEqualStrings("{ not json", kept);
}

test "a key that changed isn't trusted, and accepting it replaces the old" {
    const gpa = std.testing.allocator;
    var s: Store = .init(gpa, std.testing.io, null);
    defer s.deinit();
    try std.testing.expectEqual(.unknown, s.trust("h:22", "ssh-ed25519", "SHA256:a"));
    try s.remember("h:22", "ssh-ed25519", "SHA256:a");
    try std.testing.expectEqual(.changed, s.trust("h:22", "ssh-ed25519", "SHA256:b"));
    try std.testing.expectEqual(.changed, s.trust("h:22", "rsa-sha2-256", "SHA256:a"));
    try std.testing.expectEqual(.unknown, s.trust("other:22", "ssh-ed25519", "SHA256:a"));
    try s.remember("h:22", "ssh-ed25519", "SHA256:b");
    try std.testing.expectEqual(.trusted, s.trust("h:22", "ssh-ed25519", "SHA256:b"));
    try std.testing.expectEqual(1, s.known.items.len);
}

test "editing a host keeps its id, and frees what it replaces" {
    const gpa = std.testing.allocator;
    var s: Store = .init(gpa, std.testing.io, null);
    defer s.deinit();
    const id = try s.put(.{ .name = "a", .host = "h" });
    const again = try s.put(.{ .id = id, .name = "b", .host = "h" });
    try std.testing.expectEqual(id, again);
    try std.testing.expectEqual(1, s.hosts.items.len);
    try std.testing.expectEqualStrings("b", s.find(id).?.name);
}

test "colors, tags and snippets survive a round trip" {
    const gpa = std.testing.allocator;
    var a: Store = .init(gpa, std.testing.io, null);
    defer a.deinit();
    const id = try a.put(.{ .host = "h", .user = "root", .color = "green", .tags = "web, eu" });
    try a.addSnippet(.{ .name = "Disk", .command = "df -h" });
    const json = try a.toJson(gpa);
    defer gpa.free(json);
    var b: Store = .init(gpa, std.testing.io, null);
    defer b.deinit();
    try b.loadFrom(json);
    try std.testing.expectEqualStrings("green", b.find(id).?.color);
    try std.testing.expectEqualStrings("web, eu", b.find(id).?.tags);
    try std.testing.expectEqualStrings("df -h", b.snippets.items[0].command);
    try std.testing.expect(b.hasHost("H", 22, "root"));
    try std.testing.expect(!b.hasHost("h", 22, "admin"));
    b.removeSnippet(0);
    try std.testing.expectEqual(0, b.snippets.items.len);
}

test "forwarding rules survive a round trip" {
    const gpa = std.testing.allocator;
    var a: Store = .init(gpa, std.testing.io, null);
    defer a.deinit();
    const host = try a.put(.{ .host = "h", .user = "root" });
    const fid = try a.putForward(.{ .host_id = host, .kind = "remote", .bind_host = "localhost", .bind_port = 9000, .dest_host = "127.0.0.1", .dest_port = 3000, .auto_start = true });
    _ = try a.putForward(.{ .id = fid, .host_id = host, .kind = "remote", .bind_host = "localhost", .bind_port = 9001, .dest_host = "127.0.0.1", .dest_port = 3000 });
    const json = try a.toJson(gpa);
    defer gpa.free(json);
    var b: Store = .init(gpa, std.testing.io, null);
    defer b.deinit();
    try b.loadFrom(json);
    try std.testing.expectEqual(1, b.forwards.items.len);
    const f = b.findForward(fid).?;
    try std.testing.expectEqual(.remote, f.kindOf());
    try std.testing.expectEqual(9001, f.bind_port);
    try std.testing.expect(try b.putForward(.{ .host_id = host }) > fid);
    b.removeForward(fid);
    try std.testing.expect(b.findForward(fid) == null);
}
