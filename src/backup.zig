//! Backups of the store: hosts, snippets, port forwarding rules, accepted
//! host keys and, if asked, the saved passwords and 2FA secrets, in one file
//! sealed with a passphrase (Argon2id, then XChaCha20-Poly1305). Restoring
//! merges: a host already saved (same address, port and user) is kept as it
//! is, and nothing is overwritten.
const std = @import("std");
const myzig = @import("myzig");
const store_mod = @import("store.zig");
const Store = store_mod.Store;
const Host = store_mod.Host;
const Aead = std.crypto.aead.chacha_poly.XChaCha20Poly1305;
const argon2 = std.crypto.pwhash.argon2;

pub const extension = "mycbackup";
const magic = "myconnection backup 1\n";
const salt_len = 16;
const header_len = magic.len + salt_len + 8 + Aead.nonce_length;
/// Argon2id's cost in a file this writes (OWASP's): 19 MiB, 2 passes.
const default_params: argon2.Params = .{ .t = 2, .m = 19 * 1024, .p = 1 };

pub const Secret = struct {
    host_id: u64,
    /// "password" (or a key's passphrase), or "otp".
    kind: []const u8,
    value: []const u8,
};

const Contents = struct {
    version: u32 = 1,
    hosts: []const Host = &.{},
    known_hosts: []const store_mod.KnownHost = &.{},
    snippets: []const store_mod.Snippet = &.{},
    forwards: []const store_mod.Forward = &.{},
    secrets: []const Secret = &.{},
};

pub const Error = error{ NotABackup, WrongPassphrase, NewerBackup, BadBackup, OutOfMemory, WeakPassphrase };

/// The store as a sealed file. With `with_secrets`, the passwords and 2FA
/// secrets the system's credential store gives; `missed` counts those it
/// wouldn't.
pub fn write(gpa: std.mem.Allocator, io: std.Io, store: *Store, passphrase: []const u8, with_secrets: bool, missed: *usize) ![]u8 {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var secrets: std.ArrayList(Secret) = .empty;
    defer for (secrets.items) |s| std.crypto.secureZero(u8, @constCast(s.value));
    if (with_secrets) for (store.hosts.items) |h| {
        var buf: [40]u8 = undefined;
        for ([_][]const u8{ "password", "otp" }) |kind| {
            const account = if (kind[0] == 'p') h.secretAccount(&buf) else h.otpAccount(&buf);
            const got = myzig.secrets.get(a, store_mod.secret_service, account) catch {
                missed.* += 1;
                continue;
            } orelse continue;
            try secrets.append(a, .{ .host_id = h.id, .kind = kind, .value = got });
        }
    };
    const json = try std.json.Stringify.valueAlloc(a, Contents{
        .hosts = store.hosts.items,
        .known_hosts = store.known.items,
        .snippets = store.snippets.items,
        .forwards = store.forwards.items,
        .secrets = secrets.items,
    }, .{});
    defer std.crypto.secureZero(u8, json);
    return seal(gpa, io, json, passphrase, default_params);
}

fn seal(gpa: std.mem.Allocator, io: std.Io, plain: []const u8, passphrase: []const u8, params: argon2.Params) ![]u8 {
    if (passphrase.len < 8) return error.WeakPassphrase;
    const out = try gpa.alloc(u8, header_len + plain.len + Aead.tag_length);
    errdefer gpa.free(out);
    @memcpy(out[0..magic.len], magic);
    const salt = out[magic.len..][0..salt_len];
    io.random(salt);
    std.mem.writeInt(u32, out[magic.len + salt_len ..][0..4], params.t, .little);
    std.mem.writeInt(u32, out[magic.len + salt_len + 4 ..][0..4], params.m, .little);
    const nonce = out[magic.len + salt_len + 8 ..][0..Aead.nonce_length];
    io.random(nonce);
    var key: [Aead.key_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    try derive(gpa, io, &key, passphrase, salt, params);
    const body = out[header_len..][0..plain.len];
    const tag = out[header_len + plain.len ..][0..Aead.tag_length];
    Aead.encrypt(body, tag, plain, out[0..header_len], nonce.*, key);
    return out;
}

fn derive(gpa: std.mem.Allocator, io: std.Io, key: *[Aead.key_length]u8, passphrase: []const u8, salt: []const u8, params: argon2.Params) !void {
    argon2.kdf(gpa, key, passphrase, salt, params, .argon2id, io) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.BadBackup,
    };
}

/// The file's contents, opened with `passphrase`. Caller frees.
fn open(gpa: std.mem.Allocator, io: std.Io, data: []const u8, passphrase: []const u8) Error![]u8 {
    if (data.len < header_len + Aead.tag_length or !std.mem.startsWith(u8, data, magic)) {
        if (std.mem.startsWith(u8, data, "myconnection backup ")) return error.NewerBackup;
        return error.NotABackup;
    }
    const salt = data[magic.len..][0..salt_len];
    const t = std.mem.readInt(u32, data[magic.len + salt_len ..][0..4], .little);
    const m = std.mem.readInt(u32, data[magic.len + salt_len + 4 ..][0..4], .little);
    // Within reason: a file can't make this take minutes or gigabytes.
    if (t == 0 or t > 64 or m < 8 or m > 1 << 20) return error.BadBackup;
    const nonce = data[magic.len + salt_len + 8 ..][0..Aead.nonce_length];
    const body = data[header_len .. data.len - Aead.tag_length];
    const tag = data[data.len - Aead.tag_length ..][0..Aead.tag_length];
    var key: [Aead.key_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    derive(gpa, io, &key, passphrase, salt, .{ .t = t, .m = m, .p = 1 }) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.BadBackup,
    };
    const plain = try gpa.alloc(u8, body.len);
    Aead.decrypt(plain, body, tag.*, data[0..header_len], nonce.*, key) catch {
        gpa.free(plain);
        return error.WrongPassphrase;
    };
    return plain;
}

pub const Restored = struct {
    hosts_added: usize = 0,
    hosts_kept: usize = 0,
    snippets: usize = 0,
    forwards: usize = 0,
    known: usize = 0,
    secrets: usize = 0,
    /// Secrets the system's credential store refused.
    secrets_missed: usize = 0,
};

/// Adds what the backup has and the store lacks.
pub fn restore(gpa: std.mem.Allocator, io: std.Io, store: *Store, data: []const u8, passphrase: []const u8) Error!Restored {
    const plain = try open(gpa, io, data, passphrase);
    defer {
        std.crypto.secureZero(u8, plain);
        gpa.free(plain);
    }
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const c = std.json.parseFromSliceLeaky(Contents, a, plain, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return error.BadBackup;
    if (c.version > 1) return error.NewerBackup;
    var r: Restored = .{};

    // The backup's host ids, as this store has them; and which are new.
    var ids: std.AutoHashMapUnmanaged(u64, u64) = .empty;
    var added: std.AutoHashMapUnmanaged(u64, void) = .empty;
    for (c.hosts) |h| {
        if (existing(store, h)) |id| {
            try ids.put(a, h.id, id);
            r.hosts_kept += 1;
            continue;
        }
        var copy = h;
        copy.id = 0;
        copy.jump_host = 0;
        const id = store.put(copy) catch continue;
        try ids.put(a, h.id, id);
        try added.put(a, id, {});
        r.hosts_added += 1;
    }
    // Jump hosts, now that every host has its id here.
    for (c.hosts) |h| {
        if (h.jump_host == 0) continue;
        const id = ids.get(h.id) orelse continue;
        if (!added.contains(id)) continue;
        const via = ids.get(h.jump_host) orelse continue;
        if (store.find(id)) |mine| mine.jump_host = via;
    }
    for (c.forwards) |f| {
        const host = ids.get(f.host_id) orelse continue;
        const same = for (store.forwards.items) |o| {
            if (o.host_id == host and o.bind_port == f.bind_port and std.mem.eql(u8, o.kind, f.kind)) break true;
        } else false;
        if (same) continue;
        var copy = f;
        copy.id = 0;
        copy.host_id = host;
        _ = store.putForward(copy) catch continue;
        r.forwards += 1;
    }
    for (c.snippets) |x| {
        const same = for (store.snippets.items) |o| {
            if (std.mem.eql(u8, o.name, x.name)) break true;
        } else false;
        if (same) continue;
        store.addSnippet(x) catch continue;
        r.snippets += 1;
    }
    for (c.known_hosts) |k| {
        if (store.trust(k.address, k.algorithm, k.fingerprint) != .unknown) continue;
        store.remember(k.address, k.algorithm, k.fingerprint) catch continue;
        r.known += 1;
    }
    for (c.secrets) |s| {
        const id = ids.get(s.host_id) orelse continue;
        const h = store.find(id) orelse continue;
        var buf: [40]u8 = undefined;
        const account = if (std.mem.eql(u8, s.kind, "otp")) h.otpAccount(&buf) else h.secretAccount(&buf);
        // One saved here already stays.
        const have = myzig.secrets.get(a, store_mod.secret_service, account) catch null;
        if (have != null) continue;
        myzig.secrets.set(gpa, store_mod.secret_service, account, s.value) catch {
            r.secrets_missed += 1;
            continue;
        };
        r.secrets += 1;
    }
    store.save();
    return r;
}

fn existing(store: *Store, h: Host) ?u64 {
    for (store.hosts.items) |o| {
        if (o.port == h.port and std.ascii.eqlIgnoreCase(o.host, h.host) and std.mem.eql(u8, o.user, h.user)) return o.id;
    }
    return null;
}

/// What went wrong, for the user.
pub fn describe(err: anyerror) []const u8 {
    return switch (err) {
        error.WrongPassphrase => "Wrong passphrase, or the file was changed.",
        error.NotABackup => "That file isn't a myconnection backup.",
        error.NewerBackup => "That backup is from a newer version of myconnection.",
        error.WeakPassphrase => "Use a passphrase of at least 8 characters.",
        error.BadBackup => "The backup is damaged.",
        error.OutOfMemory => "Out of memory.",
        else => @errorName(err),
    };
}

const test_params: argon2.Params = .{ .t = 1, .m = 64, .p = 1 };

test "sealed and opened, and a wrong passphrase or a changed byte is refused" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const sealed = try seal(gpa, io, "{\"version\":1}", "correct horse", test_params);
    defer gpa.free(sealed);
    const plain = try open(gpa, io, sealed, "correct horse");
    defer gpa.free(plain);
    try std.testing.expectEqualStrings("{\"version\":1}", plain);
    try std.testing.expectError(error.WrongPassphrase, open(gpa, io, sealed, "wrong horse"));
    sealed[magic.len] ^= 1; // the salt, which the tag covers
    try std.testing.expectError(error.WrongPassphrase, open(gpa, io, sealed, "correct horse"));
    try std.testing.expectError(error.NotABackup, open(gpa, io, "{\"hosts\":[]}", "x"));
    try std.testing.expectError(error.WeakPassphrase, seal(gpa, io, "x", "short", test_params));
}

test "restoring merges: new hosts with their jump hosts and rules, the rest kept" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var from: Store = .init(gpa, io, null);
    defer from.deinit();
    const bastion = try from.put(.{ .host = "bastion.example.com", .user = "ops" });
    const inner = try from.put(.{ .host = "10.0.0.5", .user = "app", .jump_host = bastion });
    _ = try from.put(.{ .host = "shared.example.com", .user = "root", .name = "from backup" });
    _ = try from.putForward(.{ .host_id = inner, .kind = "local", .bind_port = 8080, .dest_host = "127.0.0.1", .dest_port = 80 });
    try from.addSnippet(.{ .name = "disk", .command = "df -h" });
    try from.remember("10.0.0.5:22", "ssh-ed25519", "SHA256:abc");
    const json = try std.json.Stringify.valueAlloc(gpa, Contents{ .hosts = from.hosts.items, .known_hosts = from.known.items, .snippets = from.snippets.items, .forwards = from.forwards.items }, .{});
    defer gpa.free(json);
    const sealed = try seal(gpa, io, json, "a long passphrase", test_params);
    defer gpa.free(sealed);

    var to: Store = .init(gpa, io, null);
    defer to.deinit();
    _ = try to.put(.{ .host = "other.example.com" });
    const kept = try to.put(.{ .host = "shared.example.com", .user = "root", .name = "mine" });
    try to.addSnippet(.{ .name = "disk", .command = "mine" });
    const r = try restore(gpa, io, &to, sealed, "a long passphrase");
    try std.testing.expectEqual(2, r.hosts_added);
    try std.testing.expectEqual(1, r.hosts_kept);
    try std.testing.expectEqual(1, r.forwards);
    try std.testing.expectEqual(0, r.snippets);
    try std.testing.expectEqual(1, r.known);
    try std.testing.expectEqualStrings("mine", to.find(kept).?.name);
    var new_inner: ?*Host = null;
    var new_bastion: u64 = 0;
    for (to.hosts.items) |*h| {
        if (std.mem.eql(u8, h.host, "10.0.0.5")) new_inner = h;
        if (std.mem.eql(u8, h.host, "bastion.example.com")) new_bastion = h.id;
    }
    try std.testing.expectEqual(new_bastion, new_inner.?.jump_host);
    try std.testing.expectEqual(new_inner.?.id, to.forwards.items[0].host_id);
    // Again: all there already.
    const again = try restore(gpa, io, &to, sealed, "a long passphrase");
    try std.testing.expectEqual(0, again.hosts_added);
    try std.testing.expectEqual(0, again.forwards);
}
