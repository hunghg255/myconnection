//! SSH's key exchange (RFC 4253 sections 7 and 8, RFC 8731, RFC 5656): the
//! algorithms offered, what both sides agree on, the ephemeral keys, and the
//! keys derived from the shared secret. Nothing here touches the socket.
const std = @import("std");
const crypto = std.crypto;
const wire = @import("wire.zig");
const cipher = @import("cipher.zig");
const hostkey = @import("hostkey.zig");
const Sha256 = crypto.hash.sha2.Sha256;
const X25519 = crypto.dh.X25519;
const P256 = crypto.ecc.P256;

pub const strict_client = "kex-strict-c-v00@openssh.com";
pub const strict_server = "kex-strict-s-v00@openssh.com";

/// Preferred first. All hash with SHA-256.
pub const kex_names = [_][]const u8{
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "diffie-hellman-group14-sha256",
};

pub const Method = enum { curve25519, nistp256, group14 };

pub fn methodOf(name: []const u8) ?Method {
    if (std.mem.startsWith(u8, name, "curve25519-sha256")) return .curve25519;
    if (std.mem.eql(u8, name, "ecdh-sha2-nistp256")) return .nistp256;
    if (std.mem.eql(u8, name, "diffie-hellman-group14-sha256")) return .group14;
    return null;
}

pub const Error = error{ NoCommonKex, NoCommonHostKey, NoCommonCipher, NoCommonMac, NoCommonCompression, Truncated };

/// Our KEXINIT's payload. The first one advertises strict key exchange,
/// which closes the Terrapin attack (CVE-2023-48795).
pub fn buildInit(gpa: std.mem.Allocator, io: std.Io, first: bool) ![]u8 {
    var w = wire.Writer.init(gpa);
    errdefer w.deinit();
    try w.byte(20);
    var cookie: [16]u8 = undefined;
    io.random(&cookie);
    try w.raw(&cookie);
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    for (kex_names, 0..) |n, i| {
        if (i > 0) try list.append(gpa, ',');
        try list.appendSlice(gpa, n);
    }
    if (first) try list.appendSlice(gpa, "," ++ strict_client);
    try w.string(list.items);
    try writeList(&w, gpa, &hostkey.names);
    try writeList(&w, gpa, &cipher.cipher_names);
    try writeList(&w, gpa, &cipher.cipher_names);
    try writeList(&w, gpa, &cipher.mac_names);
    try writeList(&w, gpa, &cipher.mac_names);
    try w.string("none");
    try w.string("none");
    try w.string("");
    try w.string("");
    try w.boolean(false);
    try w.int(u32, 0);
    return w.list.toOwnedSlice(gpa);
}

fn writeList(w: *wire.Writer, gpa: std.mem.Allocator, names: []const []const u8) !void {
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    for (names, 0..) |n, i| {
        if (i > 0) try list.append(gpa, ',');
        try list.appendSlice(gpa, n);
    }
    try w.string(list.items);
}

/// What the two KEXINITs agree on. Names are static strings.
pub const Agreed = struct {
    kex_name: []const u8,
    method: Method,
    host_key: []const u8,
    c2s_cipher: cipher.Kind,
    s2c_cipher: cipher.Kind,
    c2s_mac: cipher.Mac,
    s2c_mac: cipher.Mac,
    /// The server offered strict key exchange.
    strict: bool,
    /// The server sent a guess of its own, and guessed wrong: its next key
    /// exchange packet is to be ignored.
    ignore_next: bool,
};

pub fn agree(server_init: []const u8) (Error || wire.Error)!Agreed {
    var r: wire.Reader = .{ .buf = server_init };
    _ = try r.take(17); // the message number and the cookie
    const kex = try r.string();
    const host_keys = try r.string();
    const c2s_c = try r.string();
    const s2c_c = try r.string();
    const c2s_m = try r.string();
    const s2c_m = try r.string();
    const c2s_z = try r.string();
    const s2c_z = try r.string();
    _ = try r.string();
    _ = try r.string();
    const follows = try r.boolean();
    const kex_name = wire.negotiate(&kex_names, kex) orelse return error.NoCommonKex;
    const key_name = wire.negotiate(&hostkey.names, host_keys) orelse return error.NoCommonHostKey;
    const cc = cipher.kindOf(wire.negotiate(&cipher.cipher_names, c2s_c) orelse return error.NoCommonCipher);
    const sc = cipher.kindOf(wire.negotiate(&cipher.cipher_names, s2c_c) orelse return error.NoCommonCipher);
    if (!wire.listHas(c2s_z, "none") or !wire.listHas(s2c_z, "none")) return error.NoCommonCompression;
    const cm = try macFor(cc, c2s_m);
    const sm = try macFor(sc, s2c_m);
    return .{
        .kex_name = kex_name,
        .method = methodOf(kex_name).?,
        .host_key = key_name,
        .c2s_cipher = cc,
        .s2c_cipher = sc,
        .c2s_mac = cm,
        .s2c_mac = sm,
        .strict = wire.listHas(kex, strict_server),
        .ignore_next = follows and !(std.mem.eql(u8, firstOf(kex), kex_name) and std.mem.eql(u8, firstOf(host_keys), key_name)),
    };
}

fn firstOf(list: []const u8) []const u8 {
    return list[0 .. std.mem.indexOfScalar(u8, list, ',') orelse list.len];
}

fn macFor(k: cipher.Kind, list: []const u8) Error!cipher.Mac {
    if (cipher.isAead(k)) return .none;
    return cipher.macOf(wire.negotiate(&cipher.mac_names, list) orelse return error.NoCommonMac);
}

/// The prime of group 14 (RFC 3526), big-endian.
const group14_prime = hex(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" ++
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" ++
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" ++
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" ++
        "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" ++
        "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" ++
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" ++
        "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
);

fn hex(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

const Group14 = crypto.ff.Modulus(2048);

/// Our half of an exchange in progress.
pub const Ephemeral = union(Method) {
    curve25519: [32]u8,
    nistp256: [32]u8,
    group14: [256]u8,

    pub fn wipe(e: *Ephemeral) void {
        crypto.secureZero(u8, std.mem.asBytes(e));
    }
};

pub const Started = struct {
    secret: Ephemeral,
    /// Q_C or e: what KEXDH_INIT/KEX_ECDH_INIT carries.
    public: [256]u8,
    public_len: usize,
};

pub fn start(io: std.Io, method: Method) !Started {
    var out: Started = .{ .secret = undefined, .public = undefined, .public_len = 0 };
    switch (method) {
        .curve25519 => {
            const kp = X25519.KeyPair.generate(io);
            out.secret = .{ .curve25519 = kp.secret_key };
            @memcpy(out.public[0..32], &kp.public_key);
            out.public_len = 32;
        },
        .nistp256 => {
            var sk: [32]u8 = undefined;
            while (true) {
                io.random(&sk);
                const p = P256.basePoint.mul(sk, .big) catch continue;
                const q = p.toUncompressedSec1();
                @memcpy(out.public[0..65], &q);
                out.public_len = 65;
                break;
            }
            out.secret = .{ .nistp256 = sk };
        },
        .group14 => {
            var x: [256]u8 = undefined;
            io.random(&x);
            x[0] &= 0x7f; // below p
            x[0] |= 0x40; // and not small
            const m = try Group14.fromBytes(&group14_prime, .big);
            const g = try Group14.Fe.fromPrimitive(u8, m, 2);
            const e = try m.powWithEncodedExponent(g, &x, .big);
            try e.toBytes(out.public[0..256], .big);
            out.public_len = 256;
            out.secret = .{ .group14 = x };
        },
    }
    return out;
}

pub const Shared = struct {
    /// The shared secret, big-endian, as the mpint K is made from.
    k: [256]u8 = undefined,
    len: usize = 0,

    pub fn bytes(s: *const Shared) []const u8 {
        return s.k[0..s.len];
    }

    pub fn wipe(s: *Shared) void {
        crypto.secureZero(u8, &s.k);
    }
};

/// The shared secret from the server's public value. A small or invalid one
/// is an error: the exchange must not go on with a key an attacker can guess.
pub fn finish(secret: *const Ephemeral, server_public: []const u8) !Shared {
    var out: Shared = .{};
    switch (secret.*) {
        .curve25519 => |sk| {
            if (server_public.len != 32) return error.BadKexReply;
            const shared = X25519.scalarmult(sk, server_public[0..32].*) catch return error.BadKexReply;
            @memcpy(out.k[0..32], &shared);
            out.len = 32;
        },
        .nistp256 => |sk| {
            const q = P256.fromSec1(server_public) catch return error.BadKexReply;
            const p = q.mul(sk, .big) catch return error.BadKexReply;
            const x = p.affineCoordinates().x.toBytes(.big);
            @memcpy(out.k[0..32], &x);
            out.len = 32;
        },
        .group14 => |x| {
            // RFC 4253 section 8: f must lie in [1, p-1]; 1 and p-1 give
            // away the secret, so are refused as well.
            var v = server_public;
            while (v.len > 0 and v[0] == 0) v = v[1..];
            const m = try Group14.fromBytes(&group14_prime, .big);
            const f = Group14.Fe.fromBytes(m, v, .big) catch return error.BadKexReply;
            var fb: [256]u8 = undefined;
            try f.toBytes(&fb, .big);
            var pm1 = group14_prime;
            pm1[255] -= 1;
            var one: [256]u8 = @splat(0);
            one[255] = 1;
            const zero: [256]u8 = @splat(0);
            if (std.mem.eql(u8, &fb, &pm1) or std.mem.eql(u8, &fb, &one) or std.mem.eql(u8, &fb, &zero)) return error.BadKexReply;
            const k = try m.powWithEncodedExponent(f, &x, .big);
            try k.toBytes(out.k[0..256], .big);
            out.len = 256;
        },
    }
    return out;
}

/// The exchange hash H.
pub fn exchangeHash(
    gpa: std.mem.Allocator,
    method: Method,
    client_version: []const u8,
    server_version: []const u8,
    client_init: []const u8,
    server_init: []const u8,
    host_key: []const u8,
    q_c: []const u8,
    q_s: []const u8,
    shared: *const Shared,
) ![32]u8 {
    var w = wire.Writer.init(gpa);
    defer {
        crypto.secureZero(u8, w.list.items);
        w.deinit();
    }
    try w.string(client_version);
    try w.string(server_version);
    try w.string(client_init);
    try w.string(server_init);
    try w.string(host_key);
    if (method == .group14) {
        // e and f are mpints in DH, strings in the ECDH family.
        try w.mpint(q_c);
        try w.mpint(q_s);
    } else {
        try w.string(q_c);
        try w.string(q_s);
    }
    try w.mpint(shared.bytes());
    var h: [32]u8 = undefined;
    Sha256.hash(w.bytes(), &h, .{});
    return h;
}

/// A key of `out.len` bytes for `letter` (RFC 4253 section 7.2).
pub fn deriveKey(gpa: std.mem.Allocator, shared: *const Shared, h: *const [32]u8, session_id: *const [32]u8, letter: u8, out: []u8) !void {
    var k = wire.Writer.init(gpa);
    defer {
        crypto.secureZero(u8, k.list.items);
        k.deinit();
    }
    try k.mpint(shared.bytes());
    var block: [32]u8 = undefined;
    var d = Sha256.init(.{});
    d.update(k.bytes());
    d.update(h);
    d.update(&[_]u8{letter});
    d.update(session_id);
    d.final(&block);
    var done: usize = 0;
    while (true) {
        const n = @min(out.len - done, block.len);
        @memcpy(out[done..][0..n], block[0..n]);
        done += n;
        if (done == out.len) break;
        // K_n = HASH(K || H || K_1 || ... || K_n-1)
        var e = Sha256.init(.{});
        e.update(k.bytes());
        e.update(h);
        e.update(out[0..done]);
        e.final(&block);
    }
}

/// The states for both directions, from what was agreed and the exchange.
pub const Keys = struct { send: cipher.State, recv: cipher.State };

pub fn deriveStates(gpa: std.mem.Allocator, a: *const Agreed, shared: *const Shared, h: *const [32]u8, session_id: *const [32]u8) !Keys {
    var iv: [16]u8 = undefined;
    var key: [64]u8 = undefined;
    var mac: [64]u8 = undefined;
    defer {
        crypto.secureZero(u8, &key);
        crypto.secureZero(u8, &iv);
        crypto.secureZero(u8, &mac);
    }
    var keys: Keys = undefined;
    const iv_c = cipher.ivLen(a.c2s_cipher);
    const key_c = cipher.keyLen(a.c2s_cipher);
    const mac_c = cipher.macKeyLen(a.c2s_cipher, a.c2s_mac);
    try deriveKey(gpa, shared, h, session_id, 'A', iv[0..iv_c]);
    try deriveKey(gpa, shared, h, session_id, 'C', key[0..key_c]);
    try deriveKey(gpa, shared, h, session_id, 'E', mac[0..mac_c]);
    keys.send = .init(a.c2s_cipher, a.c2s_mac, key[0..key_c], iv[0..iv_c], mac[0..mac_c]);
    const iv_s = cipher.ivLen(a.s2c_cipher);
    const key_s = cipher.keyLen(a.s2c_cipher);
    const mac_s = cipher.macKeyLen(a.s2c_cipher, a.s2c_mac);
    try deriveKey(gpa, shared, h, session_id, 'B', iv[0..iv_s]);
    try deriveKey(gpa, shared, h, session_id, 'D', key[0..key_s]);
    try deriveKey(gpa, shared, h, session_id, 'F', mac[0..mac_s]);
    keys.recv = .init(a.s2c_cipher, a.s2c_mac, key[0..key_s], iv[0..iv_s], mac[0..mac_s]);
    return keys;
}

test "both ends of each exchange reach one secret" {
    const io = std.testing.io;
    for ([_]Method{ .curve25519, .nistp256, .group14 }) |m| {
        const a = try start(io, m);
        const b = try start(io, m);
        const ka = try finish(&a.secret, b.public[0..b.public_len]);
        const kb = try finish(&b.secret, a.public[0..a.public_len]);
        try std.testing.expectEqualSlices(u8, ka.bytes(), kb.bytes());
    }
}

test "a group 14 server value that gives the secret away is refused" {
    const a = try start(std.testing.io, .group14);
    var one: [256]u8 = @splat(0);
    one[255] = 1;
    try std.testing.expectError(error.BadKexReply, finish(&a.secret, &one));
    var pm1 = group14_prime;
    pm1[255] -= 1;
    try std.testing.expectError(error.BadKexReply, finish(&a.secret, &pm1));
}

test "an all-zero Curve25519 point is refused" {
    const a = try start(std.testing.io, .curve25519);
    const zero: [32]u8 = @splat(0);
    try std.testing.expectError(error.BadKexReply, finish(&a.secret, &zero));
}

fn serverInit(gpa: std.mem.Allocator, kex: []const u8, keys: []const u8, ciphers: []const u8, macs: []const u8, follows: bool) ![]u8 {
    var w = wire.Writer.init(gpa);
    errdefer w.deinit();
    try w.byte(20);
    try w.raw(&@as([16]u8, @splat(0)));
    for ([_][]const u8{ kex, keys, ciphers, ciphers, macs, macs, "none", "none", "", "" }) |s| try w.string(s);
    try w.boolean(follows);
    try w.int(u32, 0);
    return w.list.toOwnedSlice(gpa);
}

test "agreement picks our favorite, and notices strict and wrong guesses" {
    const gpa = std.testing.allocator;
    const s = try serverInit(gpa, "ecdh-sha2-nistp256,curve25519-sha256,kex-strict-s-v00@openssh.com", "rsa-sha2-256,ssh-ed25519", "aes128-ctr,aes128-gcm@openssh.com", "hmac-sha2-256", true);
    defer gpa.free(s);
    const a = try agree(s);
    try std.testing.expectEqualStrings("curve25519-sha256", a.kex_name);
    try std.testing.expectEqualStrings("ssh-ed25519", a.host_key);
    try std.testing.expectEqual(cipher.Kind.aes128_gcm, a.c2s_cipher);
    try std.testing.expectEqual(cipher.Mac.none, a.c2s_mac);
    try std.testing.expect(a.strict);
    try std.testing.expect(a.ignore_next);
}

test "nothing in common is an error" {
    const gpa = std.testing.allocator;
    const s = try serverInit(gpa, "diffie-hellman-group1-sha1", "ssh-ed25519", "aes128-ctr", "hmac-sha2-256", false);
    defer gpa.free(s);
    try std.testing.expectError(error.NoCommonKex, agree(s));
}

test "RFC 4253's key derivation extends past one hash" {
    const gpa = std.testing.allocator;
    var shared: Shared = .{};
    @memset(shared.k[0..32], 7);
    shared.len = 32;
    const h: [32]u8 = @splat(1);
    const id: [32]u8 = @splat(2);
    var long: [64]u8 = undefined;
    var short: [32]u8 = undefined;
    try deriveKey(gpa, &shared, &h, &id, 'C', &long);
    try deriveKey(gpa, &shared, &h, &id, 'C', &short);
    try std.testing.expectEqualSlices(u8, &short, long[0..32]);
    try std.testing.expect(!std.mem.eql(u8, long[0..32], long[32..64]));
}
