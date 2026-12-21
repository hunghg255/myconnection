//! PuTTY's private key files (.ppk), versions 2 and 3: unencrypted, or
//! encrypted with AES-256-CBC from the passphrase (SHA-1 for version 2,
//! Argon2 for version 3). The MAC over the file's fields both checks it and
//! tells a wrong passphrase.
const std = @import("std");
const crypto = std.crypto;
const wire = @import("wire.zig");
const userkey = @import("userkey.zig");
const der = @import("userkey_der.zig");
const Key = userkey.Key;
const Error = userkey.Error;
const Ed25519 = crypto.sign.Ed25519;
const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = crypto.sign.ecdsa.EcdsaP384Sha384;
const Aes256 = crypto.core.aes.Aes256;
const Sha1 = crypto.hash.Sha1;
const HmacSha1 = crypto.auth.hmac.HmacSha1;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;

pub const magic = "PuTTY-User-Key-File-";

/// The file's "Name: value" fields, and its two base64 blocks.
const Fields = struct {
    version: u8 = 0,
    algorithm: []const u8 = "",
    encryption: []const u8 = "",
    comment: []const u8 = "",
    kdf: []const u8 = "",
    memory: u32 = 0,
    passes: u32 = 0,
    parallelism: u24 = 0,
    salt: []const u8 = "",
    public_b64: std.ArrayList(u8) = .empty,
    private_b64: std.ArrayList(u8) = .empty,
    mac: []const u8 = "",
};

fn fields(gpa: std.mem.Allocator, text: []const u8, f: *Fields) Error!void {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r ");
        const colon = std.mem.indexOf(u8, line, ": ") orelse continue;
        const name = line[0..colon];
        const value = line[colon + 2 ..];
        if (std.mem.startsWith(u8, name, magic)) {
            f.version = std.fmt.parseInt(u8, name[magic.len..], 10) catch return error.UnsupportedKeyFormat;
            f.algorithm = value;
        } else if (std.mem.eql(u8, name, "Encryption")) {
            f.encryption = value;
        } else if (std.mem.eql(u8, name, "Comment")) {
            f.comment = value;
        } else if (std.mem.eql(u8, name, "Key-Derivation")) {
            f.kdf = value;
        } else if (std.mem.eql(u8, name, "Argon2-Memory")) {
            f.memory = std.fmt.parseInt(u32, value, 10) catch return error.BadKey;
        } else if (std.mem.eql(u8, name, "Argon2-Passes")) {
            f.passes = std.fmt.parseInt(u32, value, 10) catch return error.BadKey;
        } else if (std.mem.eql(u8, name, "Argon2-Parallelism")) {
            f.parallelism = std.fmt.parseInt(u24, value, 10) catch return error.BadKey;
        } else if (std.mem.eql(u8, name, "Argon2-Salt")) {
            f.salt = value;
        } else if (std.mem.eql(u8, name, "Private-MAC")) {
            f.mac = value;
        } else if (std.mem.eql(u8, name, "Public-Lines") or std.mem.eql(u8, name, "Private-Lines")) {
            const n = std.fmt.parseInt(usize, value, 10) catch return error.BadKey;
            const out = if (name[1] == 'u') &f.public_b64 else &f.private_b64;
            for (0..n) |_| {
                const l = lines.next() orelse return error.BadKey;
                try out.appendSlice(gpa, std.mem.trim(u8, l, "\r "));
            }
        }
    }
    if (f.version != 2 and f.version != 3) return error.UnsupportedKeyFormat;
}

fn decode(gpa: std.mem.Allocator, b64: []const u8) Error![]u8 {
    const dec = std.base64.standard.Decoder;
    const n = dec.calcSizeForSlice(b64) catch return error.BadKey;
    const out = try gpa.alloc(u8, n);
    errdefer gpa.free(out);
    dec.decode(out, b64) catch return error.BadKey;
    return out;
}

/// Reads a .ppk file's contents.
pub fn parse(gpa: std.mem.Allocator, text: []const u8, passphrase: []const u8) Error!Key {
    var f: Fields = .{};
    defer f.public_b64.deinit(gpa);
    defer f.private_b64.deinit(gpa);
    try fields(gpa, text, &f);
    const encrypted = !std.mem.eql(u8, f.encryption, "none");
    if (encrypted and !std.mem.eql(u8, f.encryption, "aes256-cbc")) return error.UnsupportedKeyFormat;
    if (encrypted and passphrase.len == 0) return error.KeyEncrypted;

    const public = try decode(gpa, f.public_b64.items);
    defer gpa.free(public);
    const private = try decode(gpa, f.private_b64.items);
    defer {
        crypto.secureZero(u8, private);
        gpa.free(private);
    }

    // What the passphrase gives: the cipher's key and IV, and the MAC's key.
    var keys: [80]u8 = @splat(0);
    defer crypto.secureZero(u8, &keys);
    var mac_key: []const u8 = "";
    if (f.version == 2) {
        if (encrypted) {
            for (0..2) |i| {
                var h = Sha1.init(.{});
                h.update(&.{ 0, 0, 0, @intCast(i) });
                h.update(passphrase);
                h.final(keys[i * 20 ..][0..20]);
            }
            @memset(keys[32..48], 0); // the IV
        }
        var h = Sha1.init(.{});
        h.update("putty-private-key-file-mac-key");
        if (encrypted) h.update(passphrase);
        h.final(keys[48..68]);
        mac_key = keys[48..68];
    } else if (encrypted) {
        const Mode = crypto.pwhash.argon2.Mode;
        const mode: Mode = if (std.mem.eql(u8, f.kdf, "Argon2id")) .argon2id else if (std.mem.eql(u8, f.kdf, "Argon2i")) .argon2i else if (std.mem.eql(u8, f.kdf, "Argon2d")) .argon2d else return error.UnsupportedKeyFormat;
        var salt: [64]u8 = undefined;
        if (f.salt.len % 2 != 0 or f.salt.len / 2 > salt.len) return error.BadKey;
        const s = std.fmt.hexToBytes(&salt, f.salt) catch return error.BadKey;
        if (f.memory == 0 or f.memory > 1 << 20 or f.passes == 0 or f.passes > 1000 or f.parallelism == 0) return error.BadKey;
        crypto.pwhash.argon2.kdf(gpa, &keys, passphrase, s, .{ .t = f.passes, .m = f.memory, .p = f.parallelism }, mode, std.Io.Threaded.global_single_threaded.io()) catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.BadKey,
        };
        mac_key = keys[48..80];
    }

    if (encrypted) {
        if (private.len % 16 != 0) return error.BadKey;
        const aes = Aes256.initDec(keys[0..32].*);
        var iv: [16]u8 = keys[32..48].*;
        var i: usize = 0;
        while (i < private.len) : (i += 16) {
            const block: [16]u8 = private[i..][0..16].*;
            var out: [16]u8 = undefined;
            aes.decrypt(&out, &block);
            for (&out, iv) |*o, v| o.* ^= v;
            @memcpy(private[i..][0..16], &out);
            iv = block;
        }
    }

    // The MAC covers the fields and the plain private part.
    var mw = wire.Writer.init(gpa);
    defer {
        crypto.secureZero(u8, mw.list.items);
        mw.deinit();
    }
    try mw.string(f.algorithm);
    try mw.string(f.encryption);
    try mw.string(f.comment);
    try mw.string(public);
    try mw.string(private);
    var want: [32]u8 = undefined;
    if (f.mac.len % 2 != 0 or f.mac.len / 2 > want.len) return error.BadKey;
    const expected = std.fmt.hexToBytes(&want, f.mac) catch return error.BadKey;
    var got: [32]u8 = undefined;
    const got_len: usize = if (f.version == 2) 20 else 32;
    if (f.version == 2) HmacSha1.create(got[0..20], mw.bytes(), mac_key) else HmacSha256.create(&got, mw.bytes(), mac_key);
    if (expected.len != got_len or !crypto.timing_safe.eql([32]u8, padded(got[0..got_len]), padded(expected))) {
        return if (encrypted) error.WrongPassphrase else error.BadKey;
    }

    var key = try keyOf(f.algorithm, public, private, f.comment);
    if (!std.mem.eql(u8, key.publicBlob(), public)) {
        key.wipe();
        return error.BadKey;
    }
    return key;
}

fn padded(b: []const u8) [32]u8 {
    var out: [32]u8 = @splat(0);
    @memcpy(out[0..b.len], b);
    return out;
}

fn keyOf(algorithm: []const u8, public: []const u8, private: []const u8, comment: []const u8) Error!Key {
    var pubr: wire.Reader = .{ .buf = public };
    var priv: wire.Reader = .{ .buf = private };
    _ = pubr.string() catch return error.BadKey;
    if (std.mem.eql(u8, algorithm, "ssh-ed25519")) {
        // The 32-byte seed, as a little-endian number: high zero bytes may
        // be left off.
        const le = priv.string() catch return error.BadKey;
        if (le.len > 32) return error.BadKey;
        var seed: [32]u8 = @splat(0);
        defer crypto.secureZero(u8, &seed);
        @memcpy(seed[0..le.len], le);
        const kp = Ed25519.KeyPair.generateDeterministic(seed) catch return error.BadKey;
        return userkey.finish(.{ .kind = .{ .ed25519 = kp } }, comment);
    }
    if (std.mem.eql(u8, algorithm, "ecdsa-sha2-nistp256")) {
        return userkey.finish(.{ .kind = .{ .p256 = try ecdsa(EcdsaP256, &priv) } }, comment);
    }
    if (std.mem.eql(u8, algorithm, "ecdsa-sha2-nistp384")) {
        return userkey.finish(.{ .kind = .{ .p384 = try ecdsa(EcdsaP384, &priv) } }, comment);
    }
    if (std.mem.eql(u8, algorithm, "ssh-rsa")) {
        var parts: der.RsaParts = undefined;
        parts.e = pubr.string() catch return error.BadKey;
        parts.n = pubr.string() catch return error.BadKey;
        parts.d = priv.string() catch return error.BadKey;
        return userkey.rsaKey(parts, comment);
    }
    return error.UnsupportedKeyType;
}

fn ecdsa(comptime Scheme: type, priv: *wire.Reader) Error!Scheme.KeyPair {
    const d = priv.string() catch return error.BadKey;
    const n = Scheme.SecretKey.encoded_length;
    var v = d;
    while (v.len > 0 and v[0] == 0) v = v[1..];
    if (v.len > n) return error.BadKey;
    var bytes: [n]u8 = @splat(0);
    defer crypto.secureZero(u8, &bytes);
    @memcpy(bytes[n - v.len ..], v);
    const sk = Scheme.SecretKey.fromBytes(bytes) catch return error.BadKey;
    return Scheme.KeyPair.fromSecretKey(sk) catch return error.BadKey;
}
