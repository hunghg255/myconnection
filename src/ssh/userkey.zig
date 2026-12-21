//! A user's private key, for public key authentication (RFC 4252 section 7):
//! read from OpenSSH's file format (`ssh-keygen`'s, encrypted with a
//! passphrase or not), from a PEM RSA key (`BEGIN RSA PRIVATE KEY`, as
//! cloud providers hand out) or from PuTTY's .ppk, and signing with it.
//!
//! Ed25519, ECDSA P-256 and P-384, and RSA from 2048 to 4096 bits, signing
//! with SHA-2 (`rsa-sha2-512`, `rsa-sha2-256`): SHA-1's `ssh-rsa` is not
//! offered.
const std = @import("std");
const crypto = std.crypto;
const wire = @import("wire.zig");
const der = @import("userkey_der.zig");
const ppk = @import("userkey_ppk.zig");
const Ed25519 = crypto.sign.Ed25519;
const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = crypto.sign.ecdsa.EcdsaP384Sha384;
const Sha256 = crypto.hash.sha2.Sha256;
const Sha512 = crypto.hash.sha2.Sha512;
const Aes256 = crypto.core.aes.Aes256;

pub const Error = error{
    /// It needs a passphrase, and none was given.
    KeyEncrypted,
    WrongPassphrase,
    /// Not a private key this reads: a public key, an encrypted PEM key.
    UnsupportedKeyFormat,
    UnsupportedKeyType,
    BadKey,
    OutOfMemory,
};

/// A key the connection can log in with: its public half, and a way to sign
/// with it. From a file (`Key.identity`) or an agent (`agent.zig`).
pub const Identity = struct {
    blob: []const u8,
    /// Preferred first.
    algorithms: []const []const u8,
    ctx: *const anyopaque,
    /// The signature blob (`string algorithm, string signature`), in `gpa`.
    sign_fn: *const fn (ctx: *const anyopaque, gpa: std.mem.Allocator, algorithm: []const u8, data: []const u8) anyerror![]u8,

    pub fn sign(id: Identity, gpa: std.mem.Allocator, algorithm: []const u8, data: []const u8) ![]u8 {
        return id.sign_fn(id.ctx, gpa, algorithm, data);
    }
};

pub const Rsa = struct {
    /// Big-endian, without leading zeros; `n` and `d` in a fixed 512 bytes.
    n: [512]u8 = @splat(0),
    n_len: usize = 0,
    e: [8]u8 = @splat(0),
    e_len: usize = 0,
    d: [512]u8 = @splat(0),
    d_len: usize = 0,
};

pub const Key = struct {
    kind: union(enum) {
        ed25519: Ed25519.KeyPair,
        p256: EcdsaP256.KeyPair,
        p384: EcdsaP384.KeyPair,
        rsa: Rsa,
    },
    /// The public key as SSH writes it (the "key blob").
    public: [1024]u8 = undefined,
    public_len: usize = 0,
    comment: [128]u8 = undefined,
    comment_len: usize = 0,

    pub fn publicBlob(k: *const Key) []const u8 {
        return k.public[0..k.public_len];
    }

    pub fn identity(k: *const Key) Identity {
        return .{ .blob = k.publicBlob(), .algorithms = k.algorithms(), .ctx = k, .sign_fn = signThunk };
    }

    fn signThunk(ctx: *const anyopaque, gpa: std.mem.Allocator, algorithm: []const u8, data: []const u8) anyerror![]u8 {
        const k: *const Key = @ptrCast(@alignCast(ctx));
        return k.sign(gpa, algorithm, data);
    }

    pub fn commentText(k: *const Key) []const u8 {
        return k.comment[0..k.comment_len];
    }

    fn writePublic(k: *Key) Error!void {
        return writePublicInto(k);
    }

    /// Forgets the secret.
    pub fn wipe(k: *Key) void {
        crypto.secureZero(u8, std.mem.asBytes(&k.kind));
    }

    /// The signature algorithms to offer for it, preferred first.
    pub fn algorithms(k: *const Key) []const []const u8 {
        return switch (k.kind) {
            .ed25519 => &.{"ssh-ed25519"},
            .p256 => &.{"ecdsa-sha2-nistp256"},
            .p384 => &.{"ecdsa-sha2-nistp384"},
            .rsa => &.{ "rsa-sha2-512", "rsa-sha2-256" },
        };
    }

    /// Signs `data` with `algorithm`, one of `algorithms()`: the signature
    /// blob (`string algorithm, string signature`), in `gpa`.
    pub fn sign(k: *const Key, gpa: std.mem.Allocator, algorithm: []const u8, data: []const u8) ![]u8 {
        var w = wire.Writer.init(gpa);
        errdefer w.deinit();
        try w.string(algorithm);
        switch (k.kind) {
            .ed25519 => |kp| {
                const sig = kp.sign(data, null) catch return error.BadKey;
                try w.string(&sig.toBytes());
            },
            .p256 => |kp| try ecdsaSig(EcdsaP256, kp, data, &w, gpa),
            .p384 => |kp| try ecdsaSig(EcdsaP384, kp, data, &w, gpa),
            .rsa => |*r| {
                var out: [512]u8 = undefined;
                const sig = if (std.mem.eql(u8, algorithm, "rsa-sha2-256"))
                    try rsaSign(Sha256, r, data, &out)
                else
                    try rsaSign(Sha512, r, data, &out);
                try w.string(sig);
            },
        }
        return w.list.toOwnedSlice(gpa);
    }
};

fn ecdsaSig(comptime Scheme: type, kp: Scheme.KeyPair, data: []const u8, w: *wire.Writer, gpa: std.mem.Allocator) !void {
    const sig = kp.sign(data, null) catch return error.BadKey;
    const n = Scheme.Curve.scalar.encoded_length;
    const bytes = sig.toBytes();
    var inner = wire.Writer.init(gpa);
    defer inner.deinit();
    try inner.mpint(bytes[0..n]);
    try inner.mpint(bytes[n..]);
    try w.string(inner.bytes());
}

/// RSASSA-PKCS1-v1_5 (RFC 8017 section 8.2): the padded digest to the power
/// of d, modulo n.
fn rsaSign(comptime Hash: type, r: *const Rsa, data: []const u8, out: *[512]u8) ![]const u8 {
    const prefix: []const u8 = if (Hash == Sha256)
        &.{ 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 }
    else
        &.{ 0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40 };
    const k = r.n_len;
    if (k < prefix.len + Hash.digest_length + 11) return error.BadKey;
    var em: [512]u8 = undefined;
    em[0] = 0;
    em[1] = 1;
    const t_len = prefix.len + Hash.digest_length;
    @memset(em[2 .. k - t_len - 1], 0xff);
    em[k - t_len - 1] = 0;
    @memcpy(em[k - t_len ..][0..prefix.len], prefix);
    Hash.hash(data, em[k - Hash.digest_length ..][0..Hash.digest_length], .{});

    const M = crypto.ff.Modulus(4096);
    const m = M.fromBytes(r.n[0..k], .big) catch return error.BadKey;
    const x = M.Fe.fromBytes(m, em[0..k], .big) catch return error.BadKey;
    const s = m.powWithEncodedExponent(x, r.d[0..r.d_len], .big) catch return error.BadKey;
    s.toBytes(out[0..k], .big) catch return error.BadKey;
    return out[0..k];
}

const openssh_begin = "-----BEGIN OPENSSH PRIVATE KEY-----";
const openssh_end = "-----END OPENSSH PRIVATE KEY-----";
const magic = "openssh-key-v1\x00";

/// The base64 between `begin` and `end` lines, decoded in `gpa`.
fn unarmor(gpa: std.mem.Allocator, text: []const u8, begin: []const u8, end: []const u8) ![]u8 {
    const start = (std.mem.indexOf(u8, text, begin) orelse return error.UnsupportedKeyFormat) + begin.len;
    const stop = std.mem.indexOfPos(u8, text, start, end) orelse return error.BadKey;
    const body = text[start..stop];
    // A header (`Proc-Type: 4,ENCRYPTED`) means an encrypted PEM key.
    if (std.mem.indexOfScalar(u8, body, ':') != null) return error.UnsupportedKeyFormat;
    var clean = try gpa.alloc(u8, body.len);
    defer gpa.free(clean);
    var n: usize = 0;
    for (body) |ch| if (!std.ascii.isWhitespace(ch)) {
        clean[n] = ch;
        n += 1;
    };
    const dec = std.base64.standard.Decoder;
    const size = dec.calcSizeForSlice(clean[0..n]) catch return error.BadKey;
    const out = try gpa.alloc(u8, size);
    errdefer gpa.free(out);
    dec.decode(out, clean[0..n]) catch return error.BadKey;
    return out;
}

/// Reads the key in `text`, a key file's contents. `passphrase` is needed
/// when the file is encrypted.
pub fn parse(gpa: std.mem.Allocator, text: []const u8, passphrase: []const u8) Error!Key {
    if (std.mem.startsWith(u8, std.mem.trimStart(u8, text, "\xef\xbb\xbf \r\n"), ppk.magic)) return ppk.parse(gpa, text, passphrase);
    if (std.mem.indexOf(u8, text, "-----BEGIN RSA PRIVATE KEY-----") != null) {
        const bytes = unarmor(gpa, text, "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----") catch |e| return e;
        defer {
            crypto.secureZero(u8, bytes);
            gpa.free(bytes);
        }
        return rsaKey(der.pkcs1(bytes) catch return error.BadKey, "");
    }
    if (std.mem.indexOf(u8, text, "-----BEGIN PRIVATE KEY-----") != null) {
        const bytes = unarmor(gpa, text, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----") catch |e| return e;
        defer {
            crypto.secureZero(u8, bytes);
            gpa.free(bytes);
        }
        return rsaKey(der.pkcs8Rsa(bytes) catch return error.UnsupportedKeyType, "");
    }
    const bytes = unarmor(gpa, text, openssh_begin, openssh_end) catch |e| return e;
    defer {
        crypto.secureZero(u8, bytes);
        gpa.free(bytes);
    }
    if (!std.mem.startsWith(u8, bytes, magic)) return error.BadKey;
    var r: wire.Reader = .{ .buf = bytes[magic.len..] };
    const cipher = r.string() catch return error.BadKey;
    const kdf = r.string() catch return error.BadKey;
    const kdf_options = r.string() catch return error.BadKey;
    const count = r.int(u32) catch return error.BadKey;
    if (count != 1) return error.UnsupportedKeyFormat;
    _ = r.string() catch return error.BadKey; // the public key, again inside
    const sealed = r.string() catch return error.BadKey;

    const plain = try gpa.dupe(u8, sealed);
    defer {
        crypto.secureZero(u8, plain);
        gpa.free(plain);
    }
    if (!std.mem.eql(u8, cipher, "none")) {
        if (!std.mem.eql(u8, cipher, "aes256-ctr") or !std.mem.eql(u8, kdf, "bcrypt")) return error.UnsupportedKeyFormat;
        if (passphrase.len == 0) return error.KeyEncrypted;
        var o: wire.Reader = .{ .buf = kdf_options };
        const salt = o.string() catch return error.BadKey;
        const rounds = o.int(u32) catch return error.BadKey;
        var km: [48]u8 = undefined;
        defer crypto.secureZero(u8, &km);
        crypto.pwhash.bcrypt.opensshKdf(passphrase, salt, &km, rounds) catch return error.BadKey;
        if (plain.len % 16 != 0) return error.BadKey;
        const aes = Aes256.initEnc(km[0..32].*);
        crypto.core.modes.ctr(@TypeOf(aes), aes, plain, sealed, km[32..48].*, .big);
    }

    var p: wire.Reader = .{ .buf = plain };
    const check1 = p.int(u32) catch return error.BadKey;
    const check2 = p.int(u32) catch return error.BadKey;
    if (check1 != check2) return if (std.mem.eql(u8, cipher, "none")) error.BadKey else error.WrongPassphrase;
    const kind = p.string() catch return error.BadKey;
    var key: Key = undefined;
    if (std.mem.eql(u8, kind, "ssh-ed25519")) {
        _ = p.string() catch return error.BadKey;
        const sk = p.string() catch return error.BadKey;
        if (sk.len != 64) return error.BadKey;
        const secret = Ed25519.SecretKey.fromBytes(sk[0..64].*) catch return error.BadKey;
        key = .{ .kind = .{ .ed25519 = Ed25519.KeyPair.fromSecretKey(secret) catch return error.BadKey } };
    } else if (std.mem.eql(u8, kind, "ecdsa-sha2-nistp256")) {
        key = .{ .kind = .{ .p256 = try ecdsaKey(EcdsaP256, &p) } };
    } else if (std.mem.eql(u8, kind, "ecdsa-sha2-nistp384")) {
        key = .{ .kind = .{ .p384 = try ecdsaKey(EcdsaP384, &p) } };
    } else if (std.mem.eql(u8, kind, "ssh-rsa")) {
        var parts: der.RsaParts = undefined;
        parts.n = p.string() catch return error.BadKey;
        parts.e = p.string() catch return error.BadKey;
        parts.d = p.string() catch return error.BadKey;
        _ = p.string() catch return error.BadKey; // iqmp
        _ = p.string() catch return error.BadKey; // p
        _ = p.string() catch return error.BadKey; // q
        const comment = p.string() catch "";
        return rsaKey(parts, comment);
    } else return error.UnsupportedKeyType;
    const comment = p.string() catch "";
    key.comment_len = copy(&key.comment, comment);
    try key.writePublic();
    return key;
}

fn ecdsaKey(comptime Scheme: type, p: *wire.Reader) Error!Scheme.KeyPair {
    _ = p.string() catch return error.BadKey; // the curve
    _ = p.string() catch return error.BadKey; // Q
    const d = p.string() catch return error.BadKey;
    const n = Scheme.SecretKey.encoded_length;
    var v = d;
    while (v.len > 0 and v[0] == 0) v = v[1..];
    if (v.len > n) return error.BadKey;
    var bytes: [n]u8 = @splat(0);
    @memcpy(bytes[n - v.len ..], v);
    defer crypto.secureZero(u8, &bytes);
    const sk = Scheme.SecretKey.fromBytes(bytes) catch return error.BadKey;
    return Scheme.KeyPair.fromSecretKey(sk) catch return error.BadKey;
}

fn trimZeros(v: []const u8) []const u8 {
    var x = v;
    while (x.len > 0 and x[0] == 0) x = x[1..];
    return x;
}

/// `key` with its comment and public blob filled in.
pub fn finish(key_in: Key, comment: []const u8) Error!Key {
    var key = key_in;
    key.comment_len = copy(&key.comment, comment);
    try key.writePublic();
    return key;
}

pub fn rsaKey(parts: der.RsaParts, comment: []const u8) Error!Key {
    const n = trimZeros(parts.n);
    const e = trimZeros(parts.e);
    const d = trimZeros(parts.d);
    if (n.len < 256) return error.UnsupportedKeyType; // below 2048 bits
    if (n.len > 512 or e.len > 8 or d.len > 512 or d.len == 0) return error.UnsupportedKeyType;
    var r: Rsa = .{};
    @memcpy(r.n[0..n.len], n);
    r.n_len = n.len;
    @memcpy(r.e[0..e.len], e);
    r.e_len = e.len;
    @memcpy(r.d[0..d.len], d);
    r.d_len = d.len;
    var key: Key = .{ .kind = .{ .rsa = r } };
    key.comment_len = copy(&key.comment, comment);
    try key.writePublic();
    return key;
}

fn copy(buf: []u8, s: []const u8) usize {
    const n = @min(buf.len, s.len);
    @memcpy(buf[0..n], s[0..n]);
    return n;
}

fn writePublicBlob(k: *Key, out: *wire.Writer) !void {
    switch (k.kind) {
        .ed25519 => |kp| {
            try out.string("ssh-ed25519");
            try out.string(&kp.public_key.toBytes());
        },
        .p256 => |kp| {
            try out.string("ecdsa-sha2-nistp256");
            try out.string("nistp256");
            try out.string(&kp.public_key.toUncompressedSec1());
        },
        .p384 => |kp| {
            try out.string("ecdsa-sha2-nistp384");
            try out.string("nistp384");
            try out.string(&kp.public_key.toUncompressedSec1());
        },
        .rsa => |*r| {
            try out.string("ssh-rsa");
            try out.mpint(r.e[0..r.e_len]);
            try out.mpint(r.n[0..r.n_len]);
        },
    }
}

fn writePublicInto(k: *Key) Error!void {
    var buf: [2048]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&buf);
    var w = wire.Writer.init(fba.allocator());
    writePublicBlob(k, &w) catch return error.BadKey;
    const b = w.bytes();
    if (b.len > k.public.len) return error.BadKey;
    @memcpy(k.public[0..b.len], b);
    k.public_len = b.len;
}

test {
    _ = @import("userkey_test.zig");
}
