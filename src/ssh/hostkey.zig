//! Server host keys: checking a key exchange's signature, and the
//! fingerprint the user compares (`SHA256:...`, as OpenSSH prints it).
const std = @import("std");
const crypto = std.crypto;
const wire = @import("wire.zig");
const Ed25519 = crypto.sign.Ed25519;
const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = crypto.sign.ecdsa.EcdsaP384Sha384;
const rsa = crypto.Certificate.rsa;
const Sha256 = crypto.hash.sha2.Sha256;
const Sha512 = crypto.hash.sha2.Sha512;

/// Preferred first. SHA-1's `ssh-rsa` is left out on purpose.
pub const names = [_][]const u8{
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "rsa-sha2-512",
    "rsa-sha2-256",
};

pub const Error = error{ BadHostKey, BadSignature, UnsupportedHostKey };

/// Checks `sig_blob` over `msg` with `key_blob`, for the negotiated `algo`.
pub fn verify(algo: []const u8, key_blob: []const u8, sig_blob: []const u8, msg: []const u8) Error!void {
    var key: wire.Reader = .{ .buf = key_blob };
    var sig: wire.Reader = .{ .buf = sig_blob };
    const key_type = key.string() catch return error.BadHostKey;
    const sig_type = sig.string() catch return error.BadSignature;
    const sig_data = sig.string() catch return error.BadSignature;
    // The signature must be of the algorithm negotiated: a server can't pick
    // a weaker one after the fact.
    if (!std.mem.eql(u8, sig_type, algo)) return error.BadSignature;

    if (std.mem.eql(u8, algo, "ssh-ed25519")) {
        if (!std.mem.eql(u8, key_type, algo)) return error.BadHostKey;
        const q = key.string() catch return error.BadHostKey;
        if (q.len != 32 or sig_data.len != 64) return error.BadSignature;
        const pk = Ed25519.PublicKey.fromBytes(q[0..32].*) catch return error.BadHostKey;
        Ed25519.Signature.fromBytes(sig_data[0..64].*).verify(msg, pk) catch return error.BadSignature;
    } else if (std.mem.eql(u8, algo, "ecdsa-sha2-nistp256")) {
        return verifyEcdsa(EcdsaP256, algo, key_type, &key, sig_data, msg);
    } else if (std.mem.eql(u8, algo, "ecdsa-sha2-nistp384")) {
        return verifyEcdsa(EcdsaP384, algo, key_type, &key, sig_data, msg);
    } else if (std.mem.eql(u8, algo, "rsa-sha2-256")) {
        return verifyRsa(Sha256, key_type, &key, sig_data, msg);
    } else if (std.mem.eql(u8, algo, "rsa-sha2-512")) {
        return verifyRsa(Sha512, key_type, &key, sig_data, msg);
    } else return error.UnsupportedHostKey;
}

fn verifyEcdsa(comptime Scheme: type, algo: []const u8, key_type: []const u8, key: *wire.Reader, sig_data: []const u8, msg: []const u8) Error!void {
    if (!std.mem.eql(u8, key_type, algo)) return error.BadHostKey;
    _ = key.string() catch return error.BadHostKey; // the curve's name
    const q = key.string() catch return error.BadHostKey;
    const pk = Scheme.PublicKey.fromSec1(q) catch return error.BadHostKey;
    var s: wire.Reader = .{ .buf = sig_data };
    const r_raw = s.string() catch return error.BadSignature;
    const s_raw = s.string() catch return error.BadSignature;
    const n = Scheme.Curve.scalar.encoded_length;
    var bytes: [2 * n]u8 = undefined;
    fixed(bytes[0..n], r_raw) catch return error.BadSignature;
    fixed(bytes[n..], s_raw) catch return error.BadSignature;
    Scheme.Signature.fromBytes(bytes).verify(msg, pk) catch return error.BadSignature;
}

/// An mpint's bytes at a fixed width, big-endian.
fn fixed(out: []u8, mp: []const u8) error{TooLong}!void {
    var v = mp;
    while (v.len > 0 and v[0] == 0) v = v[1..];
    if (v.len > out.len) return error.TooLong;
    @memset(out, 0);
    @memcpy(out[out.len - v.len ..], v);
}

fn verifyRsa(comptime Hash: type, key_type: []const u8, key: *wire.Reader, sig_data: []const u8, msg: []const u8) Error!void {
    if (!std.mem.eql(u8, key_type, "ssh-rsa")) return error.BadHostKey;
    var e = key.string() catch return error.BadHostKey;
    var n = key.string() catch return error.BadHostKey;
    while (e.len > 0 and e[0] == 0) e = e[1..];
    while (n.len > 0 and n[0] == 0) n = n[1..];
    const pk = rsa.PublicKey.fromBytes(e, n) catch return error.BadHostKey;
    // Below 2048 bits isn't safe any more; std's RSA stops at 4096.
    switch (n.len) {
        inline 256, 384, 512 => |len| {
            var s: [len]u8 = undefined;
            fixed(&s, sig_data) catch return error.BadSignature;
            rsa.PKCS1v1_5Signature.verify(len, &s, msg, pk, Hash) catch return error.BadSignature;
        },
        else => return error.UnsupportedHostKey,
    }
}

/// `SHA256:<base64>`, as `ssh-keygen -lf` prints it. In `out`.
pub fn fingerprint(key_blob: []const u8, out: *[64]u8) []const u8 {
    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(key_blob, &digest, .{});
    const prefix = "SHA256:";
    @memcpy(out[0..prefix.len], prefix);
    const enc = std.base64.standard_no_pad.Encoder;
    const b = enc.encode(out[prefix.len..], &digest);
    return out[0 .. prefix.len + b.len];
}

test "an Ed25519 signature is checked, its algorithm bound" {
    const gpa = std.testing.allocator;
    const kp = Ed25519.KeyPair.generate(std.testing.io);
    var key = wire.Writer.init(gpa);
    defer key.deinit();
    try key.string("ssh-ed25519");
    try key.string(&kp.public_key.toBytes());
    const msg = "the exchange hash";
    const sig_bytes = (try kp.sign(msg, null)).toBytes();
    var sig = wire.Writer.init(gpa);
    defer sig.deinit();
    try sig.string("ssh-ed25519");
    try sig.string(&sig_bytes);

    try verify("ssh-ed25519", key.bytes(), sig.bytes(), msg);
    try std.testing.expectError(error.BadSignature, verify("ssh-ed25519", key.bytes(), sig.bytes(), "another hash"));
    try std.testing.expectError(error.BadSignature, verify("rsa-sha2-256", key.bytes(), sig.bytes(), msg));
    try std.testing.expectError(error.UnsupportedHostKey, verifyUnknown(key.bytes()));
}

fn verifyUnknown(key: []const u8) Error!void {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    w.writeInt(u32, 3, .big) catch unreachable;
    w.writeAll("abc") catch unreachable;
    w.writeInt(u32, 1, .big) catch unreachable;
    w.writeAll("x") catch unreachable;
    return verify("abc", key, w.buffered(), "m");
}

test "the fingerprint is OpenSSH's" {
    const b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    var blob: [51]u8 = undefined;
    try std.base64.standard.Decoder.decode(&blob, b64);
    var out: [64]u8 = undefined;
    const fp = fingerprint(&blob, &out);
    // What `ssh-keygen -lf` prints for this key.
    try std.testing.expectEqualStrings("SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU", fp);
}
