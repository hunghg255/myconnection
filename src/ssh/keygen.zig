//! A new Ed25519 key in OpenSSH's file format, as `ssh-keygen -t ed25519`
//! writes it: with a passphrase, encrypted with aes256-ctr under bcrypt_pbkdf
//! (16 rounds, OpenSSH's default).
const std = @import("std");
const crypto = std.crypto;
const wire = @import("wire.zig");
const userkey = @import("userkey.zig");
const Ed25519 = crypto.sign.Ed25519;
const Aes256 = crypto.core.aes.Aes256;

pub const rounds = 16;

pub const Generated = struct {
    /// The private key file's text.
    private: []u8,
    /// The `.pub` file's line, and what `authorized_keys` takes.
    public: []u8,

    pub fn deinit(g: *Generated, gpa: std.mem.Allocator) void {
        crypto.secureZero(u8, g.private);
        gpa.free(g.private);
        gpa.free(g.public);
    }
};

/// A comment fit for a key line: no spaces, quotes or line breaks.
pub fn cleanComment(buf: []u8, comment: []const u8) []const u8 {
    var n: usize = 0;
    for (comment) |ch| {
        if (n == buf.len) break;
        if (std.ascii.isAlphanumeric(ch) or ch == '@' or ch == '.' or ch == '_' or ch == '-') {
            buf[n] = ch;
            n += 1;
        }
    }
    return buf[0..n];
}

/// `type base64 comment`, for a key blob.
pub fn publicLine(gpa: std.mem.Allocator, blob: []const u8, comment: []const u8) ![]u8 {
    var r: wire.Reader = .{ .buf = blob };
    const kind = r.string() catch return error.BadKey;
    const enc = std.base64.standard.Encoder;
    var cbuf: [128]u8 = undefined;
    const c = cleanComment(&cbuf, comment);
    const b64 = try gpa.alloc(u8, enc.calcSize(blob.len));
    defer gpa.free(b64);
    _ = enc.encode(b64, blob);
    if (c.len == 0) return std.fmt.allocPrint(gpa, "{s} {s}", .{ kind, b64 });
    return std.fmt.allocPrint(gpa, "{s} {s} {s}", .{ kind, b64, c });
}

pub fn generate(gpa: std.mem.Allocator, io: std.Io, comment: []const u8, passphrase: []const u8) !Generated {
    var seed: [Ed25519.KeyPair.seed_length]u8 = undefined;
    defer crypto.secureZero(u8, &seed);
    io.random(&seed);
    const kp = Ed25519.KeyPair.generateDeterministic(seed) catch return error.BadKey;
    var check: [4]u8 = undefined;
    io.random(&check);
    var salt: [16]u8 = undefined;
    io.random(&salt);
    return encode(gpa, kp, comment, passphrase, check, salt);
}

/// The file for `kp`; `check` and `salt` are random in `generate`.
fn encode(gpa: std.mem.Allocator, kp: Ed25519.KeyPair, comment: []const u8, passphrase: []const u8, check: [4]u8, salt: [16]u8) !Generated {
    var cbuf: [128]u8 = undefined;
    const c = cleanComment(&cbuf, comment);
    const pk = kp.public_key.toBytes();

    var blob = wire.Writer.init(gpa);
    defer blob.deinit();
    try blob.string("ssh-ed25519");
    try blob.string(&pk);

    const encrypted = passphrase.len > 0;
    const block: usize = if (encrypted) 16 else 8;
    var sec = wire.Writer.init(gpa);
    defer {
        crypto.secureZero(u8, sec.list.items);
        sec.deinit();
    }
    try sec.raw(&check);
    try sec.raw(&check);
    try sec.string("ssh-ed25519");
    try sec.string(&pk);
    const sk = kp.secret_key.toBytes();
    try sec.string(&sk);
    try sec.string(c);
    var pad: u8 = 1;
    while (sec.bytes().len % block != 0) : (pad += 1) try sec.byte(pad);

    if (encrypted) {
        var km: [48]u8 = undefined;
        defer crypto.secureZero(u8, &km);
        crypto.pwhash.bcrypt.opensshKdf(passphrase, &salt, &km, rounds) catch return error.BadKey;
        const aes = Aes256.initEnc(km[0..32].*);
        const plain = try gpa.dupe(u8, sec.bytes());
        defer {
            crypto.secureZero(u8, plain);
            gpa.free(plain);
        }
        crypto.core.modes.ctr(@TypeOf(aes), aes, sec.list.items, plain, km[32..48].*, .big);
    }

    var file = wire.Writer.init(gpa);
    defer {
        crypto.secureZero(u8, file.list.items);
        file.deinit();
    }
    try file.raw("openssh-key-v1\x00");
    if (encrypted) {
        try file.string("aes256-ctr");
        try file.string("bcrypt");
        var opts = wire.Writer.init(gpa);
        defer opts.deinit();
        try opts.string(&salt);
        try opts.int(u32, rounds);
        try file.string(opts.bytes());
    } else {
        try file.string("none");
        try file.string("none");
        try file.string("");
    }
    try file.int(u32, 1);
    try file.string(blob.bytes());
    try file.string(sec.bytes());

    // Base64 in lines of 70, as ssh-keygen writes them.
    const enc = std.base64.standard.Encoder;
    const b64 = try gpa.alloc(u8, enc.calcSize(file.bytes().len));
    defer {
        crypto.secureZero(u8, b64);
        gpa.free(b64);
    }
    _ = enc.encode(b64, file.bytes());
    var text: std.ArrayList(u8) = .empty;
    errdefer {
        crypto.secureZero(u8, text.items);
        text.deinit(gpa);
    }
    try text.appendSlice(gpa, "-----BEGIN OPENSSH PRIVATE KEY-----\n");
    var i: usize = 0;
    while (i < b64.len) : (i += 70) {
        try text.appendSlice(gpa, b64[i..@min(b64.len, i + 70)]);
        try text.append(gpa, '\n');
    }
    try text.appendSlice(gpa, "-----END OPENSSH PRIVATE KEY-----\n");
    const public = try publicLine(gpa, blob.bytes(), c);
    errdefer gpa.free(public);
    return .{ .private = try text.toOwnedSlice(gpa), .public = public };
}

test "a new key reads back, with and without a passphrase, and signs" {
    const gpa = std.testing.allocator;
    const hostkey = @import("hostkey.zig");
    for ([_][]const u8{ "", "correct horse" }) |pass| {
        var g = try generate(gpa, std.testing.io, "me@my laptop", pass);
        defer g.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, g.public, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));
        try std.testing.expect(std.mem.endsWith(u8, g.public, " me@mylaptop"));
        if (pass.len > 0) try std.testing.expectError(error.KeyEncrypted, userkey.parse(gpa, g.private, ""));
        var k = try userkey.parse(gpa, g.private, pass);
        defer k.wipe();
        try std.testing.expectEqualStrings("me@mylaptop", k.commentText());
        const line = try publicLine(gpa, k.publicBlob(), k.commentText());
        defer gpa.free(line);
        try std.testing.expectEqualStrings(g.public, line);
        const sig = try k.sign(gpa, "ssh-ed25519", "data");
        defer gpa.free(sig);
        try hostkey.verify("ssh-ed25519", k.publicBlob(), sig, "data");
    }
}
