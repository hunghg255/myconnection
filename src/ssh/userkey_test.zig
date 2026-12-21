//! Keys `ssh-keygen` and `openssl` made for these tests and nothing else.
const std = @import("std");
const userkey = @import("userkey.zig");
const hostkey = @import("hostkey.zig");

const Case = struct { file: []const u8, public: []const u8, passphrase: []const u8 = "" };

const cases = [_]Case{
    .{ .file = @embedFile("testkeys/k_ed"), .public = @embedFile("testkeys/k_ed.pub") },
    .{ .file = @embedFile("testkeys/k_ed_enc"), .public = @embedFile("testkeys/k_ed_enc.pub"), .passphrase = "pass phrase" },
    .{ .file = @embedFile("testkeys/k_ec"), .public = @embedFile("testkeys/k_ec.pub") },
    .{ .file = @embedFile("testkeys/k_ec384"), .public = @embedFile("testkeys/k_ec384.pub") },
    .{ .file = @embedFile("testkeys/k_rsa"), .public = @embedFile("testkeys/k_rsa.pub") },
    .{ .file = @embedFile("testkeys/k_rsa_enc"), .public = @embedFile("testkeys/k_rsa_enc.pub"), .passphrase = "pw" },
    .{ .file = @embedFile("testkeys/k_rsa_pem"), .public = @embedFile("testkeys/k_rsa_pem.pub") },
    .{ .file = @embedFile("testkeys/k_rsa_p8"), .public = @embedFile("testkeys/k_rsa_p8.pub") },
    // PuTTYgen's, from the keys above.
    .{ .file = @embedFile("testkeys/k_ed.ppk"), .public = @embedFile("testkeys/k_ed.pub") },
    .{ .file = @embedFile("testkeys/k_ed_v2.ppk"), .public = @embedFile("testkeys/k_ed.pub") },
    .{ .file = @embedFile("testkeys/k_ed_enc.ppk"), .public = @embedFile("testkeys/k_ed.pub"), .passphrase = "pp word" },
    .{ .file = @embedFile("testkeys/k_ec.ppk"), .public = @embedFile("testkeys/k_ec.pub") },
    .{ .file = @embedFile("testkeys/k_ec384_v2.ppk"), .public = @embedFile("testkeys/k_ec384.pub") },
    .{ .file = @embedFile("testkeys/k_rsa.ppk"), .public = @embedFile("testkeys/k_rsa.pub") },
    .{ .file = @embedFile("testkeys/k_rsa_v2.ppk"), .public = @embedFile("testkeys/k_rsa.pub") },
    .{ .file = @embedFile("testkeys/k_rsa_enc_v2.ppk"), .public = @embedFile("testkeys/k_rsa.pub"), .passphrase = "pp word" },
};

/// The key blob of an `authorized_keys` line.
fn blobOf(line: []const u8, buf: []u8) ![]const u8 {
    var it = std.mem.tokenizeAny(u8, line, " \n");
    _ = it.next();
    const b64 = it.next().?;
    const n = try std.base64.standard.Decoder.calcSizeForSlice(b64);
    try std.base64.standard.Decoder.decode(buf[0..n], b64);
    return buf[0..n];
}

test "reads each kind of key, and signs what the server checks" {
    const gpa = std.testing.allocator;
    for (cases) |c| {
        var key = try userkey.parse(gpa, c.file, c.passphrase);
        defer key.wipe();
        var buf: [1024]u8 = undefined;
        try std.testing.expectEqualSlices(u8, try blobOf(c.public, &buf), key.publicBlob());
        for (key.algorithms()) |algo| {
            const sig = try key.sign(gpa, algo, "session data");
            defer gpa.free(sig);
            try hostkey.verify(algo, key.publicBlob(), sig, "session data");
            try std.testing.expectError(error.BadSignature, hostkey.verify(algo, key.publicBlob(), sig, "other data"));
        }
    }
}

test "an encrypted key asks for its passphrase, and refuses a wrong one" {
    const gpa = std.testing.allocator;
    try std.testing.expectError(error.KeyEncrypted, userkey.parse(gpa, cases[1].file, ""));
    try std.testing.expectError(error.WrongPassphrase, userkey.parse(gpa, cases[1].file, "nope"));
    try std.testing.expectError(error.WrongPassphrase, userkey.parse(gpa, cases[5].file, "nope"));
    // .ppk, version 3 (Argon2) and 2.
    try std.testing.expectError(error.KeyEncrypted, userkey.parse(gpa, cases[10].file, ""));
    try std.testing.expectError(error.WrongPassphrase, userkey.parse(gpa, cases[10].file, "nope"));
    try std.testing.expectError(error.WrongPassphrase, userkey.parse(gpa, cases[15].file, "nope"));
}

test "a .ppk changed after PuTTYgen wrote it is refused" {
    const gpa = std.testing.allocator;
    const text = try gpa.dupe(u8, cases[8].file);
    defer gpa.free(text);
    const at = std.mem.indexOf(u8, text, "Comment: ").? + "Comment: ".len;
    text[at] ^= 1;
    try std.testing.expectError(error.BadKey, userkey.parse(gpa, text, ""));
}

test "what is not a private key is refused" {
    const gpa = std.testing.allocator;
    try std.testing.expectError(error.UnsupportedKeyFormat, userkey.parse(gpa, cases[0].public, ""));
    try std.testing.expectError(error.UnsupportedKeyFormat, userkey.parse(gpa, "PuTTY-User-Key-File-1: ssh-rsa\n", ""));
    try std.testing.expectError(error.UnsupportedKeyFormat, userkey.parse(gpa,
        \\-----BEGIN RSA PRIVATE KEY-----
        \\Proc-Type: 4,ENCRYPTED
        \\DEK-Info: AES-128-CBC,00
        \\
        \\AAAA
        \\-----END RSA PRIVATE KEY-----
    , ""));
}
