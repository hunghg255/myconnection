//! One-time codes from a shared secret (TOTP, RFC 6238), as authenticator
//! apps make them: HMAC-SHA1 of the 30-second step, six digits. The secret
//! is the base32 text the server's setup shows (`google-authenticator`,
//! a QR code's `secret=`).
const std = @import("std");
const HmacSha1 = std.crypto.auth.hmac.HmacSha1;

pub const step_seconds = 30;
pub const digits = 6;

/// The secret's bytes from its base32 text, into `out`: spaces, dashes and
/// padding are skipped, letters in either case.
pub fn decodeSecret(text: []const u8, out: []u8) error{ BadSecret, NoSpaceLeft }![]u8 {
    var acc: u32 = 0;
    var bits: u5 = 0;
    var n: usize = 0;
    var any = false;
    for (text) |ch| {
        const v: u32 = switch (ch) {
            'A'...'Z' => ch - 'A',
            'a'...'z' => ch - 'a',
            '2'...'7' => ch - '2' + 26,
            ' ', '-', '=', '\t' => continue,
            else => return error.BadSecret,
        };
        any = true;
        acc = (acc << 5) | v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (n == out.len) return error.NoSpaceLeft;
            out[n] = @truncate(acc >> bits);
            n += 1;
            acc &= (@as(u32, 1) << bits) - 1;
        }
    }
    if (!any or n < 10) return error.BadSecret;
    return out[0..n];
}

/// Whether `text` is a secret `decodeSecret` takes.
pub fn validSecret(text: []const u8) bool {
    var buf: [128]u8 = undefined;
    _ = decodeSecret(text, &buf) catch return false;
    return true;
}

/// The code for the step `counter` (HOTP, RFC 4226), of `n` digits.
pub fn hotp(key: []const u8, counter: u64, n: u4) u32 {
    var msg: [8]u8 = undefined;
    std.mem.writeInt(u64, &msg, counter, .big);
    var mac: [HmacSha1.mac_length]u8 = undefined;
    HmacSha1.create(&mac, &msg, key);
    const off = mac[mac.len - 1] & 0x0f;
    const bin = std.mem.readInt(u32, mac[off..][0..4], .big) & 0x7fff_ffff;
    return bin % std.math.pow(u32, 10, n);
}

/// The six-digit code for the Unix time `seconds`, as text.
pub fn code(key: []const u8, seconds: i64, out: *[digits]u8) []const u8 {
    const counter: u64 = @intCast(@divFloor(@max(seconds, 0), step_seconds));
    _ = std.fmt.bufPrint(out, "{d:0>6}", .{hotp(key, counter, digits)}) catch unreachable;
    return out;
}

test "RFC 6238's codes" {
    // Appendix B, SHA-1, cut to six digits.
    const key = "12345678901234567890";
    try std.testing.expectEqual(94287082 % 1_000_000, hotp(key, 59 / 30, 8) % 1_000_000);
    try std.testing.expectEqual(@as(u32, 7081804), hotp(key, 1111111109 / 30, 8));
    try std.testing.expectEqual(@as(u32, 14050471), hotp(key, 1111111111 / 30, 8));
    try std.testing.expectEqual(@as(u32, 89005924), hotp(key, 1234567890 / 30, 8));
    var out: [digits]u8 = undefined;
    try std.testing.expectEqualStrings("287082", code(key, 59, &out));
    try std.testing.expectEqualStrings("081804", code(key, 1111111109, &out));
}

test "a secret in base32" {
    var buf: [64]u8 = undefined;
    // "12345678901234567890" in base32.
    try std.testing.expectEqualStrings("12345678901234567890", try decodeSecret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", &buf));
    try std.testing.expectEqualStrings("12345678901234567890", try decodeSecret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", &buf));
    try std.testing.expectError(error.BadSecret, decodeSecret("not base32!", &buf));
    try std.testing.expectError(error.BadSecret, decodeSecret("", &buf));
    try std.testing.expectError(error.BadSecret, decodeSecret("GEZDG", &buf));
    try std.testing.expect(validSecret("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"));
}
