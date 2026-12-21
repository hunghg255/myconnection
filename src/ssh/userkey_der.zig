//! Just enough DER (X.690) to read an RSA private key: PKCS#1's
//! `RSAPrivateKey` (RFC 8017 appendix A.1.2), bare or inside PKCS#8's
//! `PrivateKeyInfo` (RFC 5208).
const std = @import("std");

pub const RsaParts = struct {
    /// Big-endian, as DER holds them (maybe with a leading zero).
    n: []const u8,
    e: []const u8,
    d: []const u8,
};

const Reader = struct {
    buf: []const u8,
    pos: usize = 0,

    /// The next element's contents, which must have tag `tag`.
    fn element(r: *Reader, tag: u8) ![]const u8 {
        if (r.buf.len - r.pos < 2) return error.BadDer;
        if (r.buf[r.pos] != tag) return error.BadDer;
        r.pos += 1;
        var len: usize = r.buf[r.pos];
        r.pos += 1;
        if (len & 0x80 != 0) {
            const n = len & 0x7f;
            if (n == 0 or n > 4 or r.buf.len - r.pos < n) return error.BadDer;
            len = 0;
            for (r.buf[r.pos..][0..n]) |b| len = len << 8 | b;
            r.pos += n;
        }
        if (r.buf.len - r.pos < len) return error.BadDer;
        defer r.pos += len;
        return r.buf[r.pos..][0..len];
    }
};

const sequence = 0x30;
const integer = 0x02;
const octet_string = 0x04;
const oid = 0x06;
const rsa_encryption = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };

pub fn pkcs1(bytes: []const u8) !RsaParts {
    var outer: Reader = .{ .buf = bytes };
    var r: Reader = .{ .buf = try outer.element(sequence) };
    const version = try r.element(integer);
    if (version.len != 1 or version[0] != 0) return error.BadDer; // two primes only
    const n = try r.element(integer);
    const e = try r.element(integer);
    const d = try r.element(integer);
    return .{ .n = n, .e = e, .d = d };
}

pub fn pkcs8Rsa(bytes: []const u8) !RsaParts {
    var outer: Reader = .{ .buf = bytes };
    var r: Reader = .{ .buf = try outer.element(sequence) };
    _ = try r.element(integer);
    var algo: Reader = .{ .buf = try r.element(sequence) };
    if (!std.mem.eql(u8, try algo.element(oid), &rsa_encryption)) return error.NotRsa;
    return pkcs1(try r.element(octet_string));
}

test "lengths in short and long form" {
    var r: Reader = .{ .buf = &.{ 0x02, 0x01, 0x05, 0x04, 0x81, 0x02, 0xaa, 0xbb } };
    try std.testing.expectEqualSlices(u8, &.{5}, try r.element(integer));
    try std.testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, try r.element(octet_string));
    try std.testing.expectError(error.BadDer, r.element(integer));
}
