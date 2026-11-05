//! SSH's packet protection in each direction: chacha20-poly1305@openssh.com,
//! aes128/256-gcm@openssh.com, and aes128/256-ctr with an HMAC-SHA2.
const std = @import("std");
const crypto = std.crypto;
const ChaCha = crypto.stream.chacha.ChaCha20With64BitNonce;
const Poly1305 = crypto.onetimeauth.Poly1305;
const Aes128 = crypto.core.aes.Aes128;
const Aes256 = crypto.core.aes.Aes256;
const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = crypto.aead.aes_gcm.Aes256Gcm;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const HmacSha512 = crypto.auth.hmac.sha2.HmacSha512;

/// Preferred first.
pub const cipher_names = [_][]const u8{
    "chacha20-poly1305@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-ctr",
    "aes128-ctr",
};
pub const mac_names = [_][]const u8{
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
};

pub const Kind = enum { none, chacha, aes128_gcm, aes256_gcm, aes128_ctr, aes256_ctr };
pub const Mac = enum { none, sha256, sha512, sha256_etm, sha512_etm };

pub fn kindOf(name: []const u8) Kind {
    if (std.mem.eql(u8, name, "chacha20-poly1305@openssh.com")) return .chacha;
    if (std.mem.eql(u8, name, "aes256-gcm@openssh.com")) return .aes256_gcm;
    if (std.mem.eql(u8, name, "aes128-gcm@openssh.com")) return .aes128_gcm;
    if (std.mem.eql(u8, name, "aes256-ctr")) return .aes256_ctr;
    if (std.mem.eql(u8, name, "aes128-ctr")) return .aes128_ctr;
    return .none;
}

pub fn macOf(name: []const u8) Mac {
    if (std.mem.eql(u8, name, "hmac-sha2-256-etm@openssh.com")) return .sha256_etm;
    if (std.mem.eql(u8, name, "hmac-sha2-512-etm@openssh.com")) return .sha512_etm;
    if (std.mem.eql(u8, name, "hmac-sha2-256")) return .sha256;
    if (std.mem.eql(u8, name, "hmac-sha2-512")) return .sha512;
    return .none;
}

pub fn keyLen(k: Kind) usize {
    return switch (k) {
        .none => 0,
        .chacha => 64,
        .aes128_gcm, .aes128_ctr => 16,
        .aes256_gcm, .aes256_ctr => 32,
    };
}

pub fn ivLen(k: Kind) usize {
    return switch (k) {
        .none, .chacha => 0,
        .aes128_gcm, .aes256_gcm => 12,
        .aes128_ctr, .aes256_ctr => 16,
    };
}

pub fn macKeyLen(k: Kind, m: Mac) usize {
    if (isAead(k)) return 0;
    return switch (m) {
        .none => 0,
        .sha256, .sha256_etm => 32,
        .sha512, .sha512_etm => 64,
    };
}

pub fn isAead(k: Kind) bool {
    return k == .chacha or k == .aes128_gcm or k == .aes256_gcm;
}

/// One direction's keys and counters.
pub const State = struct {
    kind: Kind = .none,
    mac: Mac = .none,
    key: [64]u8 = @splat(0),
    iv: [16]u8 = @splat(0),
    mac_key: [64]u8 = @splat(0),

    pub fn init(kind: Kind, mac: Mac, key: []const u8, iv: []const u8, mac_key: []const u8) State {
        var s: State = .{ .kind = kind, .mac = if (isAead(kind)) .none else mac };
        @memcpy(s.key[0..key.len], key);
        @memcpy(s.iv[0..iv.len], iv);
        @memcpy(s.mac_key[0..mac_key.len], mac_key);
        return s;
    }

    pub fn wipe(s: *State) void {
        crypto.secureZero(u8, &s.key);
        crypto.secureZero(u8, &s.iv);
        crypto.secureZero(u8, &s.mac_key);
    }

    pub fn blockSize(s: *const State) usize {
        return switch (s.kind) {
            .none, .chacha => 8,
            else => 16,
        };
    }

    pub fn tagLen(s: *const State) usize {
        return switch (s.kind) {
            .none => 0,
            .chacha, .aes128_gcm, .aes256_gcm => 16,
            .aes128_ctr, .aes256_ctr => switch (s.mac) {
                .sha256, .sha256_etm => 32,
                .sha512, .sha512_etm => 64,
                .none => 0,
            },
        };
    }

    /// The packet length is outside the padding's alignment for AEADs and
    /// encrypt-then-MAC: it isn't part of what is encrypted in blocks.
    pub fn lengthIsAad(s: *const State) bool {
        return isAead(s.kind) or s.mac == .sha256_etm or s.mac == .sha512_etm;
    }

    fn ctr(s: *State, out: []u8, in: []const u8) void {
        std.debug.assert(in.len % 16 == 0);
        switch (s.kind) {
            .aes128_ctr => {
                const c = Aes128.initEnc(s.key[0..16].*);
                crypto.core.modes.ctr(@TypeOf(c), c, out, in, s.iv, .big);
            },
            .aes256_ctr => {
                const c = Aes256.initEnc(s.key[0..32].*);
                crypto.core.modes.ctr(@TypeOf(c), c, out, in, s.iv, .big);
            },
            else => unreachable,
        }
        var v = std.mem.readInt(u128, &s.iv, .big);
        v +%= in.len / 16;
        std.mem.writeInt(u128, &s.iv, v, .big);
    }

    fn hmac(s: *const State, out: []u8, seq: u32, msg: []const u8) void {
        var seq_be: [4]u8 = undefined;
        std.mem.writeInt(u32, &seq_be, seq, .big);
        switch (s.mac) {
            .sha256, .sha256_etm => {
                var h = HmacSha256.init(s.mac_key[0..32]);
                h.update(&seq_be);
                h.update(msg);
                h.final(out[0..32]);
            },
            .sha512, .sha512_etm => {
                var h = HmacSha512.init(s.mac_key[0..64]);
                h.update(&seq_be);
                h.update(msg);
                h.final(out[0..64]);
            },
            .none => {},
        }
    }

    fn gcmNonce(s: *State) [12]u8 {
        const n = s.iv[0..12].*;
        // RFC 5647: the last 8 bytes count invocations.
        const c = std.mem.readInt(u64, s.iv[4..12], .big);
        std.mem.writeInt(u64, s.iv[4..12], c +% 1, .big);
        return n;
    }

    /// Protects a packet in place: `pkt` is the length field, the padding
    /// length, the payload and the padding; `tag` is what follows it.
    pub fn seal(s: *State, seq: u32, pkt: []u8, tag: []u8) void {
        std.debug.assert(tag.len == s.tagLen());
        switch (s.kind) {
            .none => {},
            .chacha => {
                var nonce: [8]u8 = undefined;
                std.mem.writeInt(u64, &nonce, seq, .big);
                ChaCha.xor(pkt[0..4], pkt[0..4], 0, s.key[32..64].*, nonce);
                var poly: [32]u8 = @splat(0);
                ChaCha.xor(&poly, &poly, 0, s.key[0..32].*, nonce);
                ChaCha.xor(pkt[4..], pkt[4..], 1, s.key[0..32].*, nonce);
                Poly1305.create(tag[0..16], pkt, &poly);
            },
            .aes128_gcm => Aes128Gcm.encrypt(pkt[4..], tag[0..16], pkt[4..], pkt[0..4], s.gcmNonce(), s.key[0..16].*),
            .aes256_gcm => Aes256Gcm.encrypt(pkt[4..], tag[0..16], pkt[4..], pkt[0..4], s.gcmNonce(), s.key[0..32].*),
            .aes128_ctr, .aes256_ctr => {
                if (s.lengthIsAad()) {
                    s.ctr(pkt[4..], pkt[4..]);
                    s.hmac(tag, seq, pkt);
                } else {
                    s.hmac(tag, seq, pkt);
                    s.ctr(pkt, pkt);
                }
            },
        }
    }

    /// How many bytes the first read must take to learn the packet's length.
    pub fn firstRead(s: *const State) usize {
        return switch (s.kind) {
            .aes128_ctr, .aes256_ctr => if (s.lengthIsAad()) 4 else 16,
            else => 4,
        };
    }

    /// The packet's length from the first bytes read (`first`, of
    /// `firstRead()` bytes), decrypting them when the mode encrypts them.
    pub fn openLength(s: *State, seq: u32, first: []u8) u32 {
        switch (s.kind) {
            .chacha => {
                var nonce: [8]u8 = undefined;
                std.mem.writeInt(u64, &nonce, seq, .big);
                var clear: [4]u8 = undefined;
                ChaCha.xor(&clear, first[0..4], 0, s.key[32..64].*, nonce);
                return std.mem.readInt(u32, &clear, .big);
            },
            .aes128_ctr, .aes256_ctr => if (!s.lengthIsAad()) s.ctr(first, first),
            else => {},
        }
        return std.mem.readInt(u32, first[0..4], .big);
    }

    /// Checks and decrypts a whole packet in place: `pkt` starts with the
    /// length field as `openLength` left it, `tag` follows.
    pub fn open(s: *State, seq: u32, pkt: []u8, tag: []const u8) error{BadMac}!void {
        switch (s.kind) {
            .none => {},
            .chacha => {
                var nonce: [8]u8 = undefined;
                std.mem.writeInt(u64, &nonce, seq, .big);
                var poly: [32]u8 = @splat(0);
                ChaCha.xor(&poly, &poly, 0, s.key[0..32].*, nonce);
                var want: [16]u8 = undefined;
                Poly1305.create(&want, pkt, &poly);
                if (!eqlTag(&want, tag[0..16])) return error.BadMac;
                ChaCha.xor(pkt[4..], pkt[4..], 1, s.key[0..32].*, nonce);
            },
            .aes128_gcm => Aes128Gcm.decrypt(pkt[4..], pkt[4..], tag[0..16].*, pkt[0..4], s.gcmNonce(), s.key[0..16].*) catch return error.BadMac,
            .aes256_gcm => Aes256Gcm.decrypt(pkt[4..], pkt[4..], tag[0..16].*, pkt[0..4], s.gcmNonce(), s.key[0..32].*) catch return error.BadMac,
            .aes128_ctr, .aes256_ctr => {
                var want: [64]u8 = undefined;
                const n = s.tagLen();
                if (s.lengthIsAad()) {
                    s.hmac(&want, seq, pkt);
                    if (!eqlTag(want[0..n], tag[0..n])) return error.BadMac;
                    s.ctr(pkt[4..], pkt[4..]);
                } else {
                    // The first block was decrypted to read the length.
                    s.ctr(pkt[16..], pkt[16..]);
                    s.hmac(&want, seq, pkt);
                    if (!eqlTag(want[0..n], tag[0..n])) return error.BadMac;
                }
            },
        }
    }
};

/// In constant time, as MAC checks must be.
fn eqlTag(a: []const u8, b: []const u8) bool {
    var d: u8 = 0;
    for (a, b) |x, y| d |= x ^ y;
    return d == 0;
}

/// The padding for `payload_len`, as RFC 4253 section 6 asks: at least 4, a
/// whole number of blocks, a packet of 16 bytes at the least. The length field
/// counts toward the blocks unless it is additional data.
pub fn padding(s: *const State, payload_len: usize) u8 {
    const block = s.blockSize();
    const counted = 1 + payload_len + @as(usize, if (s.lengthIsAad()) 0 else 4);
    var pad = block - counted % block;
    if (pad < 4) pad += block;
    while (4 + 1 + payload_len + pad < 16) pad += block;
    return @intCast(pad);
}

fn roundTrip(kind: Kind, mac: Mac) !void {
    var key: [64]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = @intCast(i);
    var iv: [16]u8 = undefined;
    for (&iv, 0..) |*b, i| b.* = @intCast(0xe0 + i);
    var mk: [64]u8 = undefined;
    for (&mk, 0..) |*b, i| b.* = @intCast(0x40 + i);
    var out = State.init(kind, mac, key[0..keyLen(kind)], iv[0..ivLen(kind)], mk[0..macKeyLen(kind, mac)]);
    var in = out;
    // Two packets: the second proves the counters moved in step.
    for ([_]u32{ 3, 4 }) |seq| {
        const payload = "some payload bytes, long enough for two blocks";
        const pad = padding(&out, payload.len);
        var buf: [256]u8 = undefined;
        const total = 4 + 1 + payload.len + pad;
        const tag_len = out.tagLen();
        std.mem.writeInt(u32, buf[0..4], @intCast(total - 4), .big);
        buf[4] = pad;
        @memcpy(buf[5..][0..payload.len], payload);
        @memset(buf[5 + payload.len .. total], 0xaa);
        out.seal(seq, buf[0..total], buf[total..][0..tag_len]);

        // A flipped bit is refused.
        var bad = buf;
        var probe = in;
        bad[total - 1] ^= 1;
        _ = probe.openLength(seq, bad[0..probe.firstRead()]);
        try std.testing.expectError(error.BadMac, probe.open(seq, bad[0..total], bad[total..][0..tag_len]));

        var rx = buf;
        const len = in.openLength(seq, rx[0..in.firstRead()]);
        try std.testing.expectEqual(total - 4, len);
        try in.open(seq, rx[0..total], rx[total..][0..tag_len]);
        try std.testing.expectEqualStrings(payload, rx[5..][0..payload.len]);
    }
}

test "every cipher and MAC opens what it sealed" {
    try roundTrip(.chacha, .none);
    try roundTrip(.aes128_gcm, .none);
    try roundTrip(.aes256_gcm, .none);
    for ([_]Kind{ .aes128_ctr, .aes256_ctr }) |k| {
        for ([_]Mac{ .sha256, .sha512, .sha256_etm, .sha512_etm }) |m| try roundTrip(k, m);
    }
}

test "padding fills whole blocks with at least 4 bytes" {
    const chacha: State = .{ .kind = .chacha };
    const ctr_state: State = .{ .kind = .aes128_ctr, .mac = .sha256 };
    const etm: State = .{ .kind = .aes128_ctr, .mac = .sha256_etm };
    for (0..64) |n| {
        const a = padding(&chacha, n);
        try std.testing.expect(a >= 4 and (1 + n + a) % 8 == 0);
        const b = padding(&ctr_state, n);
        try std.testing.expect(b >= 4 and (5 + n + b) % 16 == 0);
        const c = padding(&etm, n);
        try std.testing.expect(c >= 4 and (1 + n + c) % 16 == 0);
        for ([_]u8{ a, b, c }) |pad| try std.testing.expect(5 + n + pad >= 16);
    }
}
