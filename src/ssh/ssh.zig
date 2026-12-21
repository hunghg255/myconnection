//! An SSH-2 client in Zig, on the standard library's cryptography alone.
const conn = @import("conn.zig");

pub const Conn = conn.Conn;
pub const Channel = conn.Channel;
pub const Options = conn.Options;
pub const Verifier = conn.Verifier;
pub const Prompter = conn.Prompter;
pub const Challenge = conn.Challenge;
pub const Question = conn.Question;
pub const HostKeyInfo = conn.HostKeyInfo;
pub const Negotiated = conn.Negotiated;
pub const hostkey = @import("hostkey.zig");
pub const wire = @import("wire.zig");
pub const userkey = @import("userkey.zig");
pub const Key = userkey.Key;
pub const Identity = userkey.Identity;
pub const agent = @import("agent.zig");
pub const keygen = @import("keygen.zig");
pub const totp = @import("totp.zig");

test {
    _ = @import("wire.zig");
    _ = @import("cipher.zig");
    _ = @import("kex.zig");
    _ = @import("hostkey.zig");
    _ = @import("userkey.zig");
    _ = @import("userkey_der.zig");
    _ = @import("agent.zig");
    _ = @import("keygen.zig");
    _ = @import("totp.zig");
    _ = @import("conn.zig");
}
