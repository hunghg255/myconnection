//! The file protocols, without the UI.
pub const types = @import("remote_types.zig");
pub const sftp = @import("sftp.zig");
pub const scp = @import("scp.zig");
pub const ftp = @import("ftp.zig");
pub const seaweed = @import("seaweed.zig");
pub const remote = @import("remote.zig");

test {
    _ = types;
    _ = sftp;
    _ = scp;
    _ = ftp;
    _ = seaweed;
    _ = remote;
}
