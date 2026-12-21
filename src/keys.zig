//! Finding and opening the user's SSH private keys for a connection.
const std = @import("std");
const ssh = @import("ssh");
const Key = ssh.Key;

/// The user's home folder, for `~/` and ~/.ssh. Set once at start.
pub var home: ?[]const u8 = null;

/// `SSH_AUTH_SOCK`, where an agent listens. Set once at start.
pub var auth_sock: ?[]const u8 = null;

/// What `ssh` tries when told no key, in its order.
pub const usual = [_][]const u8{ "id_ed25519", "id_ecdsa", "id_rsa" };

/// `path` with a leading `~/` (or `~\`) made the home folder, in `gpa`.
pub fn expand(gpa: std.mem.Allocator, path: []const u8) ![]u8 {
    if (path.len >= 2 and path[0] == '~' and (path[1] == '/' or path[1] == '\\')) {
        const h = home orelse return error.KeyFileMissing;
        return std.fs.path.join(gpa, &.{ h, path[2..] });
    }
    return gpa.dupe(u8, path);
}

/// The keys to offer, in `out`: the one at `path`, or when empty those of
/// `usual` in ~/.ssh that open with `passphrase` (or need none). Each needs
/// `wipe` and `gpa.destroy`.
pub fn load(gpa: std.mem.Allocator, io: std.Io, path: []const u8, passphrase: []const u8, out: *std.ArrayList(*Key)) !void {
    if (path.len > 0) {
        const full = try expand(gpa, path);
        defer gpa.free(full);
        try out.append(gpa, try open(gpa, io, full, passphrase));
        return;
    }
    const h = home orelse return error.NoKeyFound;
    // A key that wanted a passphrase is the reason when none opens.
    var why: ?anyerror = null;
    for (usual) |name| {
        const full = try std.fs.path.join(gpa, &.{ h, ".ssh", name });
        defer gpa.free(full);
        const key = open(gpa, io, full, passphrase) catch |err| switch (err) {
            error.KeyEncrypted, error.WrongPassphrase => {
                why = why orelse err;
                continue;
            },
            error.OutOfMemory => return err,
            else => continue,
        };
        try out.append(gpa, key);
    }
    if (out.items.len == 0) return why orelse error.NoKeyFound;
}

fn open(gpa: std.mem.Allocator, io: std.Io, path: []const u8, passphrase: []const u8) !*Key {
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(64 << 10)) catch |err| return switch (err) {
        error.FileNotFound => error.KeyFileMissing,
        error.StreamTooLong => error.UnsupportedKeyFormat,
        else => err,
    };
    defer {
        std.crypto.secureZero(u8, text);
        gpa.free(text);
    }
    const key = try gpa.create(Key);
    errdefer gpa.destroy(key);
    key.* = try ssh.userkey.parse(gpa, text, passphrase);
    return key;
}

pub fn free(gpa: std.mem.Allocator, list: *std.ArrayList(*Key)) void {
    for (list.items) |k| {
        k.wipe();
        gpa.destroy(k);
    }
    list.deinit(gpa);
}

test "~/ is the home folder" {
    const gpa = std.testing.allocator;
    home = "/home/u";
    defer home = null;
    const a = try expand(gpa, "~/.ssh/id_rsa");
    defer gpa.free(a);
    try std.testing.expectEqualStrings("/home/u/.ssh/id_rsa", a);
    const b = try expand(gpa, "/etc/key");
    defer gpa.free(b);
    try std.testing.expectEqualStrings("/etc/key", b);
}
