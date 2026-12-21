//! How a session reaches its server's files: an SSH connection's channels, or
//! FTP or SeaweedFS filer logins of their own. Each worker opens its own `Fs` from it.
const std = @import("std");
const ssh = @import("ssh");
const files = @import("files");
const remote = files.remote;

pub const FtpLogin = struct {
    host: []const u8,
    port: u16,
    user: []const u8,
    password: []const u8,
};

/// A filer's address and, when it wants one, its token or password.
pub const SeaweedLogin = struct {
    host: []const u8,
    port: u16,
    user: []const u8,
    password: []const u8,
};

pub const Link = union(enum) {
    ssh: *ssh.Conn,
    ftp: FtpLogin,
    seaweedfs: SeaweedLogin,

    /// A new file system on the link. Any thread.
    pub fn open(l: Link, gpa: std.mem.Allocator, io: std.Io) !remote.Fs {
        return switch (l) {
            .ssh => |c| .{ .sftp = try files.sftp.Sftp.open(gpa, io, c) },
            .ftp => |f| .{ .ftp = try files.ftp.Ftp.connect(gpa, io, .{ .host = f.host, .port = f.port, .user = f.user, .password = f.password }) },
            .seaweedfs => |w| .{ .seaweed = try files.seaweed.Seaweed.connect(gpa, io, .{ .host = w.host, .port = w.port, .user = w.user, .password = w.password }) },
        };
    }
};

/// Tells a file system its owner is closing, before its task is cancelled.
pub fn markStopping(fs: remote.Fs) void {
    switch (fs) {
        .ftp => |f| f.stopping.store(true, .release),
        .seaweed => |w| w.stopping.store(true, .release),
        .sftp => {},
    }
}

/// What of the server's `words` to show after `describe(err)`. They're of its
/// last refusal, which isn't this failure when the failure is another kind.
pub fn wordsFor(err: anyerror, words: []const u8) []const u8 {
    return switch (err) {
        error.NoSuchFile, error.SftpFailure, error.FtpRefused, error.SeaweedRefused, error.ServerDenied, error.AuthFailed => words,
        else => "",
    };
}

/// A friendly sentence for what went wrong.
pub fn describe(err: anyerror) []const u8 {
    return switch (err) {
        error.AuthFailed => "The server refused this user name and password.",
        error.JumpRefused => "The jump host wouldn't open a connection to the server: it can't reach it, or its sshd has AllowTcpForwarding off.",
        error.KeyEncrypted => "The key is protected by a passphrase.",
        error.WrongPassphrase => "That passphrase doesn't unlock the key.",
        error.KeyRefused => "The server didn't accept the key for this user. Its public half (the .pub file) must be in ~/.ssh/authorized_keys on the server.",
        error.KeyFileMissing => "The key file isn't there. Choose it again in the host's settings.",
        error.NoKeyFound => "There's no key in ~/.ssh (id_ed25519, id_ecdsa or id_rsa). Choose the key file in the host's settings.",
        error.UnsupportedKeyFormat => "That file isn't a private key this app reads: an OpenSSH key, a PEM .pem file or a PuTTY .ppk. An encrypted PEM key needs converting: ssh-keygen -p -f FILE.",
        error.UnsupportedKeyType => "This kind or size of key isn't supported. Use Ed25519, ECDSA (P-256, P-384) or RSA of 2048 to 4096 bits.",
        error.BadKey => "The key file is damaged.",
        error.AgentUnavailable => "No SSH agent is running. Start ssh-agent and add a key with ssh-add, or on Windows start Pageant or the OpenSSH Authentication Agent service.",
        error.AgentEmpty => "The SSH agent holds no key this app can use. Add one with ssh-add, or load it in Pageant.",
        error.AgentRefused => "The SSH agent wouldn't sign: it may have asked you to confirm, or to touch a hardware key.",
        error.BadAgentReply => "The SSH agent's reply didn't make sense.",
        error.AuthCancelled => "You closed the server's question, so the login stopped.",
        error.MoreAuthNeeded => "The server took the key but wants more, such as a verification code. Add the host's 2FA secret, or answer when it asks.",
        error.PasswordExpired => "The server says this password has expired. Change it from another client.",
        error.ConnectionRefused => "Nothing is listening at that address and port.",
        error.UnknownHostName, error.NameServerFailure, error.HostLacksNetworkAddresses, error.InvalidHostName, error.NoAddressReturned => "That host name can't be found.",
        error.NetworkDown, error.NetworkUnreachable, error.HostUnreachable => "That host can't be reached from this network.",
        error.Timeout, error.ConnectionTimedOut, error.TimedOut => "The server didn't answer in time.",
        error.HostKeyRejected => "You didn't accept the server's host key.",
        error.HostKeyChanged => "The server's host key changed during the session.",
        error.BadSignature, error.BadHostKey => "The server's host key signature isn't valid.",
        error.UnsupportedHostKey => "The server's host key is of a kind or size this app doesn't support.",
        error.NoCommonKex, error.NoCommonHostKey, error.NoCommonCipher, error.NoCommonMac, error.NoCommonCompression => "The server offers no algorithm this app supports.",
        error.BadVersion => "That port doesn't answer like an SSH server.",
        error.BadMac, error.BadPacket, error.ProtocolError, error.Truncated => "The connection broke the SSH protocol, or was tampered with.",
        error.ConnectionClosed, error.ChannelClosed, error.ConnectionResetByPeer, error.Disconnected => "The connection was closed.",
        error.ChannelOpenFailed, error.RequestFailed => "The server refused to open a session.",
        error.NoSuchFile, error.FileNotFound => "No such file or folder.",
        error.ServerDenied => "The server doesn't give this user permission.",
        error.PermissionDenied, error.AccessDenied => "This computer denied access to that file or folder.",
        error.UnsafeName => "The server sent a file name that would land outside the target folder. Stopped.",
        error.ScpRefused => "The server's scp refused.",
        error.SftpFailure => "The server refused.",
        error.FtpRefused => "The FTP server refused.",
        error.SeaweedRefused => "The SeaweedFS filer refused.",
        error.NotSeaweedFiler => "That address and port don't answer like a SeaweedFS filer. Its HTTP port is usually 8888, not the master's 9333 or S3's 8333.",
        error.TlsFailed, error.TlsInitializationFailed, error.CertificateBundleLoadFailure => "The secure (HTTPS) connection couldn't be set up. Check the address, or the server's certificate.",
        error.PathAlreadyExists => "That name already exists.",
        error.DirNotEmpty => "The folder isn't empty.",
        error.NoSpaceLeft => "The disk is full.",
        error.Cancelled => "Cancelled.",
        error.ChecksumMismatch, error.HttpStatus => "Downloading the terminal's library failed.",
        else => @errorName(err),
    };
}
