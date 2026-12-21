//! The start of a dynamic forward's connection: a SOCKS5 request (RFC 1928,
//! no authentication, CONNECT only) or an HTTP CONNECT, whichever the client
//! speaks. It says where the client wants to go; once the tunnel is open,
//! `succeed` tells the client to go ahead.
const std = @import("std");
const Io = std.Io;

pub const Protocol = enum { socks5, http };

pub const Target = struct {
    protocol: Protocol,
    /// In `buf`.
    host: []const u8,
    port: u16,
};

pub const Error = error{ UnsupportedProxyRequest, ProxyRequestTooLong } || Io.Reader.Error || Io.Writer.Error;

/// Reads the client's request and answers its greeting. `buf` holds the host.
pub fn readRequest(r: *Io.Reader, w: *Io.Writer, buf: *[256]u8) Error!Target {
    const first = try r.peekByte();
    if (first == 5) return socks5(r, w, buf);
    if (first == 'C' or first == 'c') return http(r, buf);
    return error.UnsupportedProxyRequest;
}

fn socks5(r: *Io.Reader, w: *Io.Writer, buf: *[256]u8) Error!Target {
    _ = try r.takeByte();
    const n = try r.takeByte();
    const methods = try r.take(n);
    if (std.mem.indexOfScalar(u8, methods, 0) == null) {
        // None of its methods is "no authentication".
        try w.writeAll(&.{ 5, 0xff });
        try w.flush();
        return error.UnsupportedProxyRequest;
    }
    try w.writeAll(&.{ 5, 0 });
    try w.flush();
    const head = try r.take(4);
    if (head[0] != 5) return error.UnsupportedProxyRequest;
    if (head[1] != 1) {
        try reply(w, 7); // command not supported
        return error.UnsupportedProxyRequest;
    }
    const host: []const u8 = switch (head[3]) {
        1 => blk: {
            const a = try r.take(4);
            break :blk std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ a[0], a[1], a[2], a[3] }) catch unreachable;
        },
        3 => blk: {
            const len = try r.takeByte();
            const name = try r.take(len);
            @memcpy(buf[0..len], name);
            break :blk buf[0..len];
        },
        4 => blk: {
            const a = try r.take(16);
            var out: Io.Writer = .fixed(buf);
            for (0..8) |i| {
                if (i > 0) out.writeByte(':') catch unreachable;
                out.print("{x}", .{std.mem.readInt(u16, a[i * 2 ..][0..2], .big)}) catch unreachable;
            }
            break :blk out.buffered();
        },
        else => {
            try reply(w, 8); // address type not supported
            return error.UnsupportedProxyRequest;
        },
    };
    const port = try r.takeInt(u16, .big);
    return .{ .protocol = .socks5, .host = host, .port = port };
}

fn http(r: *Io.Reader, buf: *[256]u8) Error!Target {
    // CONNECT host:port HTTP/1.1, headers, a blank line.
    const line = r.takeDelimiterInclusive('\n') catch |e| switch (e) {
        error.StreamTooLong => return error.ProxyRequestTooLong,
        else => |x| return x,
    };
    var it = std.mem.tokenizeAny(u8, line, " \r\n");
    const method = it.next() orelse return error.UnsupportedProxyRequest;
    if (!std.ascii.eqlIgnoreCase(method, "CONNECT")) return error.UnsupportedProxyRequest;
    const authority = it.next() orelse return error.UnsupportedProxyRequest;
    const colon = std.mem.lastIndexOfScalar(u8, authority, ':') orelse return error.UnsupportedProxyRequest;
    var host = authority[0..colon];
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') host = host[1 .. host.len - 1];
    if (host.len == 0 or host.len > buf.len) return error.UnsupportedProxyRequest;
    const port = std.fmt.parseInt(u16, authority[colon + 1 ..], 10) catch return error.UnsupportedProxyRequest;
    @memcpy(buf[0..host.len], host);
    while (true) {
        const h = r.takeDelimiterInclusive('\n') catch |e| switch (e) {
            error.StreamTooLong => return error.ProxyRequestTooLong,
            else => |x| return x,
        };
        if (std.mem.trim(u8, h, "\r\n").len == 0) break;
    }
    return .{ .protocol = .http, .host = buf[0..host.len], .port = port };
}

fn reply(w: *Io.Writer, code: u8) Io.Writer.Error!void {
    try w.writeAll(&.{ 5, code, 0, 1, 0, 0, 0, 0, 0, 0 });
    try w.flush();
}

/// Tells the client the tunnel is open.
pub fn succeed(t: Target, w: *Io.Writer) Io.Writer.Error!void {
    switch (t.protocol) {
        .socks5 => try reply(w, 0),
        .http => {
            try w.writeAll("HTTP/1.1 200 Connection established\r\n\r\n");
            try w.flush();
        },
    }
}

/// Tells the client the server couldn't reach where it asked.
pub fn fail(t: Target, w: *Io.Writer) void {
    switch (t.protocol) {
        .socks5 => reply(w, 5) catch {}, // connection refused
        .http => {
            w.writeAll("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n") catch {};
            w.flush() catch {};
        },
    }
}

test "a SOCKS5 request by name" {
    var r: Io.Reader = .fixed(&[_]u8{ 5, 1, 0, 5, 1, 0, 3, 11 } ++ "example.com" ++ [_]u8{ 0x01, 0xbb } ++ "rest");
    var out: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&out);
    var buf: [256]u8 = undefined;
    const t = try readRequest(&r, &w, &buf);
    try std.testing.expectEqualStrings("example.com", t.host);
    try std.testing.expectEqual(443, t.port);
    try std.testing.expectEqualSlices(u8, &.{ 5, 0 }, w.buffered());
    // What follows the request is the client's data, left in the reader.
    try std.testing.expectEqualStrings("rest", r.buffered());
    try succeed(t, &w);
    try std.testing.expectEqual(5 + 0, w.buffered()[2] + w.buffered()[3]);
}

test "a SOCKS5 request by IPv4, and one that wants a password" {
    var r: Io.Reader = .fixed(&[_]u8{ 5, 1, 0, 5, 1, 0, 1, 10, 0, 0, 7, 0x15, 0x38 });
    var out: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&out);
    var buf: [256]u8 = undefined;
    const t = try readRequest(&r, &w, &buf);
    try std.testing.expectEqualStrings("10.0.0.7", t.host);
    try std.testing.expectEqual(5432, t.port);

    var r2: Io.Reader = .fixed(&[_]u8{ 5, 1, 2 });
    var w2: Io.Writer = .fixed(&out);
    try std.testing.expectError(error.UnsupportedProxyRequest, readRequest(&r2, &w2, &buf));
    try std.testing.expectEqualSlices(u8, &.{ 5, 0xff }, w2.buffered());
}

test "an HTTP CONNECT, and a plain GET refused" {
    var r: Io.Reader = .fixed("CONNECT [::1]:8443 HTTP/1.1\r\nHost: x\r\n\r\nhello");
    var out: [128]u8 = undefined;
    var w: Io.Writer = .fixed(&out);
    var buf: [256]u8 = undefined;
    const t = try readRequest(&r, &w, &buf);
    try std.testing.expectEqualStrings("::1", t.host);
    try std.testing.expectEqual(8443, t.port);
    try std.testing.expectEqualStrings("hello", r.buffered());
    try succeed(t, &w);
    try std.testing.expect(std.mem.startsWith(u8, w.buffered(), "HTTP/1.1 200"));

    var r2: Io.Reader = .fixed("GET / HTTP/1.1\r\n\r\n");
    try std.testing.expectError(error.UnsupportedProxyRequest, readRequest(&r2, &w, &buf));
}
