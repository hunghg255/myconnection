//! A SeaweedFS filer, over its HTTP API: folders listed as JSON, files read
//! with GET and written with PUT, `mv.from` to rename. The filer's port is
//! usually 8888. A host written `https://…` is reached over TLS; otherwise the
//! requests, and any password, go in the clear, as with FTP.
//!
//! The filer has no logins of its own. A password is sent as a bearer token
//! (the JWT of `jwt.filer_signing` in security.toml) when there's no user, and
//! as HTTP Basic authentication, for a reverse proxy in front, when there is.
const std = @import("std");
const types = @import("remote_types.zig");
const Entry = types.Entry;
const Progress = types.Progress;
const Io = std.Io;
const http = std.http;

pub const default_port = 8888;

pub const Options = struct {
    /// A name or address, optionally after `http://` or `https://`.
    host: []const u8,
    port: u16 = default_port,
    user: []const u8 = "",
    password: []const u8 = "",
};

pub const Error = error{ AuthFailed, ServerDenied, NoSuchFile, SeaweedRefused, NotSeaweedFiler, Cancelled };

/// Entries asked for at a time. The filer pages its listings.
const page_size = 1000;
/// The most of a listing or an error's body read into memory.
const max_body = 64 << 20;

/// What `Entry.mode` holds of Go's `os.FileMode`, as the filer reports it.
const go_mode_dir: u32 = 1 << 31;
const go_mode_symlink: u32 = 1 << 27;

pub const Seaweed = struct {
    gpa: std.mem.Allocator,
    io: Io,
    client: http.Client,
    tls: bool,
    /// Without the scheme.
    host: []u8,
    port: u16,
    /// The `Authorization` header's value, if any. A secret.
    auth: ?[]u8 = null,
    /// Set by whoever closes it, before cancelling the task it runs in.
    stopping: std.atomic.Value(bool) = .init(false),
    /// The server's words for the last failure.
    last: [256]u8 = undefined,
    last_len: usize = 0,

    /// Makes the client and checks that a filer answers there, and lets us in.
    pub fn connect(gpa: std.mem.Allocator, io: Io, opts: Options) !*Seaweed {
        const s = try gpa.create(Seaweed);
        errdefer gpa.destroy(s);
        const addr = splitScheme(opts.host);
        if (addr.host.len == 0 or hasLineBreak(addr.host)) return error.InvalidHostName;
        s.* = .{
            .gpa = gpa,
            .io = io,
            .client = .{ .allocator = gpa, .io = io },
            .tls = addr.tls,
            .host = try gpa.dupe(u8, addr.host),
            .port = opts.port,
        };
        errdefer s.free();
        if (opts.password.len > 0) {
            if (hasLineBreak(opts.user) or hasLineBreak(opts.password)) return error.AuthFailed;
            s.auth = try authorization(gpa, opts.user, opts.password);
        }
        try s.probe();
        return s;
    }

    pub fn deinit(s: *Seaweed) void {
        s.free();
        s.gpa.destroy(s);
    }

    fn free(s: *Seaweed) void {
        s.client.deinit();
        if (s.auth) |x| {
            std.crypto.secureZero(u8, x);
            s.gpa.free(x);
        }
        s.gpa.free(s.host);
    }

    pub fn errorText(s: *const Seaweed) []const u8 {
        return s.last[0..s.last_len];
    }

    fn setLast(s: *Seaweed, text: []const u8) void {
        const t = std.mem.trim(u8, text, " \t\r\n");
        const n = @min(t.len, s.last.len);
        @memcpy(s.last[0..n], t[0..n]);
        s.last_len = n;
    }

    /// Where a login starts: the filer's root.
    pub fn home(_: *Seaweed, a: std.mem.Allocator) ![]u8 {
        return a.dupe(u8, "/");
    }

    /// A listing of the root, which any filer gives as JSON. Anything else
    /// there, such as SeaweedFS's master or S3 port, or a web server, doesn't.
    fn probe(s: *Seaweed) !void {
        var arena_state: std.heap.ArenaAllocator = .init(s.gpa);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        var call: Call = undefined;
        try s.request(&call, .GET, "/", "limit=1", .{ .json = true });
        defer call.deinit(s.gpa);
        const status = @backingInt(call.head.status);
        if (status == 401 or status == 403) {
            _ = s.readError(&call);
            return error.AuthFailed;
        }
        if (status / 100 != 2) return s.fail(&call);
        if (!isJson(call.head)) return error.NotSeaweedFiler;
        const body = try s.readBody(&call, a);
        _ = parseListing(a, body) catch return error.NotSeaweedFiler;
    }

    pub fn list(s: *Seaweed, a: std.mem.Allocator, path: []const u8) ![]Entry {
        try s.ready();
        var scratch_state: std.heap.ArenaAllocator = .init(s.gpa);
        defer scratch_state.deinit();
        const scratch = scratch_state.allocator();
        const dir = try dirPath(scratch, path);
        var out: std.ArrayList(Entry) = .empty;
        errdefer out.deinit(a);
        var after: []const u8 = "";
        while (true) {
            const query = if (after.len == 0)
                try std.fmt.allocPrint(scratch, "limit={d}", .{page_size})
            else
                try std.fmt.allocPrint(scratch, "limit={d}&lastFileName={s}", .{ page_size, try encode(scratch, after, .query) });
            var call: Call = undefined;
            try s.request(&call, .GET, dir, query, .{ .json = true });
            defer call.deinit(s.gpa);
            if (@backingInt(call.head.status) / 100 != 2) return s.fail(&call);
            // A file answers with what's in it, which is no listing, and may
            // be big: left unread.
            if (!isJson(call.head)) {
                call.drop();
                s.setLast("Not a folder.");
                return error.SeaweedRefused;
            }
            const body = try s.readBody(&call, scratch);
            const page = parseListing(scratch, body) catch {
                s.setLast("Not a folder.");
                return error.SeaweedRefused;
            };
            for (page.entries) |e| {
                const name = types.baseName(e.full_path);
                if (name.len == 0) continue;
                var copy = e.entry;
                copy.name = try a.dupe(u8, name);
                try out.append(a, copy);
            }
            if (!page.more or page.entries.len == 0 or page.last.len == 0) break;
            // The cursor is the server's: copied, as the next call frees it.
            after = try scratch.dupe(u8, page.last);
        }
        return out.toOwnedSlice(a);
    }

    /// What's at `path`.
    pub fn stat(s: *Seaweed, path: []const u8) !Entry {
        try s.ready();
        var arena_state: std.heap.ArenaAllocator = .init(s.gpa);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        var call: Call = undefined;
        try s.request(&call, .GET, path, "metadata=true", .{ .json = true });
        defer call.deinit(s.gpa);
        if (@backingInt(call.head.status) / 100 != 2) return s.fail(&call);
        const body = try s.readBody(&call, a);
        const parsed = std.json.parseFromSliceLeaky(JsonEntry, a, body, .{ .ignore_unknown_fields = true }) catch return error.SeaweedRefused;
        var e = toEntry(parsed);
        e.name = "";
        return e;
    }

    pub fn isDir(s: *Seaweed, path: []const u8) !bool {
        if (std.mem.eql(u8, std.mem.trim(u8, path, "/"), "")) return true;
        return (try s.stat(path)).is_dir;
    }

    /// Makes a folder. The filer makes the ones above it too, and doesn't mind
    /// one that's there already.
    pub fn mkdir(s: *Seaweed, path: []const u8) !void {
        try s.ready();
        var arena_state: std.heap.ArenaAllocator = .init(s.gpa);
        defer arena_state.deinit();
        try s.simple(.POST, try dirPath(arena_state.allocator(), path), "");
    }

    pub fn remove(s: *Seaweed, path: []const u8) !void {
        try s.ready();
        try s.simple(.DELETE, path, "");
    }

    /// Removes an empty folder: the filer refuses one that isn't.
    pub fn rmdir(s: *Seaweed, path: []const u8) !void {
        try s.ready();
        try s.simple(.DELETE, path, "recursive=false");
    }

    pub fn rename(s: *Seaweed, from: []const u8, to: []const u8) !void {
        try s.ready();
        var arena_state: std.heap.ArenaAllocator = .init(s.gpa);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        const query = try std.mem.concat(a, u8, &.{ "mv.from=", try encode(a, from, .query) });
        try s.simple(.POST, to, query);
    }

    /// Copies the remote file at `path` into `file`.
    pub fn download(s: *Seaweed, path: []const u8, file: Io.File, progress: Progress) !void {
        try s.ready();
        var call: Call = undefined;
        try s.request(&call, .GET, path, "", .{});
        defer call.deinit(s.gpa);
        if (@backingInt(call.head.status) / 100 != 2) return s.fail(&call);
        const buf = try s.gpa.alloc(u8, 64 << 10);
        defer s.gpa.free(buf);
        var transfer: [8 << 10]u8 = undefined;
        var response = call.response();
        const r = response.reader(&transfer);
        var off: u64 = 0;
        while (true) {
            progress.check() catch |e| {
                // Short of reading the rest, the only way to stop: the connection.
                call.drop();
                return e;
            };
            const n = r.readSliceShort(buf) catch return error.ConnectionClosed;
            if (n == 0) break;
            try file.writePositionalAll(s.io, buf[0..n], off);
            off += n;
            progress.add(n);
        }
    }

    /// Copies `file` to the remote `path`, replacing what's there.
    pub fn upload(s: *Seaweed, file: Io.File, path: []const u8, progress: Progress) !void {
        try s.ready();
        // A request on a connection the server dropped while idle fails, and
        // one with a body can't be sent again without counting it twice: this
        // finds that out first, and connects anew if so.
        try s.ping();
        const size = try file.length(s.io);
        var call: Call = undefined;
        try s.open(&call, .PUT, path, "", .{ .body = size });
        defer call.deinit(s.gpa);
        const buf = try s.gpa.alloc(u8, 64 << 10);
        defer s.gpa.free(buf);
        var wbuf: [8 << 10]u8 = undefined;
        var body = call.req.sendBody(&wbuf) catch return error.ConnectionClosed;
        var off: u64 = 0;
        while (off < size) {
            progress.check() catch |e| {
                call.drop();
                return e;
            };
            const n = try file.readPositional(s.io, &.{buf}, off);
            if (n == 0) break;
            body.writer.writeAll(buf[0..n]) catch return error.ConnectionClosed;
            off += n;
            progress.add(n);
        }
        // A file that shrank meanwhile: the length promised can't be kept.
        if (off != size) {
            call.drop();
            return error.ConnectionClosed;
        }
        body.end() catch return error.ConnectionClosed;
        call.head = (call.req.receiveHead(&.{}) catch return error.ConnectionClosed).head;
        if (@backingInt(call.head.status) / 100 != 2) return s.fail(&call);
    }

    /// The smallest request a filer answers: a listing of one entry of the root.
    fn ping(s: *Seaweed) !void {
        var call: Call = undefined;
        try s.request(&call, .GET, "/", "limit=1", .{ .json = true });
        defer call.deinit(s.gpa);
        if (@backingInt(call.head.status) / 100 != 2) return s.fail(&call);
    }

    /// Stops at once when the owner is closing.
    fn ready(s: *Seaweed) !void {
        if (s.stopping.load(.acquire)) return error.Cancelled;
    }

    /// A request with no body whose answer has nothing we need but success.
    fn simple(s: *Seaweed, method: http.Method, path: []const u8, query: []const u8) !void {
        var call: Call = undefined;
        try s.request(&call, method, path, query, .{});
        defer call.deinit(s.gpa);
        if (@backingInt(call.head.status) / 100 != 2) return s.fail(&call);
    }

    const CallOptions = struct {
        json: bool = false,
        /// The length of a body to come, sent by the caller.
        body: ?u64 = null,
    };

    /// Sends a request without a body and reads the answer's head. Once more
    /// on a new connection if the first fails before an answer: servers and
    /// proxies close connections that were idle a while, which the pool can't
    /// tell until it tries one.
    fn request(s: *Seaweed, call: *Call, method: http.Method, path: []const u8, query: []const u8, opts: CallOptions) !void {
        var attempt: usize = 0;
        while (true) : (attempt += 1) {
            try s.open(call, method, path, query, opts);
            const head = sent: {
                call.req.sendBodiless() catch |err| break :sent err;
                break :sent call.req.receiveHead(&.{});
            } catch |err| {
                call.drop();
                call.deinit(s.gpa);
                if (err == error.Canceled) return error.Cancelled;
                if (attempt == 0 and isTransport(err)) continue;
                return mapTransport(err);
            };
            call.head = head.head;
            return;
        }
    }

    /// Opens a request on a connection, ready to send.
    fn open(s: *Seaweed, call: *Call, method: http.Method, path: []const u8, query: []const u8, opts: CallOptions) !void {
        if (hasLineBreak(path)) return error.SeaweedRefused;
        const encoded = try encode(s.gpa, if (path.len == 0) "/" else path, .path);
        errdefer s.gpa.free(encoded);
        const uri: std.Uri = .{
            .scheme = if (s.tls) "https" else "http",
            .host = .{ .raw = s.host },
            .port = s.port,
            .path = .{ .percent_encoded = encoded },
            .query = if (query.len > 0) .{ .percent_encoded = query } else null,
        };
        call.* = .{ .encoded = encoded, .req = undefined, .head = undefined };
        call.req = s.client.request(method, uri, .{
            .redirect_behavior = .not_allowed,
            .headers = .{
                .authorization = if (s.auth) |x| .{ .override = x } else .omit,
                // The body as stored: a compressed one would need decoding.
                .accept_encoding = .omit,
                .user_agent = .{ .override = "myconnection" },
                .content_type = if (opts.body != null) .{ .override = "application/octet-stream" } else .default,
            },
            .extra_headers = if (opts.json) &.{.{ .name = "Accept", .value = "application/json" }} else &.{},
        }) catch |err| return mapTransport(err);
        if (opts.body) |n| call.req.transfer_encoding = .{ .content_length = n };
    }

    /// The whole body of an answer, in `a`.
    fn readBody(s: *Seaweed, call: *Call, a: std.mem.Allocator) ![]u8 {
        _ = s;
        var transfer: [8 << 10]u8 = undefined;
        var response = call.response();
        const r = response.reader(&transfer);
        return r.allocRemaining(a, .limited(max_body)) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.StreamTooLong => error.SeaweedRefused,
            else => error.ConnectionClosed,
        };
    }

    /// Keeps the server's words of a failed answer; its status, as an error.
    fn fail(s: *Seaweed, call: *Call) anyerror {
        const status = @backingInt(call.head.status);
        if (!s.readError(call)) {
            const phrase = call.head.status.phrase() orelse "";
            var b: [64]u8 = undefined;
            s.setLast(std.fmt.bufPrint(&b, "HTTP {d} {s}", .{ status, phrase }) catch "");
        }
        return switch (status) {
            401 => error.AuthFailed,
            403 => error.ServerDenied,
            404 => error.NoSuchFile,
            else => error.SeaweedRefused,
        };
    }

    /// Reads a short error body into `last`: the filer's `{"error": "…"}`, or
    /// its text. Whether there were any words.
    fn readError(s: *Seaweed, call: *Call) bool {
        var arena_state: std.heap.ArenaAllocator = .init(s.gpa);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        var transfer: [4 << 10]u8 = undefined;
        var response = call.response();
        const r = response.reader(&transfer);
        const body = r.allocRemaining(a, .limited(16 << 10)) catch {
            call.drop();
            return false;
        };
        const words = errorWords(a, body);
        if (words.len == 0) return false;
        s.setLast(words);
        return true;
    }
};

/// A request and the head of its answer. Stays where it is while in use: the
/// answer's reader points into the request.
const Call = struct {
    encoded: []u8,
    req: http.Client.Request,
    head: http.Client.Response.Head,

    fn response(c: *Call) http.Client.Response {
        return .{ .request = &c.req, .head = c.head };
    }

    /// The connection can't be used again: what's left of the exchange is
    /// left unread, or unsent.
    fn drop(c: *Call) void {
        if (c.req.connection) |conn| conn.closing = true;
    }

    fn deinit(c: *Call, gpa: std.mem.Allocator) void {
        c.req.deinit();
        gpa.free(c.encoded);
    }
};

/// Failures of the connection itself, rather than of the request.
fn isTransport(err: anyerror) bool {
    return switch (err) {
        error.WriteFailed, error.ReadFailed, error.EndOfStream, error.HttpConnectionClosing, error.ConnectionResetByPeer, error.BrokenPipe => true,
        else => false,
    };
}

fn mapTransport(err: anyerror) anyerror {
    if (isTransport(err)) return error.ConnectionClosed;
    return switch (err) {
        error.Canceled => error.Cancelled,
        error.TlsInitializationFailed, error.CertificateBundleLoadFailure => error.TlsFailed,
        error.HttpHeadersInvalid, error.HttpHeadersOversize, error.HttpChunkInvalid, error.HttpRedirectLocationMissing, error.TooManyHttpRedirects => error.NotSeaweedFiler,
        else => err,
    };
}

fn isJson(head: http.Client.Response.Head) bool {
    const t = head.content_type orelse return false;
    return std.ascii.startsWithIgnoreCase(std.mem.trimStart(u8, t, " "), "application/json");
}

fn hasLineBreak(s: []const u8) bool {
    return std.mem.indexOfAny(u8, s, "\r\n") != null;
}

const Address = struct { host: []const u8, tls: bool };

/// `https://name/` → name, over TLS. A bare name is plain HTTP.
fn splitScheme(text: []const u8) Address {
    var t = std.mem.trim(u8, text, " ");
    var tls = false;
    if (std.ascii.startsWithIgnoreCase(t, "https://")) {
        tls = true;
        t = t["https://".len..];
    } else if (std.ascii.startsWithIgnoreCase(t, "http://")) {
        t = t["http://".len..];
    }
    t = std.mem.trimEnd(u8, t, "/");
    // IPv6 addresses come in brackets in URLs; HostName wants them bare.
    if (t.len > 2 and t[0] == '[' and t[t.len - 1] == ']') t = t[1 .. t.len - 1];
    return .{ .host = t, .tls = tls };
}

/// `Bearer <token>` without a user, `Basic <base64(user:password)>` with one.
fn authorization(gpa: std.mem.Allocator, user: []const u8, password: []const u8) ![]u8 {
    if (user.len == 0) return std.mem.concat(gpa, u8, &.{ "Bearer ", password });
    const pair = try std.mem.concat(gpa, u8, &.{ user, ":", password });
    defer {
        std.crypto.secureZero(u8, pair);
        gpa.free(pair);
    }
    const enc = std.base64.standard.Encoder;
    const out = try gpa.alloc(u8, "Basic ".len + enc.calcSize(pair.len));
    @memcpy(out[0.."Basic ".len], "Basic ");
    _ = enc.encode(out["Basic ".len..], pair);
    return out;
}

const Part = enum { path, query };

/// Percent-encodes `s` for a URL's path, where `/` stays, or a query value,
/// where it doesn't. In `a`.
fn encode(a: std.mem.Allocator, s: []const u8, part: Part) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    for (s) |b| {
        const keep = std.ascii.isAlphanumeric(b) or switch (b) {
            '-', '.', '_', '~' => true,
            '/' => part == .path,
            else => false,
        };
        if (keep) {
            try out.append(a, b);
        } else {
            try out.print(a, "%{X:0>2}", .{b});
        }
    }
    return out.toOwnedSlice(a);
}

/// `path` with a slash at its end, which the filer takes to mean a folder.
fn dirPath(a: std.mem.Allocator, path: []const u8) ![]const u8 {
    if (path.len > 0 and path[path.len - 1] == '/') return path;
    return std.mem.concat(a, u8, &.{ path, "/" });
}

/// An entry as the filer writes it. Only what we use; the rest is skipped.
const JsonEntry = struct {
    FullPath: []const u8 = "",
    Mtime: []const u8 = "",
    Mode: u32 = 0,
    FileSize: u64 = 0,
    /// Where the data is, for a file stored in volumes.
    chunks: ?[]const struct { offset: i64 = 0, size: u64 = 0 } = null,
    /// The data itself, base64, for a small file kept in the filer.
    Content: ?[]const u8 = null,

    /// As the filer works it out: the largest of what the three say.
    fn size(j: JsonEntry) u64 {
        var n = j.FileSize;
        for (j.chunks orelse &.{}) |c| n = @max(n, @as(u64, @intCast(@max(c.offset, 0))) + c.size);
        if (j.Content) |b| n = @max(n, std.base64.standard.Decoder.calcSizeForSlice(b) catch 0);
        return n;
    }
};

const JsonListing = struct {
    Path: []const u8,
    Entries: ?[]const JsonEntry = null,
    LastFileName: []const u8 = "",
    ShouldDisplayLoadMore: bool = false,
};

const Listed = struct { full_path: []const u8, entry: Entry };

const Listing = struct {
    entries: []const Listed,
    last: []const u8,
    more: bool,
};

fn toEntry(j: JsonEntry) Entry {
    const is_dir = j.Mode & go_mode_dir != 0;
    return .{
        .name = types.baseName(j.FullPath),
        .size = if (is_dir) 0 else j.size(),
        .mtime = parseTime(j.Mtime),
        .mode = j.Mode & 0o7777,
        .is_dir = is_dir,
        .is_link = j.Mode & go_mode_symlink != 0,
    };
}

/// A page of a folder's listing, in `a`. Fails on anything that isn't one.
fn parseListing(a: std.mem.Allocator, body: []const u8) !Listing {
    const j = try std.json.parseFromSliceLeaky(JsonListing, a, body, .{ .ignore_unknown_fields = true });
    const src = j.Entries orelse &.{};
    const out = try a.alloc(Listed, src.len);
    for (src, out) |e, *o| o.* = .{ .full_path = e.FullPath, .entry = toEntry(e) };
    return .{ .entries = out, .last = j.LastFileName, .more = j.ShouldDisplayLoadMore };
}

/// RFC 3339, as Go writes it: `2026-01-05T12:00:00.123+07:00`. 0 when it
/// isn't that.
pub fn parseTime(s: []const u8) i64 {
    if (s.len < 19 or s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != ' ') or s[13] != ':' or s[16] != ':') return 0;
    const year = std.fmt.parseInt(i64, s[0..4], 10) catch return 0;
    const month = std.fmt.parseInt(i64, s[5..7], 10) catch return 0;
    const day = std.fmt.parseInt(i64, s[8..10], 10) catch return 0;
    const hour = std.fmt.parseInt(i64, s[11..13], 10) catch return 0;
    const minute = std.fmt.parseInt(i64, s[14..16], 10) catch return 0;
    const second = std.fmt.parseInt(i64, s[17..19], 10) catch return 0;
    if (month < 1 or month > 12 or day < 1 or day > 31) return 0;
    var i: usize = 19;
    if (i < s.len and s[i] == '.') {
        i += 1;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
    }
    var offset: i64 = 0;
    if (i < s.len and (s[i] == '+' or s[i] == '-')) {
        if (s.len < i + 6 or s[i + 3] != ':') return 0;
        const oh = std.fmt.parseInt(i64, s[i + 1 .. i + 3], 10) catch return 0;
        const om = std.fmt.parseInt(i64, s[i + 4 .. i + 6], 10) catch return 0;
        offset = oh * 3600 + om * 60;
        if (s[i] == '-') offset = -offset;
    }
    // The year 1 is Go's zero time: "never".
    if (year <= 1) return 0;
    return types.daysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second - offset;
}

/// What a failed answer's body says.
fn errorWords(a: std.mem.Allocator, body: []const u8) []const u8 {
    const t = std.mem.trim(u8, body, " \t\r\n");
    if (t.len == 0) return "";
    if (t[0] == '{') {
        const E = struct { @"error": []const u8 = "" };
        if (std.json.parseFromSliceLeaky(E, a, t, .{ .ignore_unknown_fields = true })) |e| {
            return e.@"error";
        } else |_| {}
    }
    // An HTML page from a proxy says nothing useful in one line.
    if (t[0] == '<') return "";
    return t[0..@min(t.len, 200)];
}

test "addresses, with and without a scheme" {
    const a = splitScheme(" https://files.example.com/ ");
    try std.testing.expectEqualStrings("files.example.com", a.host);
    try std.testing.expect(a.tls);
    const b = splitScheme("10.0.0.5");
    try std.testing.expectEqualStrings("10.0.0.5", b.host);
    try std.testing.expect(!b.tls);
    try std.testing.expectEqualStrings("::1", splitScheme("http://[::1]").host);
}

test "authorization: a token alone, or a user and password" {
    const gpa = std.testing.allocator;
    const bearer = try authorization(gpa, "", "eyJhbGciOi.x.y");
    defer gpa.free(bearer);
    try std.testing.expectEqualStrings("Bearer eyJhbGciOi.x.y", bearer);
    const basic = try authorization(gpa, "admin", "secret");
    defer gpa.free(basic);
    try std.testing.expectEqualStrings("Basic YWRtaW46c2VjcmV0", basic);
}

test "paths and queries are percent-encoded" {
    const gpa = std.testing.allocator;
    const p = try encode(gpa, "/dữ liệu/a?b#c%.txt", .path);
    defer gpa.free(p);
    try std.testing.expectEqualStrings("/d%E1%BB%AF%20li%E1%BB%87u/a%3Fb%23c%25.txt", p);
    const q = try encode(gpa, "/a b/c&d=e", .query);
    defer gpa.free(q);
    try std.testing.expectEqualStrings("%2Fa%20b%2Fc%26d%3De", q);
}

test "a filer's listing" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const body =
        \\{"Path":"/buckets","Entries":[
        \\{"FullPath":"/buckets/photos","Mtime":"2026-01-05T12:00:00+07:00","Crtime":"2026-01-05T12:00:00+07:00","Mode":2147484141,"Uid":0,"Gid":0,"Mime":"","TtlSec":0,"UserName":"","GroupNames":null,"SymlinkTarget":"","Md5":null,"FileSize":0,"Rdev":0,"Inode":0,"Extended":null,"chunks":null},
        \\{"FullPath":"/buckets/a.txt","Mtime":"2026-01-05T05:00:00.5Z","Mode":420,"FileSize":1234,"chunks":[{"file_id":"3,01637037d6","size":1234}]}
        \\],"Limit":2,"LastFileName":"a.txt","ShouldDisplayLoadMore":true,"EmptyFolder":false}
    ;
    const l = try parseListing(arena.allocator(), body);
    try std.testing.expectEqual(2, l.entries.len);
    const d = l.entries[0].entry;
    try std.testing.expect(d.is_dir);
    try std.testing.expectEqualStrings("photos", d.name);
    try std.testing.expectEqual(0o755, d.mode);
    try std.testing.expectEqual(1767589200, d.mtime);
    const f = l.entries[1].entry;
    try std.testing.expect(!f.is_dir);
    try std.testing.expectEqual(1234, f.size);
    try std.testing.expectEqual(0o644, f.mode);
    try std.testing.expectEqual(1767589200, f.mtime);
    try std.testing.expectEqualStrings("a.txt", l.last);
    try std.testing.expect(l.more);
    const old = try parseListing(arena.allocator(),
        \\{"Path":"/","Entries":[{"FullPath":"/big","Mode":420,"chunks":[{"file_id":"1,a","offset":0,"size":4194304},{"file_id":"1,b","offset":4194304,"size":10}]},
        \\{"FullPath":"/small","Mode":420,"Content":"aGVsbG8="}],"LastFileName":"small","ShouldDisplayLoadMore":false}
    );
    try std.testing.expectEqual(4194314, old.entries[0].entry.size);
    try std.testing.expectEqual(5, old.entries[1].entry.size);
    const empty = try parseListing(arena.allocator(), "{\"Path\":\"/x\",\"Entries\":null,\"Limit\":100,\"LastFileName\":\"\",\"ShouldDisplayLoadMore\":false}");
    try std.testing.expectEqual(0, empty.entries.len);
    try std.testing.expectError(error.SyntaxError, parseListing(arena.allocator(), "<html>nope</html>"));
}

test "times as Go writes them" {
    try std.testing.expectEqual(1767614400, parseTime("2026-01-05T12:00:00Z"));
    try std.testing.expectEqual(1767614400, parseTime("2026-01-05T19:00:00.999999+07:00"));
    try std.testing.expectEqual(0, parseTime("0001-01-01T00:00:00Z"));
    try std.testing.expectEqual(0, parseTime("yesterday"));
}

test "the filer's error words" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualStrings("no entry is found in filer store", errorWords(a, "{\"error\":\"no entry is found in filer store\"}"));
    try std.testing.expectEqualStrings("Unauthorized", errorWords(a, "Unauthorized\n"));
    try std.testing.expectEqualStrings("", errorWords(a, "<html><body>502</body></html>"));
}
