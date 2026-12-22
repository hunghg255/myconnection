//! A terminal on an SSH channel: the plugin's emulator with no program of its
//! own, fed from the channel by one thread, and typed into it by another. The
//! main thread never waits on the network. A connection may have several.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const terminal = @import("terminal");
const ssh = @import("ssh");
const wake = @import("wake.zig");
const settings = @import("settings.zig");
const threads = @import("threads.zig");
const session_log = @import("session_log.zig");

/// Typing into one terminal goes to others too: what the leader's writer
/// sends, it hands to each member as if typed there. The main thread sets
/// it; writers read it. A member's own typing isn't passed on.
pub const Broadcast = struct {
    lock: std.Io.Mutex = .init,
    leader: ?*TermTab = null,
    members: [max]*TermTab = undefined,
    len: usize = 0,

    pub const max = 32;

    /// Makes `leader`'s typing go to `members` too; null stops it.
    pub fn set(b: *Broadcast, io: std.Io, leader: ?*TermTab, members: []const *TermTab) void {
        b.lock.lockUncancelable(io);
        defer b.lock.unlock(io);
        b.leader = leader;
        b.len = 0;
        if (leader == null) return;
        for (members) |m| {
            if (m == leader.? or b.len == max) continue;
            b.members[b.len] = m;
            b.len += 1;
        }
    }

    fn drop(b: *Broadcast, io: std.Io, t: *TermTab) void {
        b.lock.lockUncancelable(io);
        defer b.lock.unlock(io);
        if (b.leader == t) b.leader = null;
        var i: usize = 0;
        while (i < b.len) {
            if (b.members[i] == t) {
                b.members[i] = b.members[b.len - 1];
                b.len -= 1;
            } else i += 1;
        }
    }

    fn pass(b: *Broadcast, io: std.Io, from: *TermTab, bytes: []const u8) void {
        b.lock.lockUncancelable(io);
        defer b.lock.unlock(io);
        if (b.leader != from) return;
        for (b.members[0..b.len]) |m| m.term.send(bytes);
    }
};

pub var broadcast: Broadcast = .{};

pub const TermTab = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    /// Tells its boxes from another terminal's.
    id: u64,
    term: *terminal.Terminal,
    ch: *ssh.Channel,
    reader: ?std.Thread = null,
    writer: ?std.Thread = null,
    /// Stops it on the network's time, after `beginClose`.
    closer: ?std.Thread = null,
    /// The closer's work is done: all that's left is `destroy`.
    stopped: std.atomic.Value(bool) = .init(false),
    /// The shell ended, or the connection did.
    ended: std.atomic.Value(bool) = .init(false),
    /// It ended because the connection did, not the shell.
    lost: std.atomic.Value(bool) = .init(false),
    /// What the shell titled itself. Main thread.
    title: ?[]u8 = null,
    /// The size last told to the server, and one to tell, under `term.qlock`.
    sent_size: [4]u16 = .{ 80, 24, 8, 16 },
    resize: ?[4]u16 = null,
    /// The settings' terminal colors in use: as `create` set them.
    colors: usize = 0,
    search: @import("term_search.zig").Search = .{},
    /// Its output written to a file; the reader writes it under `log_lock`.
    log: ?*session_log.Log = null,
    log_lock: std.Io.Mutex = .init,
    /// Logging was started or stopped already: the setting leaves it be.
    log_decided: bool = false,

    /// Opens a channel with a shell. Blocks on the network: not the main thread.
    pub fn openShell(conn: *ssh.Conn) !*ssh.Channel {
        const ch = try conn.openSession();
        errdefer ch.close();
        // The real size follows with the first frame.
        try ch.requestPty("xterm-256color", 80, 24, 640, 384);
        try ch.requestShell();
        return ch;
    }

    /// A terminal on `ch`, which it now owns. Main thread.
    pub fn create(gpa: std.mem.Allocator, io: std.Io, id: u64, ch: *ssh.Channel, banner: []const u8) !*TermTab {
        const colors = settings.terminalColors(0);
        const term = try terminal.Terminal.create(gpa, io, .{
            .no_program = true,
            .theme = colors.light,
            .dark_theme = colors.dark,
        });
        errdefer term.destroy();
        const self = try gpa.create(TermTab);
        errdefer gpa.destroy(self);
        self.* = .{ .gpa = gpa, .io = io, .id = id, .term = term, .ch = ch };
        if (banner.len > 0) term.feed(banner);
        self.reader = try std.Thread.spawn(.{ .stack_size = threads.stack(256 << 10) }, readLoop, .{self});
        self.writer = try std.Thread.spawn(.{ .stack_size = threads.stack(128 << 10) }, writeLoop, .{self});
        return self;
    }

    /// Uses the terminal colors at `index` of the settings' list, from the
    /// next frame. Main thread.
    pub fn useColors(self: *TermTab, index: usize) void {
        if (self.colors == index) return;
        self.colors = index;
        const colors = settings.terminalColors(index);
        self.term.opts.theme = colors.light;
        self.term.opts.dark_theme = colors.dark;
        self.term.view_state.dark = null; // has the view apply them again
    }

    /// Ends its threads and its channel. Blocks until the server closed the
    /// channel or the connection ended, which may take long: not the main thread.
    fn stop(self: *TermTab) void {
        self.ch.interrupt();
        const t = self.term;
        t.qlock.lockUncancelable(t.io);
        t.closing = true;
        t.qcond.broadcast(t.io);
        t.qlock.unlock(t.io);
        if (self.reader) |th| th.join();
        if (self.writer) |th| th.join();
        self.ch.close();
    }

    fn closeTask(self: *TermTab) void {
        self.stop();
        self.stopped.store(true, .release);
        wake.post();
    }

    /// Stops it in the background, the connection going on. When `closed` says
    /// so, `destroy` won't wait. Again if it couldn't start. Main thread.
    pub fn beginClose(self: *TermTab) void {
        broadcast.drop(self.io, self);
        if (self.closer != null) return;
        self.closer = std.Thread.spawn(.{ .stack_size = threads.stack(128 << 10) }, closeTask, .{self}) catch null;
    }

    pub fn closed(self: *const TermTab) bool {
        return self.stopped.load(.acquire);
    }

    /// Ends and frees it. Unless it's `closed`, this waits on the network: shut
    /// the connection down first. Main thread.
    pub fn destroy(self: *TermTab) void {
        broadcast.drop(self.io, self);
        if (self.closer) |th| th.join() else self.stop();
        self.term.destroy();
        self.search.deinit(self.gpa);
        if (self.log) |l| l.destroy();
        if (self.title) |t| self.gpa.free(t);
        self.gpa.destroy(self);
    }

    fn readLoop(self: *TermTab) void {
        var buf: [32 << 10]u8 = undefined;
        while (true) {
            const n = self.ch.read(&buf) catch {
                self.lost.store(true, .release);
                break;
            };
            if (n == 0) break;
            self.term.feed(buf[0..n]);
            self.log_lock.lockUncancelable(self.io);
            if (self.log) |l| l.write(buf[0..n]);
            self.log_lock.unlock(self.io);
            wake.post();
        }
        self.ended.store(true, .release);
        self.term.feed(if (self.ch.conn.alive()) "\r\n\x1b[0;2m[Shell ended]\x1b[0m\r\n" else "\r\n\x1b[0;2m[Disconnected]\x1b[0m\r\n");
        wake.post();
    }

    /// What's typed goes out in order. Once writing fails, it's dropped.
    fn writeLoop(self: *TermTab) void {
        const t = self.term;
        var chunk: std.ArrayList(u8) = .empty;
        defer chunk.deinit(self.gpa);
        var broken = false;
        while (true) {
            t.qlock.lockUncancelable(t.io);
            while (t.queue.items.len == 0 and self.resize == null and !t.closing) t.qcond.waitUncancelable(t.io, &t.qlock);
            if (t.closing) {
                t.qlock.unlock(t.io);
                return;
            }
            std.mem.swap(std.ArrayList(u8), &chunk, &t.queue);
            const size = self.resize;
            self.resize = null;
            t.qlock.unlock(t.io);
            if (chunk.items.len > 0) broadcast.pass(self.io, self, chunk.items);
            if (!broken) {
                if (size) |s| self.ch.windowChange(s[0], s[1], s[0] *| s[2], s[1] *| s[3]) catch {
                    broken = true;
                };
                self.ch.write(chunk.items) catch {
                    broken = true;
                };
            }
            chunk.clearRetainingCapacity();
        }
    }

    /// Fills its parent. Main thread.
    pub fn view(self: *TermTab, c: *ui.Context) void {
        self.viewWith(c, true);
    }

    /// With `autofocus`, it takes the keyboard when nothing has it.
    pub fn viewWith(self: *TermTab, c: *ui.Context, autofocus: bool) void {
        c.keyed(self.id);
        ui.column(c, .{ .width = .fill, .height = .fill, .grow = 1, .clip = true });
        defer ui.end(c);
        const searching = self.search.open;
        if (searching) self.search.view(c, self.gpa, self.term);
        // The terminal takes the keyboard back once the search closes.
        if (searching and !self.search.open) c.focus = 0;
        terminal.view(c, self.term, .{ .autofocus = autofocus });
        const size = self.term.size;
        if (!std.mem.eql(u16, &size, &self.sent_size)) {
            self.sent_size = size;
            const t = self.term;
            t.qlock.lockUncancelable(t.io);
            self.resize = size;
            t.qcond.signal(t.io);
            t.qlock.unlock(t.io);
        }
    }

    /// Writes what comes from now on to a new file in `dir`. Main thread.
    pub fn startLog(self: *TermTab, dir: []const u8, name: []const u8, header: []const u8) !void {
        self.log_decided = true;
        if (self.log != null) return;
        const l = try session_log.Log.create(self.gpa, self.io, dir, name, header);
        self.log_lock.lockUncancelable(self.io);
        self.log = l;
        self.log_lock.unlock(self.io);
    }

    pub fn stopLog(self: *TermTab) void {
        self.log_decided = true;
        self.log_lock.lockUncancelable(self.io);
        const l = self.log;
        self.log = null;
        self.log_lock.unlock(self.io);
        if (l) |x| x.destroy();
    }

    /// The file it logs to. Main thread.
    pub fn logPath(self: *const TermTab) ?[]const u8 {
        return if (self.log) |l| l.path else null;
    }

    /// Opens its find bar, or moves the keyboard to it.
    pub fn find(self: *TermTab) void {
        self.search.show();
    }

    /// It has the keyboard: as of its last frame.
    pub fn focused(self: *const TermTab) bool {
        return self.term.view_state.focused;
    }

    /// Types `bytes` into the shell, as if from the keyboard. Main thread.
    pub fn send(self: *TermTab, bytes: []const u8) void {
        self.term.send(bytes);
    }

    /// The folder the shell says it's in, into `buf`: what it reported with
    /// OSC 7, or else the folder in the title Debian's and Ubuntu's bash set
    /// ("user@host: ~/dir"). A leading `~` is left for the caller.
    pub fn folder(self: *TermTab, buf: []u8) ?[]const u8 {
        const t = self.term;
        t.lock.lockUncancelable(t.io);
        defer t.lock.unlock(t.io);
        if (fromOsc7(t.vt.pwd(), buf)) |p| return p;
        const dir = fromTitle(t.vt.title()) orelse return null;
        if (dir.len > buf.len) return null;
        @memcpy(buf[0..dir.len], dir);
        return buf[0..dir.len];
    }

    /// Takes what the shell titled itself, if that changed. Main thread.
    pub fn pollTitle(self: *TermTab) void {
        const t = self.term;
        t.lock.lockUncancelable(t.io);
        const changed = t.title_changed;
        t.title_changed = false;
        t.lock.unlock(t.io);
        if (!changed) return;
        const title = t.title(self.gpa) catch return;
        if (self.title) |old| self.gpa.free(old);
        self.title = title;
    }
};

/// The path of an OSC 7 report ("file://host/path", its bytes %-escaped),
/// decoded into `buf`.
pub fn fromOsc7(report: []const u8, buf: []u8) ?[]const u8 {
    var rest = report;
    if (std.mem.startsWith(u8, rest, "file://")) {
        rest = rest["file://".len..];
        const slash = std.mem.indexOfScalar(u8, rest, '/') orelse return null;
        rest = rest[slash..];
    }
    if (rest.len == 0 or rest[0] != '/') return null;
    var n: usize = 0;
    var i: usize = 0;
    while (i < rest.len) : (n += 1) {
        if (n == buf.len) return null;
        if (rest[i] == '%') {
            if (i + 3 > rest.len) return null;
            buf[n] = std.fmt.parseInt(u8, rest[i + 1 .. i + 3], 16) catch return null;
            i += 3;
        } else {
            buf[n] = rest[i];
            i += 1;
        }
    }
    // A folder's name may end in a line break, but not one the shell sends.
    if (std.mem.indexOfAny(u8, buf[0..n], "\x00\r\n") != null) return null;
    return buf[0..n];
}

/// The folder in a title like "user@host: ~/dir", as bash sets it.
pub fn fromTitle(title: []const u8) ?[]const u8 {
    const colon = std.mem.indexOf(u8, title, ": ") orelse return null;
    const who = title[0..colon];
    const at = std.mem.indexOfScalar(u8, who, '@') orelse return null;
    if (at == 0 or at + 1 == who.len or std.mem.indexOfAny(u8, who, " \t") != null) return null;
    const dir = title[colon + 2 ..];
    if (dir.len == 0 or (dir[0] != '/' and dir[0] != '~')) return null;
    if (dir[0] == '~' and dir.len > 1 and dir[1] != '/') return null; // ~user
    return dir;
}

test "the folder a shell reports" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("/home/a b/x", fromOsc7("file://vm/home/a%20b/x", &buf).?);
    try std.testing.expectEqualStrings("/srv", fromOsc7("file:///srv", &buf).?);
    try std.testing.expectEqualStrings("/t\u{1ec7}p", fromOsc7("file://h/t%E1%BB%87p", &buf).?);
    try std.testing.expect(fromOsc7("", &buf) == null);
    try std.testing.expect(fromOsc7("file://h/a%0Ab", &buf) == null);
    try std.testing.expect(fromOsc7("file://h/a%zz", &buf) == null);
    try std.testing.expectEqualStrings("~", fromTitle("testuser@vm: ~").?);
    try std.testing.expectEqualStrings("~/src/app", fromTitle("me@box: ~/src/app").?);
    try std.testing.expectEqualStrings("/etc/nginx", fromTitle("root@web-1: /etc/nginx").?);
    try std.testing.expect(fromTitle("vim notes.txt") == null);
    try std.testing.expect(fromTitle("htop: load 1.0") == null);
    try std.testing.expect(fromTitle("me@box: ~bob") == null);
}
