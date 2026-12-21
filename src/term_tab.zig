//! A terminal on an SSH channel: the plugin's emulator with no program of its
//! own, fed from the channel by one thread, and typed into it by another. The
//! main thread never waits on the network.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const terminal = @import("terminal");
const ssh = @import("ssh");
const wake = @import("wake.zig");
const settings = @import("settings.zig");
const threads = @import("threads.zig");

pub const TermTab = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    term: *terminal.Terminal,
    ch: *ssh.Channel,
    reader: ?std.Thread = null,
    writer: ?std.Thread = null,
    /// The shell ended, or the connection did.
    ended: std.atomic.Value(bool) = .init(false),
    /// The size last told to the server, and one to tell, under `term.qlock`.
    sent_size: [4]u16 = .{ 80, 24, 8, 16 },
    resize: ?[4]u16 = null,
    /// The settings' terminal colors in use: as `create` set them.
    colors: usize = 0,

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
    pub fn create(gpa: std.mem.Allocator, io: std.Io, ch: *ssh.Channel, banner: []const u8) !*TermTab {
        const colors = settings.terminalColors(0);
        const term = try terminal.Terminal.create(gpa, io, .{
            .no_program = true,
            .theme = colors.light,
            .dark_theme = colors.dark,
        });
        errdefer term.destroy();
        const self = try gpa.create(TermTab);
        errdefer gpa.destroy(self);
        self.* = .{ .gpa = gpa, .io = io, .term = term, .ch = ch };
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

    /// Ends and frees it. The connection must have been shut down, or the
    /// threads wait on it.
    pub fn destroy(self: *TermTab) void {
        self.ch.shutdownRead();
        const t = self.term;
        t.qlock.lockUncancelable(t.io);
        t.closing = true;
        t.qcond.broadcast(t.io);
        t.qlock.unlock(t.io);
        if (self.reader) |th| th.join();
        if (self.writer) |th| th.join();
        self.ch.close();
        t.destroy();
        self.gpa.destroy(self);
    }

    fn readLoop(self: *TermTab) void {
        var buf: [32 << 10]u8 = undefined;
        while (true) {
            const n = self.ch.read(&buf) catch 0;
            if (n == 0) break;
            self.term.feed(buf[0..n]);
            wake.post();
        }
        self.ended.store(true, .release);
        self.term.feed("\r\n\x1b[0;2m[Disconnected]\x1b[0m\r\n");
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
        terminal.view(c, self.term, .{ .autofocus = true });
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

    /// Types `bytes` into the shell, as if from the keyboard. Main thread.
    pub fn send(self: *TermTab, bytes: []const u8) void {
        self.term.send(bytes);
    }

    /// What the shell titled itself, if that changed. In `gpa`.
    pub fn takeTitle(self: *TermTab) ?[]u8 {
        const t = self.term;
        t.lock.lockUncancelable(t.io);
        const changed = t.title_changed;
        t.title_changed = false;
        t.lock.unlock(t.io);
        if (!changed) return null;
        return t.title(self.gpa) catch null;
    }
};
