//! Find in a terminal's screen and scrollback (Ctrl+Shift+F): every match
//! of the text, case ignored for ASCII, newest first. The match shown is
//! selected and scrolled into view. A match doesn't span two rows.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const terminal = @import("terminal");
const vt = terminal.vt;

pub const max_matches = 5000;

pub const Match = struct { row: u64, first: u16, last: u16 };

pub const Search = struct {
    open: bool = false,
    query: ui.TextBuffer = .{},
    matches: std.ArrayList(Match) = .empty,
    /// Into `matches`, which go oldest to newest.
    current: ?usize = null,
    /// More than `max_matches`.
    capped: bool = false,
    focus_field: bool = false,

    pub fn deinit(s: *Search, gpa: std.mem.Allocator) void {
        s.matches.deinit(gpa);
    }

    pub fn show(s: *Search) void {
        s.open = true;
        s.focus_field = true;
    }

    pub fn hide(s: *Search, t: *terminal.Terminal) void {
        s.open = false;
        s.current = null;
        t.lock.lockUncancelable(t.io);
        defer t.lock.unlock(t.io);
        t.vt.setSelection(null);
    }

    /// Finds again, and shows the match next to the one shown, older
    /// (`back`) or newer; the newest the first time.
    pub fn step(s: *Search, gpa: std.mem.Allocator, t: *terminal.Terminal, back: bool) void {
        const was: ?Match = if (s.current) |i| if (i < s.matches.items.len) s.matches.items[i] else null else null;
        t.lock.lockUncancelable(t.io);
        defer t.lock.unlock(t.io);
        s.collect(gpa, t.vt);
        const n = s.matches.items.len;
        if (n == 0) {
            s.current = null;
            t.vt.setSelection(null);
            return;
        }
        s.current = if (was) |m| next(s.matches.items, m, back) else n - 1;
        s.reveal(t.vt);
    }

    /// The text changed: the newest match, or none.
    pub fn refresh(s: *Search, gpa: std.mem.Allocator, t: *terminal.Terminal) void {
        s.current = null;
        s.step(gpa, t, true);
    }

    fn collect(s: *Search, gpa: std.mem.Allocator, v: vt.Vt) void {
        s.matches.clearRetainingCapacity();
        s.capped = false;
        var needle_buf: [256]u21 = undefined;
        const needle = lowerCodepoints(s.query.text(), &needle_buf);
        if (needle.len == 0) return;
        const cols = v.size()[0];
        const rows = v.scrollbar().total;
        var line: [1024]u21 = undefined;
        var at: [1024]u16 = undefined;
        var row: u64 = 0;
        while (row < rows) : (row += 1) {
            var len: usize = 0;
            var x: u16 = 0;
            while (x < cols and len < line.len) : (x += 1) {
                const r = v.screenCell(x, @intCast(row)) orelse break;
                const cell = vt.decodeCell(v.rawCell(r));
                if (cell.wide == .spacer_tail or cell.wide == .spacer_head) continue;
                line[len] = fold(if (cell.codepoint == 0) ' ' else cell.codepoint);
                at[len] = x;
                len += 1;
            }
            var from: usize = 0;
            while (find(line[0..len], needle, from)) |i| {
                const last_cell = at[i + needle.len - 1];
                const r = v.screenCell(last_cell, @intCast(row));
                const wide = if (r) |ref| vt.decodeCell(v.rawCell(ref)).wide == .wide else false;
                s.matches.append(gpa, .{ .row = row, .first = at[i], .last = last_cell + @intFromBool(wide) }) catch return;
                if (s.matches.items.len >= max_matches) {
                    s.capped = true;
                    return;
                }
                from = i + needle.len;
            }
        }
    }

    /// Selects the match shown and scrolls it into view.
    fn reveal(s: *Search, v: vt.Vt) void {
        const m = s.matches.items[s.current orelse return];
        const a = v.screenCell(m.first, @intCast(m.row)) orelse return;
        const b = v.screenCell(m.last, @intCast(m.row)) orelse return;
        v.setSelection(&.{ .start = a, .end = b });
        const sb = v.scrollbar();
        if (m.row < sb.offset or m.row >= sb.offset + sb.len) {
            const want: i64 = @as(i64, @intCast(m.row)) - @as(i64, @intCast(sb.len / 2));
            v.scrollBy(want - @as(i64, @intCast(sb.offset)));
        }
    }

    pub fn view(s: *Search, c: *ui.Context, gpa: std.mem.Allocator, t: *terminal.Terminal) void {
        const th = c.theme;
        ui.row(c, .{ .width = .fill, .gap = 6, .padding = .xy(8, 4), .align_items = .center, .background = th.surface });
        defer ui.end(c);
        ui.icon(c, "magnifyingglass", .{ .size = 12, .color = th.muted });
        c.next_key = "term-search";
        const field = c.peekId(null);
        if (s.focus_field) {
            c.focus = field;
            s.focus_field = false;
        }
        var close = false;
        var back: ?bool = null;
        if (c.focus == field) if (c.input.key) |k| switch (k) {
            .escape => {
                c.input.key = null;
                close = true;
            },
            .up, .down => {
                c.input.key = null;
                back = k == .up;
            },
            else => {},
        };
        const r = ui.textField(c, &s.query, .{ .bare = true, .width = .fill, .size = 13, .placeholder = "Find in the terminal" });
        if (r.changed) s.refresh(gpa, t);
        // Return goes to older matches, Shift+Return to newer.
        if (r.submitted) back = !c.input.shift;
        const n = s.matches.items.len;
        var buf: [48]u8 = undefined;
        const count = if (s.query.text().len == 0) "" else if (n == 0) "No matches" else if (s.current) |i|
            std.fmt.bufPrint(&buf, "{d} of {d}{s}", .{ n - i, n, if (s.capped) "+" else "" }) catch ""
        else
            std.fmt.bufPrint(&buf, "{d}", .{n}) catch "";
        ui.text(c, count, .{ .size = 11, .color = if (n == 0) th.muted else th.text });
        const older = ui.button(c, "", .{ .size = 11, .icon = "chevron.up", .variant = .ghost, .disabled = n == 0 });
        ui.tooltip(c, older, "Older match (Return)");
        if (older.clicked) back = true;
        const newer = ui.button(c, "", .{ .size = 11, .icon = "chevron.down", .variant = .ghost, .disabled = n == 0 });
        ui.tooltip(c, newer, "Newer match (Shift+Return)");
        if (newer.clicked) back = false;
        const x = ui.button(c, "", .{ .size = 11, .icon = "xmark", .variant = .ghost });
        ui.tooltip(c, x, "Close (Escape)");
        if (x.clicked) close = true;
        if (back) |b| s.step(gpa, t, b);
        if (close) s.hide(t);
    }
};

/// The match after `m` going `back` (older) or forward, wrapping around:
/// by position, as rows may have come and gone since.
fn next(items: []const Match, m: Match, back: bool) usize {
    if (back) {
        var i = items.len;
        while (i > 0) {
            i -= 1;
            if (before(items[i], m)) return i;
        }
        return items.len - 1;
    }
    for (items, 0..) |o, i| if (before(m, o)) return i;
    return 0;
}

fn before(a: Match, b: Match) bool {
    return a.row < b.row or (a.row == b.row and a.first < b.first);
}

fn fold(cp: u21) u21 {
    return if (cp < 128) std.ascii.toLower(@intCast(cp)) else cp;
}

fn lowerCodepoints(s: []const u8, buf: []u21) []const u21 {
    var it = (std.unicode.Utf8View.init(s) catch return buf[0..0]).iterator();
    var n: usize = 0;
    while (it.nextCodepoint()) |cp| {
        if (n == buf.len) break;
        buf[n] = fold(cp);
        n += 1;
    }
    return buf[0..n];
}

fn find(hay: []const u21, needle: []const u21, from: usize) ?usize {
    if (needle.len == 0 or hay.len < needle.len) return null;
    var i = from;
    while (i + needle.len <= hay.len) : (i += 1) {
        if (std.mem.eql(u21, hay[i..][0..needle.len], needle)) return i;
    }
    return null;
}

test "the next match, older or newer, wraps around" {
    const items = [_]Match{ .{ .row = 1, .first = 0, .last = 2 }, .{ .row = 1, .first = 5, .last = 7 }, .{ .row = 9, .first = 0, .last = 2 } };
    try std.testing.expectEqual(0, next(&items, items[1], true));
    try std.testing.expectEqual(2, next(&items, items[0], true));
    try std.testing.expectEqual(2, next(&items, items[1], false));
    try std.testing.expectEqual(0, next(&items, items[2], false));
    // One gone since: the nearest by position.
    try std.testing.expectEqual(1, next(&items, .{ .row = 5, .first = 0, .last = 0 }, true));
}

test "case is ignored for ASCII" {
    var buf: [16]u21 = undefined;
    const needle = lowerCodepoints("ErRor", &buf);
    var hay_buf: [32]u21 = undefined;
    const hay = lowerCodepoints("an ERROR, an error", &hay_buf);
    try std.testing.expectEqual(3, find(hay, needle, 0));
    try std.testing.expectEqual(13, find(hay, needle, 8));
    try std.testing.expectEqual(null, find(hay, needle, 14));
}
