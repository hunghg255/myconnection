//! What the app's views share: its icons, square icon buttons, and text cut
//! to fit a tab.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;

/// Lucide's icons the app names, besides the ones myzig draws by itself.
const lucide_names = [_][]const u8{ "upload", "download", "folder-plus", "settings", "server", "square-terminal" };

/// For `ui.app_icons`.
pub fn appIcon(name: []const u8) ?[]const u8 {
    inline for (lucide_names) |n| if (std.mem.eql(u8, n, name)) return ui.lucide.svg(n);
    return null;
}

pub const IconButtonOptions = struct {
    /// The button's side, in points.
    side: f32 = 28,
    icon: f32 = 13,
    disabled: bool = false,
    color: ?ui.Color = null,
};

/// A square button of an icon alone, quiet until hovered; `tip` says what it
/// does, to the pointer and to assistive technology.
pub fn iconButton(c: *ui.Context, name: []const u8, tip: []const u8, opts: IconButtonOptions) ui.Interaction {
    const th = c.theme;
    var it = ui.pressable(c, .{
        .width = .{ .px = opts.side },
        .height = .{ .px = opts.side },
        .radius = 6,
        .align_items = .center,
        .justify = .center,
        .opacity = if (opts.disabled) 0.4 else 1,
        .control = !opts.disabled,
    }, if (opts.disabled) null else th.text.alpha(0.09));
    if (opts.disabled) it.clicked = false;
    const color = opts.color orelse th.muted;
    ui.icon(c, name, .{ .size = opts.icon, .frame = opts.side, .color = if (it.hovered and !opts.disabled) th.text else color });
    ui.end(c);
    c.describe(it.id, .{ .role = .button, .label = tip, .disabled = opts.disabled });
    ui.tooltip(c, it, tip);
    return it;
}

/// `s` cut with "…" to `max` points: at its start for a path, whose end says
/// most, else at its end. In the frame's memory.
pub fn fit(c: *ui.Context, s: []const u8, style: ui.TextStyle, max: f32) []const u8 {
    if (c.text.width(s, style) <= max) return s;
    const path = s.len > 0 and (s[0] == '/' or s[0] == '~');
    var rest = s;
    while (rest.len > 0) {
        if (path) {
            var n: usize = 1;
            while (n < rest.len and rest[n] & 0xc0 == 0x80) n += 1;
            rest = rest[n..];
        } else {
            var n = rest.len - 1;
            while (n > 0 and rest[n] & 0xc0 == 0x80) n -= 1;
            rest = rest[0..n];
        }
        const cut = if (path) c.print("…{s}", .{rest}) else c.print("{s}…", .{rest});
        if (c.text.width(cut, style) <= max) return cut;
    }
    return "…";
}

/// What tells a shell from its neighbours: its title without the "user@host:"
/// they all share.
pub fn shellName(title: ?[]const u8) []const u8 {
    const t = std.mem.trim(u8, title orelse "", " ");
    if (std.mem.indexOfScalar(u8, t, '@')) |at| if (std.mem.indexOfScalarPos(u8, t, at, ':')) |colon| {
        const prefix = t[0..colon];
        const rest = std.mem.trim(u8, t[colon + 1 ..], " ");
        if (rest.len > 0 and std.mem.indexOfAny(u8, prefix, " /") == null) return rest;
    };
    return if (t.len > 0) t else "Terminal";
}

test shellName {
    const eq = std.testing.expectEqualStrings;
    try eq("~/app", shellName("root@web-01: ~/app"));
    try eq("/var", shellName("root@web-01:/var"));
    try eq("htop", shellName("htop"));
    try eq("vim a@b: c", shellName("vim a@b: c"));
    try eq("root@web-01:", shellName("root@web-01:"));
    try eq("Terminal", shellName(null));
    try eq("Terminal", shellName("  "));
}

test "every icon the app names is there" {
    for (lucide_names) |n| try std.testing.expect(appIcon(n) != null);
    try std.testing.expect(appIcon("nope") == null);
}
