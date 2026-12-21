//! Every connected server at a glance: a card each, with what its monitor
//! reads (CPU, memory, disk, load, network). A figure past 90% stands out.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const monitor = @import("monitor.zig");
const format = @import("format.zig");
const Session = @import("session.zig").Session;
const settings = @import("settings.zig");
const Store = @import("store.zig").Store;

const cpu_color: ui.Color = .hex(0x3b82f6);
const mem_color: ui.Color = .hex(0x8b5cf6);
const disk_color: ui.Color = .hex(0xf97316);

/// A figure this high is a warning.
const high = 90.0;

/// What the user picked: a server to open, in its terminal.
pub const Pick = union(enum) { open: usize, none };

pub fn view(c: *ui.Context, sessions: []const *Session, store: *Store) Pick {
    const th = c.theme;
    var pick: Pick = .none;
    ui.scroll(c, .{ .width = .fill, .height = .fill, .padding = .all(16), .gap = 12 });
    defer ui.end(c);

    var n: usize = 0;
    var warn: usize = 0;
    for (sessions) |s| {
        if (s.protocol != .ssh) continue;
        n += 1;
        if (s.monitor) |m| {
            var st: monitor.Stats = .{};
            if (m.read(&st) == .running and hot(&st)) warn += 1;
        }
    }
    ui.row(c, .{ .width = .fill, .gap = 8, .align_items = .center });
    ui.icon(c, "gauge.with.dots.needle.33percent", .{ .size = 16, .color = th.accent });
    ui.text(c, "Servers", .{ .size = 16, .weight = .semibold });
    ui.text(c, c.print("{d} open", .{n}), .{ .size = 12, .color = th.muted });
    if (warn > 0) ui.badge(c, c.print("{d} busy", .{warn}), th.danger);
    ui.end(c);

    // Three cards a row, fewer when the window is narrow.
    const per_row: usize = if (c.size.w < 900) 1 else if (c.size.w < 1300) 2 else 3;
    var in_row: usize = 0;
    for (sessions, 0..) |s, idx| {
        if (s.protocol != .ssh) continue;
        if (in_row == 0) ui.row(c, .{ .width = .fill, .gap = 12, .align_items = .stretch });
        ui.keyed(c, s.id);
        if (card(c, s, store)) pick = .{ .open = idx };
        in_row += 1;
        if (in_row == per_row) {
            ui.end(c);
            in_row = 0;
        }
    }
    if (in_row > 0) {
        // Empty places keep the cards the same width.
        while (in_row < per_row) : (in_row += 1) _ = c.leaf(.{ .width = .fill, .grow = 1 }, .none, null);
        ui.end(c);
    }
    if (n == 0) ui.text(c, "Connect to servers to see them here.", .{ .size = 13, .color = th.muted });
    return pick;
}

fn hot(st: *const monitor.Stats) bool {
    return st.cpu >= high or st.memPercent() >= high or st.diskPercent() >= high;
}

/// True when its Open was pressed.
fn card(c: *ui.Context, s: *Session, store: *Store) bool {
    const th = c.theme;
    var st: monitor.Stats = .{};
    const state: ?@import("monitor_tab.zig").State = if (s.monitor) |m| blk: {
        // The dashboard reads every server, not only the one shown.
        m.start();
        break :blk m.read(&st);
    } else null;
    const running = state != null and st.samples >= 2 and st.last != null;
    const busy = running and hot(&st);

    ui.column(c, .{ .width = .fill, .grow = 1, .padding = .all(14), .gap = 8, .radius = 10, .background = th.surface, .border = if (busy) th.danger else th.border, .clip = true });
    defer ui.end(c);

    ui.row(c, .{ .width = .fill, .gap = 8, .align_items = .center });
    const dot = switch (s.phase) {
        .connecting => th.warning,
        .failed => th.danger,
        .ready => if (s.retry_at != null) th.warning else if (s.ended()) th.muted else th.success,
    };
    _ = c.leaf(.{ .width = .{ .px = 8 }, .height = .{ .px = 8 }, .radius = 4, .background = dot }, .none, null);
    if (store.find(s.host_id)) |h| if (settings.labelColor(h.color)) |lc| {
        _ = c.leaf(.{ .width = .{ .px = 3 }, .height = .{ .px = 14 }, .radius = 2, .background = lc }, .none, null);
    };
    ui.column(c, .{ .grow = 1, .gap = 1 });
    ui.text(c, s.tabTitle(), .{ .size = 13, .weight = .semibold });
    const host = if (running) st.info.hostnameText() else "";
    ui.text(c, if (host.len > 0) c.print("{s} · {s}", .{ s.address, host }) else s.address, .{ .size = 11, .color = th.muted });
    ui.end(c);
    const open = ui.button(c, "Open", .{ .size = 11, .icon = "terminal", .variant = .ghost });
    ui.end(c);

    if (!running) {
        const why: []const u8 = switch (s.phase) {
            .connecting => "Connecting…",
            .failed => "Not connected",
            .ready => if (s.ended()) "Disconnected" else if (state) |x| switch (x) {
                .unsupported => "No /proc on this server: the monitor reads Linux servers.",
                .failed => "The server didn't let the monitor run a command.",
                else => "Reading the server's counters…",
            } else "Reading the server's counters…",
        };
        ui.text(c, why, .{ .size = 12, .color = th.muted, .wrap = true });
        return open.clicked;
    }

    const last = st.last.?;
    meter(c, "CPU", st.cpu, cpu_color, c.print("load {d:.2}", .{last.load[0]}));
    meter(c, "Memory", st.memPercent(), mem_color, c.print("{s} of {s}", .{
        format.size(c.alloc(), (last.mem_total_kb -| last.mem_avail_kb) * 1024),
        format.size(c.alloc(), last.mem_total_kb * 1024),
    }));
    meter(c, "Disk /", st.diskPercent(), disk_color, c.print("{s} free", .{format.size(c.alloc(), (last.disk_total_kb -| last.disk_used_kb) * 1024)}));

    if (st.samples >= 5) _ = ui.chart.lineChart(c, &.{.{ .name = "CPU", .values = &st.cpu_hist, .color = cpu_color }}, .{
        .height = 48,
        .min = 0,
        .max = 100,
        .ticks = 0,
        .grid = false,
        .legend = false,
        .curve = .monotone,
        .line_width = 1.5,
        .key = "cpu",
    });

    var ub: [32]u8 = undefined;
    var b1: [32]u8 = undefined;
    var b2: [32]u8 = undefined;
    ui.row(c, .{ .width = .fill, .gap = 10 });
    ui.text(c, c.print("up {s}", .{monitor.formatUptime(&ub, last.uptime_s)}), .{ .size = 11, .color = th.muted });
    if (st.info.cores > 0) ui.text(c, c.print("{d} cores", .{st.info.cores}), .{ .size = 11, .color = th.muted });
    ui.spacer(c);
    ui.text(c, c.print("↓ {s}  ↑ {s}", .{ monitor.formatRate(&b1, st.rx_rate), monitor.formatRate(&b2, st.tx_rate) }), .{ .size = 11, .color = th.muted });
    ui.end(c);
    return open.clicked;
}

/// A figure in %, its bar, and a note.
fn meter(c: *ui.Context, label: []const u8, percent: f64, color: ui.Color, note: []const u8) void {
    const th = c.theme;
    ui.keyed(c, label);
    ui.column(c, .{ .width = .fill, .gap = 3 });
    defer ui.end(c);
    ui.row(c, .{ .width = .fill, .gap = 6, .align_items = .center });
    ui.text(c, label, .{ .size = 11, .color = th.muted, .weight = .medium });
    ui.text(c, c.print("{d:.0}%", .{percent}), .{ .size = 12, .weight = .semibold, .color = if (percent >= high) th.danger else th.text });
    ui.spacer(c);
    ui.text(c, note, .{ .size = 11, .color = th.muted });
    ui.end(c);
    const frac: f32 = @floatCast(std.math.clamp(percent / 100, 0, 1));
    _ = c.open(.{ .direction = .row, .width = .fill, .height = .{ .px = 5 }, .radius = 3, .background = th.border, .clip = true }, null);
    // Two parts sharing the width: the filled one, then the rest.
    _ = c.leaf(.{ .width = .fill, .grow = frac, .height = .fill, .radius = 3, .background = if (percent >= high) th.danger else color }, .none, null);
    _ = c.leaf(.{ .width = .fill, .grow = 1 - frac, .height = .fill }, .none, null);
    c.end();
}
