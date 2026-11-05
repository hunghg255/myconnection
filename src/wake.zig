//! Background threads tell the window something changed. Nothing polls: a
//! redraw is posted to the main thread, where the view reads the new state.
const std = @import("std");
const myzig = @import("myzig");
const mainthread = @import("mainthread");

var window: ?*myzig.Window = null;
var pending: std.atomic.Value(bool) = .init(false);
var io_: ?std.Io = null;
var last_ms: std.atomic.Value(i64) = .init(0);

/// How often `progress` redraws: enough for a progress bar to move.
const progress_ms = 100;

pub fn init(io: std.Io) !void {
    io_ = io;
    try mainthread.init();
}

pub fn setWindow(w: ?*myzig.Window) void {
    window = w;
}

fn run(_: ?*anyopaque) callconv(.c) void {
    pending.store(false, .release);
    if (window) |w| w.redraw();
}

/// Redraws soon; any number of calls before it happens make one redraw. Any
/// thread.
pub fn post() void {
    if (pending.swap(true, .acq_rel)) return;
    if (!mainthread.post(null, run)) pending.store(false, .release);
}

/// `post`, for what happens many times a second.
pub fn progress() void {
    const io = io_ orelse return;
    const now = std.Io.Timestamp.now(io, .awake).toMilliseconds();
    const last = last_ms.load(.monotonic);
    if (now - last < progress_ms) return;
    last_ms.store(now, .monotonic);
    post();
}
