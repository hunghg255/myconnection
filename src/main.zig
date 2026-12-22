//! myconnection: a native client for your servers, in Zig on myzig. Saved
//! hosts that connect with a click, terminals over SSH, and files over SFTP,
//! SCP and FTP.
//!
//!     zig build run
//!     zig-out/bin/myconnection --myzig-snapshot=shot.png
const std = @import("std");
const myzig = @import("myzig");
const App = @import("app.zig").App;
const store_mod = @import("store.zig");
const wake = @import("wake.zig");
const widgets = @import("widgets.zig");

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const app = try myzig.App.create(init, .{ .name = "myconnection" });
    defer app.destroy();
    try wake.init(init.io);
    myzig.ui.app_icons.* = widgets.appIcon;
    if (app.headless()) store_mod.secret_service = "myconnection-test";

    const data_dir = myzig.appPath(gpa, .data, "myconnection") catch null;
    defer if (data_dir) |d| gpa.free(d);
    const store_path = if (data_dir) |d| try std.fs.path.join(gpa, &.{ d, "hosts.json" }) else null;
    defer if (store_path) |p| gpa.free(p);

    const home = init.environ_map.get("HOME") orelse init.environ_map.get("USERPROFILE");
    @import("keys.zig").home = home;
    @import("keys.zig").auth_sock = init.environ_map.get("SSH_AUTH_SOCK");
    const ssh_config = if (home) |h| try std.fs.path.join(gpa, &.{ h, ".ssh", "config" }) else null;
    defer if (ssh_config) |p| gpa.free(p);

    var state: App = .{ .gpa = gpa, .io = init.io, .store = .init(gpa, init.io, store_path), .platform = app, .ssh_config_path = ssh_config };
    defer state.deinit();
    state.store.load();
    app.setAppearance(state.store.prefs.appearance);

    const win = try app.newWindow(.{
        .title = "myconnection",
        .width = 1180,
        .height = 740,
        .min_width = 760,
        .min_height = 460,
        .content = .{ .view = .init(&state, App.view) },
        .on_drop = .of(&state, App.dropped),
    });
    state.window = win;
    wake.setWindow(win);
    try app.run();
    wake.setWindow(null);
}

test {
    _ = @import("store.zig");
    _ = @import("format.zig");
    _ = @import("browser.zig");
    _ = @import("settings.zig");
    _ = @import("monitor.zig");
    _ = @import("sshconfig.zig");
    _ = @import("proxy.zig");
    _ = @import("tunnel.zig");
    _ = @import("keys.zig");
    _ = @import("remote_edit.zig");
    _ = @import("term_tab.zig");
    _ = @import("session.zig");
    _ = @import("importers.zig");
    _ = @import("backup.zig");
    _ = @import("term_search.zig");
    _ = @import("session_log.zig");
    _ = @import("widgets.zig");
}
