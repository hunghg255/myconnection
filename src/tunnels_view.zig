//! The Tunnels tab of an SSH host: its port forwarding rules as a table,
//! each started and stopped on this connection, and the dialog that makes
//! or edits one. Rules are kept with the host; what runs ends with the tab.
const std = @import("std");
const myzig = @import("myzig");
const ui = myzig.ui;
const store_mod = @import("store.zig");
const Store = store_mod.Store;
const Forward = store_mod.Forward;
const ForwardKind = store_mod.ForwardKind;
const Session = @import("session.zig").Session;
const format = @import("format.zig");

const kind_labels = [_][]const u8{ "Local", "Remote", "Dynamic" };

pub const TunnelsView = struct {
    dialog: ui.OverlayState = .{},
    editing: u64 = 0,
    host_id: u64 = 0,
    kind: usize = 0,
    bind_host: ui.TextBuffer = .{},
    bind_port: ui.TextBuffer = .{},
    dest_host: ui.TextBuffer = .{},
    dest_port: ui.TextBuffer = .{},
    auto_start: bool = false,
    problem: []const u8 = "",
    delete_alert: ui.OverlayState = .{},
    delete_id: u64 = 0,
    /// The tab to start the rule just saved on, by its id; 0 for none.
    start_on: u64 = 0,

    pub fn startNew(v: *TunnelsView, host_id: u64, on: u64) void {
        v.editing = 0;
        v.host_id = host_id;
        v.kind = 0;
        v.bind_host.set("127.0.0.1");
        v.bind_port.set("");
        v.dest_host.set("127.0.0.1");
        v.dest_port.set("");
        v.auto_start = false;
        v.problem = "";
        v.start_on = on;
        v.dialog.show();
    }

    fn startEdit(v: *TunnelsView, f: Forward) void {
        v.editing = f.id;
        v.host_id = f.host_id;
        v.kind = @intFromEnum(f.kindOf());
        v.bind_host.set(f.bind_host);
        var b: [8]u8 = undefined;
        v.bind_port.set(std.fmt.bufPrint(&b, "{d}", .{f.bind_port}) catch "");
        v.dest_host.set(f.dest_host);
        v.dest_port.set(if (f.dest_port == 0) "" else std.fmt.bufPrint(&b, "{d}", .{f.dest_port}) catch "");
        v.auto_start = f.auto_start;
        v.problem = "";
        v.start_on = 0;
        v.dialog.show();
    }

    pub fn anyOpen(v: *const TunnelsView) bool {
        return v.dialog.open or v.delete_alert.open;
    }

    /// The tab's content. Fills its parent.
    pub fn view(v: *TunnelsView, c: *ui.Context, store: *Store, s: *Session) void {
        const th = c.theme;
        ui.scroll(c, .{ .width = .fill, .height = .fill, .padding = .all(14), .gap = 8 });
        defer ui.end(c);
        ui.row(c, .{ .width = .fill, .gap = 8, .align_items = .center });
        ui.icon(c, "arrow.triangle.branch", .{ .size = 15, .color = th.accent });
        ui.text(c, "Port forwarding", .{ .size = 15, .weight = .semibold });
        ui.spacer(c);
        if (ui.button(c, "Add Tunnel", .{ .icon = "plus", .size = 11, .variant = .primary }).clicked) v.startNew(s.host_id, s.id);
        ui.end(c);
        ui.text(c, "Tunnels run over this connection and stop when its tab closes. They listen on 127.0.0.1 unless you choose another address.", .{ .size = 12, .color = th.muted, .wrap = true });

        var any = false;
        for (store.forwards.items) |f| {
            if (f.host_id != s.host_id) continue;
            any = true;
            v.row(c, store, s, f);
        }
        if (!any) {
            const e = ui.empty(c, "No tunnels yet", "Reach a database or a web app on the server as if it ran here, or let the server reach one of yours.", .{});
            e.end();
        }
    }

    fn row(v: *TunnelsView, c: *ui.Context, store: *Store, s: *Session, f: Forward) void {
        const th = c.theme;
        ui.keyed(c, f.id);
        const kind = f.kindOf();
        const snap = if (s.tunnel(f.id)) |t| t.snapshot() else null;
        const status = if (snap) |x| x.status else .stopped;
        ui.row(c, .{ .width = .fill, .padding = .xy(12, 10), .gap = 10, .align_items = .center, .radius = 8, .background = th.surface, .border = th.border });
        defer ui.end(c);
        ui.column(c, .{ .width = .{ .px = 72 } });
        ui.badge(c, kind_labels[@intFromEnum(kind)], switch (kind) {
            .local => th.accent,
            .remote => ui.Color.hex(0x8b5cf6),
            .dynamic => ui.Color.hex(0x14b8a6),
        });
        ui.end(c);

        ui.column(c, .{ .width = .fill, .grow = 1, .gap = 2, .clip = true });
        const port = if (snap) |x| (if (x.port != 0) x.port else f.bind_port) else f.bind_port;
        switch (kind) {
            .local => {
                ui.text(c, c.print("{s}:{d}  →  {s}:{d}", .{ f.bind_host, port, f.dest_host, f.dest_port }), .{ .size = 13, .weight = .medium, .mono = true });
                ui.text(c, "Listens here; the server connects to the destination.", .{ .size = 11, .color = th.muted });
            },
            .remote => {
                ui.text(c, c.print("server {s}:{d}  →  {s}:{d}", .{ f.bind_host, port, f.dest_host, f.dest_port }), .{ .size = 13, .weight = .medium, .mono = true });
                ui.text(c, "The server listens; this computer connects to the destination.", .{ .size = 11, .color = th.muted });
            },
            .dynamic => {
                ui.text(c, c.print("SOCKS5 / HTTP proxy on {s}:{d}", .{ f.bind_host, port }), .{ .size = 13, .weight = .medium, .mono = true });
                ui.text(c, "Each connection goes where the app asks, from the server.", .{ .size = 11, .color = th.muted });
            },
        }
        statusLine(c, snap, f.auto_start);
        ui.end(c);

        const busy = status == .starting or status == .stopping;
        const running = status == .running or status == .starting;
        if (running) {
            if (ui.button(c, "Stop", .{ .icon = "stop.circle", .size = 11, .disabled = busy }).clicked) s.stopTunnel(f.id);
        } else {
            if (ui.button(c, "Start", .{ .icon = "play.fill", .size = 11, .variant = .primary, .disabled = busy or s.ended() }).clicked) {
                s.startTunnel(f) catch {};
            }
        }
        const edit = ui.button(c, "", .{ .icon = "pencil", .size = 10, .variant = .ghost });
        ui.tooltip(c, edit, "Edit (applies at the next start)");
        if (edit.clicked) v.startEdit(f);
        const del = ui.button(c, "", .{ .icon = "trash", .size = 10, .variant = .ghost });
        ui.tooltip(c, del, "Delete");
        if (del.clicked) {
            v.delete_id = f.id;
            v.delete_alert.show();
        }
        _ = store;
    }

    fn statusLine(c: *ui.Context, snap: ?@import("tunnel.zig").Snapshot, auto: bool) void {
        const th = c.theme;
        ui.row(c, .{ .gap = 6, .align_items = .center, .padding = .{ .top = 2 } });
        defer ui.end(c);
        const x = snap orelse {
            dot(c, th.muted);
            ui.text(c, if (auto) "Stopped · starts on connect" else "Stopped", .{ .size = 11, .color = th.muted });
            return;
        };
        switch (x.status) {
            .starting => {
                dot(c, th.warning);
                ui.text(c, "Starting…", .{ .size = 11, .color = th.muted });
            },
            .stopping => {
                dot(c, th.warning);
                ui.text(c, "Stopping…", .{ .size = 11, .color = th.muted });
            },
            .stopped => {
                dot(c, th.muted);
                ui.text(c, if (auto) "Stopped · starts on connect" else "Stopped", .{ .size = 11, .color = th.muted });
            },
            .failed => {
                dot(c, th.danger);
                ui.text(c, x.failure, .{ .size = 11, .color = th.danger, .wrap = x.failure.len > 70 });
            },
            .running => {
                dot(c, th.success);
                ui.text(c, c.print("Listening · {d} open · {d} total · ↑ {s} ↓ {s}", .{
                    x.open,                          x.total,
                    format.size(c.alloc(), x.up), format.size(c.alloc(), x.down),
                }), .{ .size = 11, .color = th.muted });
            },
        }
    }

    fn dot(c: *ui.Context, color: ui.Color) void {
        _ = c.leaf(.{ .width = .{ .px = 7 }, .height = .{ .px = 7 }, .radius = 4, .background = color }, .none, null);
    }

    /// The dialogs. Every frame, after the tabs. `sessions` are the open tabs,
    /// whose forwards of a deleted rule stop.
    pub fn dialogs(v: *TunnelsView, c: *ui.Context, store: *Store, sessions: []const *Session) void {
        switch (ui.alertDialog(c, &v.delete_alert, "Delete this tunnel?", "It stops in every tab where it runs.", &.{ "Cancel", "Delete" })) {
            .chosen => |b| if (b == 1) {
                for (sessions) |s| s.dropTunnel(v.delete_id);
                store.removeForward(v.delete_id);
            },
            else => {},
        }
        v.form(c, store, sessions);
    }

    fn field(c: *ui.Context, label: []const u8, buffer: *ui.TextBuffer, placeholder: []const u8) ui.TextFieldResult {
        ui.column(c, .{ .width = .fill, .gap = 3 });
        defer ui.end(c);
        ui.text(c, label, .{ .size = 11, .color = c.theme.muted });
        return ui.textField(c, buffer, .{ .width = .fill, .size = 13, .label = label, .placeholder = placeholder });
    }

    fn form(v: *TunnelsView, c: *ui.Context, store: *Store, sessions: []const *Session) void {
        const th = c.theme;
        const d = ui.dialog(c, &v.dialog, .{ .width = .{ .px = 460 } }) orelse return;
        defer d.end();
        ui.text(c, if (v.editing != 0) "Edit Tunnel" else "New Tunnel", .{ .size = 16, .weight = .semibold });
        const before = v.kind;
        if (ui.segmented(c, &kind_labels, &v.kind) and before != v.kind) {
            // The server's loopback is "localhost" to sshd.
            const bind = std.mem.trim(u8, v.bind_host.text(), " ");
            if (v.kind == 1 and std.mem.eql(u8, bind, "127.0.0.1")) v.bind_host.set("localhost");
            if (before == 1 and std.mem.eql(u8, bind, "localhost")) v.bind_host.set("127.0.0.1");
        }
        const kind: ForwardKind = @enumFromInt(v.kind);
        ui.text(c, switch (kind) {
            .local => "Like ssh -L. A port on this computer leads to a host and port as the server reaches them: a database on the server's 127.0.0.1, or a machine on its private network.",
            .remote => "Like ssh -R. A port on the server leads to a host and port as this computer reaches them, so the server can use something that runs here.",
            .dynamic => "Like ssh -D. A SOCKS5 and HTTP CONNECT proxy on this computer: apps set to use it go out from the server.",
        }, .{ .size = 12, .color = th.muted, .wrap = true });

        ui.row(c, .{ .width = .fill, .gap = 8 });
        ui.column(c, .{ .grow = 1, .width = .fill });
        const a = field(c, if (kind == .remote) "Listen on the server, address" else "Listen on this computer, address", &v.bind_host, if (kind == .remote) "localhost" else "127.0.0.1");
        ui.end(c);
        ui.column(c, .{ .width = .{ .px = 96 } });
        const b = field(c, "Port", &v.bind_port, if (kind == .dynamic) "1080" else "8080");
        ui.end(c);
        ui.end(c);
        const bind = std.mem.trim(u8, v.bind_host.text(), " ");
        const loopback = bind.len == 0 or std.mem.eql(u8, bind, "127.0.0.1") or std.mem.eql(u8, bind, "localhost") or std.mem.eql(u8, bind, "::1");
        if (!loopback) {
            ui.row(c, .{ .width = .fill, .gap = 6, .align_items = .center });
            ui.icon(c, "exclamationmark.triangle", .{ .size = 12, .color = th.warning });
            ui.text(c, if (kind == .remote) "Other machines may reach this port on the server, if its sshd allows it (GatewayPorts)." else "Other machines on your network can use this tunnel.", .{ .size = 11, .color = th.warning, .wrap = true });
            ui.end(c);
        }
        var e: ui.TextFieldResult = .{};
        var g: ui.TextFieldResult = .{};
        if (kind != .dynamic) {
            ui.row(c, .{ .width = .fill, .gap = 8 });
            ui.column(c, .{ .grow = 1, .width = .fill });
            e = field(c, if (kind == .local) "Destination, as the server reaches it" else "Destination, as this computer reaches it", &v.dest_host, "127.0.0.1");
            ui.end(c);
            ui.column(c, .{ .width = .{ .px = 96 } });
            g = field(c, "Port", &v.dest_port, "5432");
            ui.end(c);
            ui.end(c);
        }
        _ = ui.checkbox(c, "Start when the host connects", &v.auto_start);
        if (v.problem.len > 0) ui.text(c, v.problem, .{ .size = 12, .color = th.danger, .wrap = true });

        ui.row(c, .{ .width = .fill, .gap = 8, .justify = .end });
        if (ui.button(c, "Cancel", .{ .size = 12 }).clicked) v.dialog.close();
        const save = ui.button(c, if (v.start_on != 0) "Save and Start" else "Save", .{ .size = 12, .variant = .primary }).clicked;
        ui.end(c);
        if (save or a.submitted or b.submitted or e.submitted or g.submitted) v.commit(store, kind, sessions);
    }

    fn parsePort(text: []const u8) ?u16 {
        const p = std.fmt.parseInt(u16, std.mem.trim(u8, text, " "), 10) catch return null;
        return if (p == 0) null else p;
    }

    fn commit(v: *TunnelsView, store: *Store, kind: ForwardKind, sessions: []const *Session) void {
        const bind_port = parsePort(v.bind_port.text()) orelse {
            v.problem = "The port to listen on is a number from 1 to 65535.";
            return;
        };
        var bind = std.mem.trim(u8, v.bind_host.text(), " ");
        if (bind.len == 0) bind = if (kind == .remote) "localhost" else "127.0.0.1";
        var f: Forward = .{ .id = v.editing, .host_id = v.host_id, .kind = @tagName(kind), .bind_host = bind, .bind_port = bind_port, .auto_start = v.auto_start };
        if (kind != .dynamic) {
            f.dest_host = std.mem.trim(u8, v.dest_host.text(), " ");
            if (f.dest_host.len == 0) {
                v.problem = "Enter the destination's address.";
                return;
            }
            f.dest_port = parsePort(v.dest_port.text()) orelse {
                v.problem = "The destination's port is a number from 1 to 65535.";
                return;
            };
        }
        if (kind != .remote and std.mem.eql(u8, bind, "localhost")) f.bind_host = "127.0.0.1";
        const id = store.putForward(f) catch {
            v.problem = "Couldn't save the tunnel.";
            return;
        };
        for (sessions) |s| if (s.id == v.start_on) if (store.findForward(id)) |saved| s.startTunnel(saved.*) catch {};
        v.dialog.close();
    }

    /// Starts the rules marked to start with their host, on each SSH tab that
    /// just became ready, unless another tab of that host runs them already
    /// (two tabs can't listen on one port). Main thread, every frame.
    pub fn autoStart(store: *Store, sessions: []const *Session) void {
        for (sessions) |s| {
            if (s.tunnels_started or s.phase != .ready or s.protocol != .ssh) continue;
            s.tunnels_started = true;
            for (store.forwards.items) |f| {
                if (f.host_id != s.host_id or !f.auto_start) continue;
                const elsewhere = for (sessions) |o| {
                    if (o != s and o.host_id == s.host_id) if (o.tunnel(f.id)) |t| if (t.active()) break true;
                } else false;
                if (!elsewhere) s.startTunnel(f) catch {};
            }
        }
    }
};
