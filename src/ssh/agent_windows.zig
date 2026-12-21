//! SSH agents on Windows: a named pipe (the OpenSSH Authentication Agent
//! service's, or one `SSH_AUTH_SOCK` names), and Pageant, which takes a
//! request in shared memory named in a WM_COPYDATA message (as PuTTY's own
//! client does it).
const std = @import("std");
const w = std.os.windows;

pub const openssh_pipe = "\\\\.\\pipe\\openssh-ssh-agent";

const HANDLE = w.HANDLE;
const DWORD = u32;
const WINBOOL = c_int;

extern "kernel32" fn CreateFileW(name: [*:0]const u16, access: DWORD, share: DWORD, sa: ?*anyopaque, disposition: DWORD, flags: DWORD, template: ?HANDLE) callconv(.winapi) HANDLE;
extern "kernel32" fn ReadFile(h: HANDLE, buf: [*]u8, n: DWORD, read: *DWORD, overlapped: ?*anyopaque) callconv(.winapi) WINBOOL;
extern "kernel32" fn WriteFile(h: HANDLE, buf: [*]const u8, n: DWORD, written: *DWORD, overlapped: ?*anyopaque) callconv(.winapi) WINBOOL;
extern "kernel32" fn CloseHandle(h: HANDLE) callconv(.winapi) WINBOOL;
extern "kernel32" fn GetCurrentProcess() callconv(.winapi) HANDLE;
extern "kernel32" fn GetCurrentThreadId() callconv(.winapi) DWORD;
extern "kernel32" fn CreateFileMappingA(file: HANDLE, sa: ?*SecurityAttributes, protect: DWORD, size_high: DWORD, size_low: DWORD, name: [*:0]const u8) callconv(.winapi) ?HANDLE;
extern "kernel32" fn MapViewOfFile(mapping: HANDLE, access: DWORD, off_high: DWORD, off_low: DWORD, n: usize) callconv(.winapi) ?[*]u8;
extern "kernel32" fn UnmapViewOfFile(base: *const anyopaque) callconv(.winapi) WINBOOL;
extern "user32" fn FindWindowA(class: [*:0]const u8, title: [*:0]const u8) callconv(.winapi) ?*anyopaque;
extern "user32" fn SendMessageA(hwnd: *anyopaque, msg: u32, wparam: usize, lparam: isize) callconv(.winapi) isize;
extern "advapi32" fn OpenProcessToken(process: HANDLE, access: DWORD, token: *HANDLE) callconv(.winapi) WINBOOL;
extern "advapi32" fn GetTokenInformation(token: HANDLE, class: c_int, info: ?*anyopaque, len: DWORD, ret: *DWORD) callconv(.winapi) WINBOOL;
extern "advapi32" fn InitializeSecurityDescriptor(sd: *anyopaque, revision: DWORD) callconv(.winapi) WINBOOL;
extern "advapi32" fn SetSecurityDescriptorOwner(sd: *anyopaque, owner: ?*anyopaque, defaulted: WINBOOL) callconv(.winapi) WINBOOL;

const SecurityAttributes = extern struct {
    length: DWORD,
    descriptor: ?*anyopaque,
    inherit: WINBOOL,
};

const CopyData = extern struct {
    data: usize,
    size: DWORD,
    ptr: ?*const anyopaque,
};

const generic_read = 0x80000000;
const generic_write = 0x40000000;
const open_existing = 3;
const page_readwrite = 0x04;
const file_map_write = 0x0002;
const wm_copydata = 0x004A;
const token_query = 0x0008;
const token_user = 1;
const agent_copydata_id = 0x804e50ba;
const max_message = @import("agent.zig").max_message;

/// One request over a pipe: length, body; then the reply's.
pub fn overPipe(gpa: std.mem.Allocator, path: []const u8, body: []const u8) ![]u8 {
    var wide: [260:0]u16 = undefined;
    const n = std.unicode.wtf8ToWtf16Le(&wide, path) catch return error.AgentUnavailable;
    if (n >= wide.len) return error.AgentUnavailable;
    wide[n] = 0;
    const h = CreateFileW(wide[0..n :0], generic_read | generic_write, 0, null, open_existing, 0, null);
    if (h == w.INVALID_HANDLE_VALUE) return error.AgentUnavailable;
    defer _ = CloseHandle(h);
    var len: [4]u8 = undefined;
    std.mem.writeInt(u32, &len, @intCast(body.len), .big);
    try writeAll(h, &len);
    try writeAll(h, body);
    try readAll(h, &len);
    const size = std.mem.readInt(u32, &len, .big);
    if (size == 0 or size > max_message) return error.BadAgentReply;
    const out = try gpa.alloc(u8, size);
    errdefer gpa.free(out);
    try readAll(h, out);
    return out;
}

fn writeAll(h: HANDLE, bytes: []const u8) !void {
    var done: usize = 0;
    while (done < bytes.len) {
        var n: DWORD = 0;
        if (WriteFile(h, bytes[done..].ptr, @intCast(bytes.len - done), &n, null) == 0 or n == 0) return error.AgentUnavailable;
        done += n;
    }
}

fn readAll(h: HANDLE, buf: []u8) !void {
    var done: usize = 0;
    while (done < buf.len) {
        var n: DWORD = 0;
        if (ReadFile(h, buf[done..].ptr, @intCast(buf.len - done), &n, null) == 0 or n == 0) return error.BadAgentReply;
        done += n;
    }
}

/// One request to Pageant: written to a file mapping that this user owns
/// (Pageant checks), named in a WM_COPYDATA message; the reply comes back in
/// the same memory.
pub fn overPageant(gpa: std.mem.Allocator, body: []const u8) ![]u8 {
    const hwnd = FindWindowA("Pageant", "Pageant") orelse return error.AgentUnavailable;
    if (body.len + 4 > max_message) return error.BadAgentReply;

    var sd: [64]u8 align(8) = undefined;
    var sid_buf: [256]u8 align(8) = undefined;
    var sa: SecurityAttributes = .{ .length = @sizeOf(SecurityAttributes), .descriptor = null, .inherit = 0 };
    if (userSid(&sid_buf)) |sid| {
        if (InitializeSecurityDescriptor(&sd, 1) != 0 and SetSecurityDescriptorOwner(&sd, sid, 0) != 0) sa.descriptor = &sd;
    }

    var name_buf: [40]u8 = undefined;
    const printed = std.fmt.bufPrint(&name_buf, "PageantRequest{x:0>8}\x00", .{GetCurrentThreadId()}) catch unreachable;
    const name: [:0]const u8 = printed[0 .. printed.len - 1 :0];
    const mapping = CreateFileMappingA(w.INVALID_HANDLE_VALUE, &sa, page_readwrite, 0, max_message, name) orelse return error.AgentUnavailable;
    defer _ = CloseHandle(mapping);
    const view = MapViewOfFile(mapping, file_map_write, 0, 0, 0) orelse return error.AgentUnavailable;
    defer _ = UnmapViewOfFile(view);
    const mem = view[0..max_message];
    std.mem.writeInt(u32, mem[0..4], @intCast(body.len), .big);
    @memcpy(mem[4..][0..body.len], body);

    var cds: CopyData = .{ .data = agent_copydata_id, .size = @intCast(name.len + 1), .ptr = name.ptr };
    // Waits while Pageant asks the user, for a key it confirms.
    if (SendMessageA(hwnd, wm_copydata, 0, @bitCast(@intFromPtr(&cds))) <= 0) return error.AgentRefused;
    const size = std.mem.readInt(u32, mem[0..4], .big);
    if (size == 0 or size > max_message - 4) return error.BadAgentReply;
    return gpa.dupe(u8, mem[4..][0..size]);
}

/// This process's user's SID, in `buf`.
fn userSid(buf: *align(8) [256]u8) ?*anyopaque {
    var token: HANDLE = undefined;
    if (OpenProcessToken(GetCurrentProcess(), token_query, &token) == 0) return null;
    defer _ = CloseHandle(token);
    var len: DWORD = 0;
    if (GetTokenInformation(token, token_user, buf, buf.len, &len) == 0) return null;
    // TOKEN_USER starts with a SID_AND_ATTRIBUTES: the SID's pointer first.
    const p: *const ?*anyopaque = @ptrCast(buf);
    return p.*;
}
