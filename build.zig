const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    // Set by `myzig build`: release builds without debug information, and
    // Windows' icon, manifest and version information.
    const strip = b.option(bool, "strip", "Strip debug information");
    const win32_res = b.option([]const u8, "win32-res", "A compiled resource file (.res) to link on Windows");

    // The protocols, with no UI: std alone, so their tests are quick.
    const ssh = b.createModule(.{ .root_source_file = b.path("src/ssh/ssh.zig"), .target = target, .optimize = optimize });
    const ssh_tests = b.addTest(.{ .root_module = ssh });
    const files = b.createModule(.{
        .root_source_file = b.path("src/files.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "ssh", .module = ssh }},
    });
    const files_tests = b.addTest(.{ .root_module = files });
    const test_step = b.step("test", "Run the tests");
    test_step.dependOn(&b.addRunArtifact(ssh_tests).step);
    test_step.dependOn(&b.addRunArtifact(files_tests).step);

    // Checks against a real server (tools/README.md).
    const e2e = b.addExecutable(.{ .name = "e2e", .root_module = b.createModule(.{
        .root_source_file = b.path("tools/e2e_ssh.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{ .{ .name = "ssh", .module = ssh }, .{ .name = "files", .module = files } },
    }) });
    const run_e2e = b.addRunArtifact(e2e);
    run_e2e.addPassthruArgs();
    run_e2e.has_side_effects = true;
    b.step("e2e", "Check the protocols against a real server").dependOn(&run_e2e.step);

    // The app.
    const myzig_dep = b.dependency("myzig", .{ .target = target, .optimize = optimize });
    const myzig = myzig_dep.module("myzig");
    const mainthread = b.dependency("mainthread", .{ .target = target, .optimize = optimize }).module("mainthread");
    const terminal = b.dependency("myzig_terminal", .{ .target = target, .optimize = optimize }).module("terminal");
    const root = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .imports = &.{
            .{ .name = "myzig", .module = myzig },
            .{ .name = "mainthread", .module = mainthread },
            .{ .name = "terminal", .module = terminal },
            .{ .name = "ssh", .module = ssh },
            .{ .name = "files", .module = files },
        },
    });
    if (win32_res) |res| if (target.result.os.tag == .windows) root.addObjectFile(.{ .cwd_relative = res });

    const exe = b.addExecutable(.{ .name = "myconnection", .root_module = root });
    if (b.option(bool, "windows-gui", "A Windows app without a console") orelse false) exe.subsystem = .windows;
    b.installArtifact(exe);

    const run = b.addRunArtifact(exe);
    run.addPassthruArgs();
    b.step("run", "Run the app").dependOn(&run.step);

    const app_tests = b.addTest(.{ .root_module = root });
    test_step.dependOn(&b.addRunArtifact(app_tests).step);
}
