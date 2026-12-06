// SPDX-License-Identifier: BSD-2-Clause

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.addModule("fluxion_session", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // The rendezvous server, a program of its own: `zig build rendezvous`.
    const rendezvous = b.addExecutable(.{ .name = "fluxion-rendezvous", .root_module = b.createModule(.{
        .root_source_file = b.path("src/rendezvous_main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fluxion_session", .module = mod }},
    }) });
    b.installArtifact(rendezvous);
    b.step("rendezvous", "Build the rendezvous server").dependOn(&b.addInstallArtifact(rendezvous, .{}).step);

    const tests = b.addTest(.{ .name = "fluxion-session-tests", .root_module = mod });
    b.step("test", "Run the tests").dependOn(&b.addRunArtifact(tests).step);

    // zig build bench [-- --out session.json]: packing, sealing, joining and
    // a server's tick timed, written as fluxion-bench-v1 when asked. Always
    // optimised, the library too: an imported module keeps its own mode, so
    // it gets a copy built the bench's way.
    const bench_optimize: std.lang.Optimize = if (optimize == .debug) .fast else optimize;
    const bench_lib = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = bench_optimize,
    });
    const bench = b.addExecutable(.{ .name = "fluxion-session-bench", .root_module = b.createModule(.{
        .root_source_file = b.path("bench/bench.zig"),
        .target = target,
        .optimize = bench_optimize,
        .imports = &.{.{ .name = "fluxion_session", .module = bench_lib }},
    }) });
    const run_bench = b.addRunArtifact(bench);
    run_bench.addPassthruArgs();
    b.step("bench", "Time packing, sealing, joining and a server's tick").dependOn(&run_bench.step);
}
