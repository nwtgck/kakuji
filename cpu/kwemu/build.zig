// SPDX-License-Identifier: GPL-2.0-or-later
// Native library build adapted from unkernel's build.zig.
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>

const std = @import("std");

pub fn build(b: *std.Build) void {
    const upstream = b.option([]const u8, "upstream", "Path to the pinned unkernel source").?;
    const target = b.standardTargetOptions(.{});
    const optimize: std.builtin.OptimizeMode = .ReleaseFast;
    const header = b.addTranslateC(.{
        .root_source_file = .{ .cwd_relative = b.pathJoin(&.{ upstream, "include/kw_emu.h" }) },
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    const options = b.addOptions();
    options.addOption(bool, "a64_ref", false);
    options.addOption(u32, "a64_fuzz", 0);
    options.addOption(u64, "a64_fuzz_seed", 1);
    options.addOption(bool, "stats", false);
    options.addOption(bool, "jit", false);
    options.addOption(u32, "jit_threshold", 131072);
    options.addOption(u32, "jit_grow", 32768);
    options.addOption(u32, "jit_chain_grow_shift", 0);
    const module = b.createModule(.{
        .root_source_file = .{ .cwd_relative = b.pathJoin(&.{ upstream, "src/libkwemu.zig" }) },
        .target = target,
        .optimize = optimize,
        .single_threaded = true,
        .stack_protector = false,
        .strip = true,
        .imports = &.{
            .{ .name = "kw_h", .module = header.createModule() },
            .{ .name = "kwemu_options", .module = options.createModule() },
        },
    });
    b.installArtifact(b.addLibrary(.{ .name = "kwemu", .linkage = .static, .root_module = module }));
}
