const std = @import("std");

// Although this function looks imperative, it does not perform the build
// directly and instead it mutates the build graph (`b`) that will be then
// executed by an external runner. The functions in `std.Build` implement a DSL
// for defining build steps and express dependencies between them, allowing the
// build runner to parallelize the build automatically (and the cache system to
// know when a step doesn't need to be re-run).
pub fn build(b: *std.Build) void {
    // Standard target options allow the person running `zig build` to choose
    // what target to build for. Here we do not override the defaults, which
    // means any target is allowed, and the default is native. Other options
    // for restricting supported target set are available.
    const target = b.standardTargetOptions(.{});
    // Standard optimization options allow the person running `zig build` to select
    // between Debug, ReleaseSafe, ReleaseFast, and ReleaseSmall. Here we do not
    // set a preferred release mode, allowing the user to decide how to optimize.
    const optimize = b.standardOptimizeOption(.{});
    // It's also possible to define more custom flags to toggle optional features
    // of this build script using `b.option()`. All defined flags (including
    // target and optimize options) will be listed when running `zig build --help`
    // in this directory.

    // This creates a module, which represents a collection of source files alongside
    // some compilation options, such as optimization mode and linked system libraries.
    // Zig modules are the preferred way of making Zig code available to consumers.
    // addModule defines a module that we intend to make available for importing
    // to our consumers. We must give it a name because a Zig package can expose
    // multiple modules and consumers will need to be able to specify which
    // module they want to access.
    const mod = b.addModule("aegis_raf", .{
        // The root source file is the "entry point" of this module. Users of
        // this module will only be able to access public declarations contained
        // in this file, which means that if you have declarations that you
        // intend to expose to consumers that were defined in other files part
        // of this module, you will have to make sure to re-export them from
        // the root file.
        .root_source_file = b.path("src/root.zig"),
        // Later on we'll use this module as the root module of a test executable
        // which requires us to specify a target.
        .target = target,
        .optimize = optimize,
    });

    // Here we define an executable. An executable needs to have a root module
    // which needs to expose a `main` function. While we could add a main function
    // to the module defined above, it's sometimes preferable to split business
    // logic and the CLI into two separate modules.
    //
    // If your goal is to create a Zig library for others to use, consider if
    // it might benefit from also exposing a CLI tool. A parser library for a
    // data serialization format could also bundle a CLI syntax checker, for example.
    //
    // If instead your goal is to create an executable, consider if users might
    // be interested in also being able to embed the core functionality of your
    // program in their own executable in order to avoid the overhead involved in
    // subprocessing your CLI tool.
    //
    // If neither case applies to you, feel free to delete the declaration you
    // don't need and to put everything under a single module.
    const exe = b.addExecutable(.{
        .name = "aegis_raf",
        .root_module = b.createModule(.{
            // b.createModule defines a new module just like b.addModule but,
            // unlike b.addModule, it does not expose the module to consumers of
            // this package, which is why in this case we don't have to give it a name.
            .root_source_file = b.path("src/main.zig"),
            // Target and optimization levels must be explicitly wired in when
            // defining an executable or library (in the root module), and you
            // can also hardcode a specific target for an executable or library
            // definition if desireable (e.g. firmware for embedded devices).
            .target = target,
            .optimize = optimize,
            // List of modules available for import in source files part of the
            // root module.
            .imports = &.{
                // Here "aegis_raf" is the name you will use in your source code to
                // import this module (e.g. `@import("aegis_raf")`). The name is
                // repeated because you are allowed to rename your imports, which
                // can be extremely useful in case of collisions (which can happen
                // importing modules from different packages).
                .{ .name = "aegis_raf", .module = mod },
            },
        }),
    });

    // This declares intent for the executable to be installed into the
    // install prefix when running `zig build` (i.e. when executing the default
    // step). By default the install prefix is `zig-out/` but can be overridden
    // by passing `--prefix` or `-p`.
    b.installArtifact(exe);

    // This creates a top level step. Top level steps have a name and can be
    // invoked by name when running `zig build` (e.g. `zig build run`).
    // This will evaluate the `run` step rather than the default step.
    // For a top level step to actually do something, it must depend on other
    // steps (e.g. a Run step, as we will see in a moment).
    const run_step = b.step("run", "Run the app");

    // This creates a RunArtifact step in the build graph. A RunArtifact step
    // invokes an executable compiled by Zig. Steps will only be executed by the
    // runner if invoked directly by the user (in the case of top level steps)
    // or if another step depends on it, so it's up to you to define when and
    // how this Run step will be executed. In our case we want to run it when
    // the user runs `zig build run`, so we create a dependency link.
    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);

    // By making the run step depend on the default step, it will be run from the
    // installation directory rather than directly from within the cache directory.
    run_cmd.step.dependOn(b.getInstallStep());

    // This allows the user to pass arguments to the application in the build
    // command itself, like this: `zig build run -- arg1 arg2 etc`
    run_cmd.addPassthruArgs();

    // Creates an executable that will run `test` blocks from the provided module.
    // Here `mod` needs to define a target, which is why earlier we made sure to
    // set the releative field.
    const mod_tests = b.addTest(.{
        .root_module = mod,
    });

    // A run step that will run the test executable.
    const run_mod_tests = b.addRunArtifact(mod_tests);

    // Creates an executable that will run `test` blocks from the executable's
    // root module. Note that test executables only test one module at a time,
    // hence why we have to create two separate ones.
    const exe_tests = b.addTest(.{
        .root_module = exe.root_module,
    });

    // A run step that will run the second test executable.
    const run_exe_tests = b.addRunArtifact(exe_tests);

    // A top level step for running all tests. dependOn can be called multiple
    // times and since the two run steps do not depend on one another, this will
    // make the two of them run in parallel.
    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_exe_tests.step);

    // Optional cross-check against the libaegis C reference implementation.
    // It builds libaegis's RAF sources directly, exposes them to Zig through
    // translate-c, and runs src/interop_test.zig against both implementations.
    // This only activates when libaegis is checked out as a sibling directory.
    //
    // It is not part of the default `test` step, since it depends on that
    // external checkout. Run it with `zig build test-interop`.
    interop: {
        const libaegis_root = std.Io.Dir.cwd().realPathFileAlloc(b.graph.io, "../libaegis", b.allocator) catch break :interop;
        const aegis_h_path = b.pathJoin(&.{ libaegis_root, "src/include/aegis.h" });

        const libaegis_lib = b.addLibrary(.{
            .name = "aegis",
            .linkage = .static,
            .root_module = b.createModule(.{
                .target = target,
                .optimize = .ReleaseFast,
                .link_libc = true,
            }),
        });
        libaegis_lib.root_module.addIncludePath(.{ .cwd_relative = b.pathJoin(&.{ libaegis_root, "src/include" }) });

        const relative_sources = [_][]const u8{
            "src/aegis128l/aegis128l_aesni.c",
            "src/aegis128l/aegis128l_altivec.c",
            "src/aegis128l/aegis128l_neon_aes.c",
            "src/aegis128l/aegis128l_neon_sha3.c",
            "src/aegis128l/aegis128l_soft.c",
            "src/aegis128l/aegis128l.c",

            "src/aegis128x2/aegis128x2_aesni.c",
            "src/aegis128x2/aegis128x2_altivec.c",
            "src/aegis128x2/aegis128x2_avx2.c",
            "src/aegis128x2/aegis128x2_neon_aes.c",
            "src/aegis128x2/aegis128x2_soft.c",
            "src/aegis128x2/aegis128x2.c",

            "src/aegis128x4/aegis128x4_aesni.c",
            "src/aegis128x4/aegis128x4_altivec.c",
            "src/aegis128x4/aegis128x4_avx2.c",
            "src/aegis128x4/aegis128x4_avx512.c",
            "src/aegis128x4/aegis128x4_neon_aes.c",
            "src/aegis128x4/aegis128x4_soft.c",
            "src/aegis128x4/aegis128x4.c",

            "src/aegis256/aegis256_aesni.c",
            "src/aegis256/aegis256_altivec.c",
            "src/aegis256/aegis256_neon_aes.c",
            "src/aegis256/aegis256_soft.c",
            "src/aegis256/aegis256.c",

            "src/aegis256x2/aegis256x2_aesni.c",
            "src/aegis256x2/aegis256x2_altivec.c",
            "src/aegis256x2/aegis256x2_avx2.c",
            "src/aegis256x2/aegis256x2_neon_aes.c",
            "src/aegis256x2/aegis256x2_soft.c",
            "src/aegis256x2/aegis256x2.c",

            "src/aegis256x4/aegis256x4_aesni.c",
            "src/aegis256x4/aegis256x4_altivec.c",
            "src/aegis256x4/aegis256x4_avx2.c",
            "src/aegis256x4/aegis256x4_avx512.c",
            "src/aegis256x4/aegis256x4_avx512vl.c",
            "src/aegis256x4/aegis256x4_neon_aes.c",
            "src/aegis256x4/aegis256x4_soft.c",
            "src/aegis256x4/aegis256x4.c",

            "src/common/common.c",
            "src/common/cpu.c",
            "src/common/keccak.c",
            "src/common/softaes.c",

            "src/raf/raf.c",
            "src/raf/raf_aegis128l.c",
            "src/raf/raf_aegis128x2.c",
            "src/raf/raf_aegis128x4.c",
            "src/raf/raf_aegis256.c",
            "src/raf/raf_aegis256x2.c",
            "src/raf/raf_aegis256x4.c",
            "src/raf/raf_kdf.c",
            "src/raf/raf_merkle.c",
        };
        for (relative_sources) |rel| {
            libaegis_lib.root_module.addCSourceFile(.{
                .file = .{ .cwd_relative = b.pathJoin(&.{ libaegis_root, rel }) },
                .flags = &.{"-std=c99"},
            });
        }

        const interop_step = b.step("test-interop", "Cross-check wire format against the libaegis C implementation (needs a sibling libaegis checkout)");

        const aegis_c_mod = if (@hasDecl(std.Build, "addTranslateC")) c: {
            const aegis_h = b.addTranslateC(.{
                .root_source_file = .{ .cwd_relative = aegis_h_path },
                .target = target,
                .optimize = .Debug,
            });
            aegis_h.addIncludePath(.{ .cwd_relative = b.pathJoin(&.{ libaegis_root, "src/include" }) });
            break :c aegis_h.createModule();
        } else c: {
            const dep = b.dependencyStep(interop_step, "translate_c", .{}) orelse break :interop;
            const translate_c = lazyImportTranslateC() orelse break :interop;
            const aegis_h: translate_c.Translator = .init(b, dep, .{
                .c_source_file = .{ .cwd_relative = aegis_h_path },
                .target = target,
                .optimize = .Debug,
                .default_init = true,
            });
            aegis_h.addIncludePath(.{ .cwd_relative = b.pathJoin(&.{ libaegis_root, "src/include" }) });
            break :c aegis_h.mod;
        };

        const interop_tests = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/interop_test.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "aegis_c", .module = aegis_c_mod },
                    .{ .name = "aegis_raf", .module = mod },
                },
            }),
        });
        interop_tests.root_module.linkLibrary(libaegis_lib);
        const run_interop_tests = b.addRunArtifact(interop_tests);
        interop_step.dependOn(&run_interop_tests.step);
    }

    // Just like flags, top level steps are also listed in the `--help` menu.
    //
    // The Zig build system is entirely implemented in userland, which means
    // that it cannot hook into private compiler APIs. All compilation work
    // orchestrated by the build system will result in other Zig compiler
    // subcommands being invoked with the right flags defined. You can observe
    // these invocations when one fails (or you pass a flag to increase
    // verbosity) to validate assumptions and diagnose problems.
    //
    // Lastly, the Zig build system is relatively simple and self-contained,
    // and reading its source code will allow you to master it.
}

// Same as b.lazyImport(@This(), "translate_c"), except that it also works when
// this package is used as a dependency.
// Zig 0.18's lazyImport() returns the wrong build.zig in that case:
// https://codeberg.org/ziglang/zig/issues/37985
fn lazyImportTranslateC() ?type {
    const runner = @import("root");
    const deps = runner.dependencies;
    const own_deps = if (runner.root == @This()) deps.root_deps else for (@typeInfo(deps.packages).@"struct".decl_names) |name| {
        const pkg = @field(deps.packages, name);
        if (@hasDecl(pkg, "build_zig") and pkg.build_zig == @This()) break pkg.deps;
    } else unreachable;
    for (own_deps) |dep| {
        if (std.mem.eql(u8, dep[0], "translate_c")) {
            const pkg = @field(deps.packages, dep[1]);
            return if (@hasDecl(pkg, "build_zig")) pkg.build_zig else null;
        }
    }
    unreachable;
}
