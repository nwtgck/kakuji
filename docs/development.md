# Building and testing Kakuji

[Back to Kakuji](../README.md) · [Using Kakuji](usage.md) · [Host resource policy](host-resource-policy.md) · [Release notes](../scripts/README.md)

## Build

Build the guest kernel on Linux ARM64. You need Git, tar, Rust and Cargo, Clang, GNU binutils, Make, Flex, Bison, M4 and the usual Linux kernel build prerequisites. The build was tested with Rust 1.100.1 and Clang 18.1.3.

Run the commands below from the repository root. Use a case-sensitive filesystem for the kernel build directory. The artifact output directory must not already exist.

For a Git checkout, fetch the pinned Linux, Graviola and crosvm sources. Skip this step if you extracted `kakuji-source-with-linux.tar.gz` on a case-sensitive filesystem. The archive includes these sources and the vendored Rust dependencies.

```bash
git submodule sync -- kernel/linux third-party/graviola third-party/crosvm
git submodule update --init --depth 1 -- kernel/linux third-party/graviola third-party/crosvm
```

Install the Rust target for the guest's static `/init` and Wayland server, then build Kakuji.

```bash
rustup target add aarch64-unknown-linux-musl
build_dir=$(mktemp -d)
export KAKUJI_ARTIFACTS_DIR="$PWD/target/kakuji-artifacts"
cargo run --release --locked --manifest-path tools/kernel-build/Cargo.toml -- "$build_dir" "$KAKUJI_ARTIFACTS_DIR"
cargo build --release --locked
export PATH="$PWD/target/aarch64-unknown-linux-gnu/release:$PATH"
kakuji --version
```

The [build tool](../tools/kernel-build/) uses `git apply` to apply the [kernel patches](../kernel/patches/) to a private copy of the pinned [Linux kernel](../kernel/linux), then translates it to Safe Rust. This also works with the source archive outside a Git checkout. The guest artifacts can be reused across hosts. Cargo compiles the Linux worker for the target CPU when it builds the CLI.

Linux and macOS executables embed the [Wayland server](../guest/display/) alongside the [browser viewer](../assets/gui/). Cargo embeds the viewer files directly. Building Kakuji requires no Node.js, npm, X11 tools or system Wayland libraries. Kakuji copies the server and its built-in US keyboard layout into the initial RAM disk only for `--gui`, `--vnc` or `--rdp`.

Cargo reads dependency manifests when resolving the lockfile for all targets. On Unix it builds the [TLS provider](../third-party/rustls-graviola/KAKUJI.md). On Linux arm64 it also builds [KVM support from crosvm](../third-party/crosvm-kvm/KAKUJI.md). The patches apply to private copies in the build directory. Neither checkout needs its nested submodules.

On Linux, Kakuji applies Landlock and seccomp to its workers independently when available. Neither is required to run a guest.

Cargo looks in `target/kakuji-artifacts` by default. If you regenerate the artifacts, choose a fresh output directory and set `KAKUJI_ARTIFACTS_DIR` to that path when building the CLI. You can reuse `$build_dir` for incremental builds with the same kernel revision.

When building from `kakuji-source-with-linux.tar.gz`, choose a fresh `build_dir` after editing `kernel/linux/`. The build tool caches a copy of the Linux sources by the revision in `REVISIONS`. In a Git checkout it always reads the Linux commit pinned by the repository.

### Rebuild guest programs

When only the guest init or display server changes, build both programs into a new directory. This skips the kernel build.

```bash
cargo run --release --locked --manifest-path tools/kernel-build/Cargo.toml -- --guest-programs "$build_dir/programs"
```

The directory contains only `guest-init` and `kakuji-display`. To use them, replace both files in a copy of the matching guest artifacts and point `KAKUJI_ARTIFACTS_DIR` at that copy before rebuilding the CLI. Use the full build if the kernel, translator or artifact format changed.

### Guest kernel modules

The Linux ARM64 build above also produces two loadable modules. To try the [network interface example](../README.md#load-a-kernel-module-to-create-a-network-interface), copy the driver next to your image archive.

```bash
cp "$build_dir/out/drivers/net/dummy.ko" ./dummy.ko
```

The exFAT driver is at `$build_dir/out/fs/exfat/exfat.ko`. Both files stay outside the Kakuji executable. Use modules built for the exact guest kernel and configuration. Matching the version printed by `uname -r` alone is insufficient.

To build an external module, keep the kernel build directory, including `out/Module.symvers`. From the directory containing your module's `Kbuild` file, run the following command on Linux ARM64.

```bash
make -C "$build_dir/out" ARCH=kakuji CC=clang CLANG_TARGET_FLAGS_kakuji=aarch64-linux-gnu M="$PWD" modules
```

Pass the resulting `.ko` to the guest with a read-only `--mount`. Run `insmod` and `rmmod` inside the guest. Each guest has its own set of loaded modules. Automatic module loading is disabled by default.

### Trace guest kernel events

For ftrace events and bpftrace, build the guest kernel with `--tracing`. Tracepoints and kernel symbols increase boot time and memory use, so the default build leaves them out. Use a fresh output directory. You can reuse the Linux ARM64 build directory from above.

```bash
export KAKUJI_ARTIFACTS_DIR="$PWD/target/kakuji-artifacts-tracing"
cargo run --release --locked --manifest-path tools/kernel-build/Cargo.toml -- --tracing "$build_dir" "$KAKUJI_ARTIFACTS_DIR"
cargo build --release --locked
```

Use a guest image with bpftrace, Linux userspace headers and `/bin/true`. This example counts executions of the command launched by bpftrace. It prints `@execs: 1`.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
mount -t tracefs tracefs /sys/kernel/tracing
bpftrace -q -c /bin/true -e 'tracepoint:sched:sched_process_exec /pid == cpid/ { @execs = count(); }'
umount /sys/kernel/tracing
EOF
```

This build supports tracepoints such as system calls and scheduler events. It leaves function tracing and kprobes disabled.

### Use the guest artifacts on Linux x86-64

Copy the artifact directory from a Linux ARM64 build of the same revision to `target/kakuji-artifacts` on the x86-64 host. In a Git checkout, fetch the Rust dependencies as shown below. Build the CLI with a C compiler and Linux headers for the host.

```bash
git submodule update --init --depth 1 -- third-party/graviola third-party/crosvm
cargo build --release --locked
./target/x86_64-unknown-linux-gnu/release/kakuji --version
```

The [distribution workflow](../.github/workflows/build.yml) shows how to build the statically linked musl executables and check their dependencies.

### Build on Apple Silicon

Generate the guest artifacts on Linux ARM64 first. Use that artifact directory on the Mac, either through a shared checkout or by copying it. Run the following from the Kakuji checkout on the Mac.

```bash
git submodule update --init --depth 1 -- third-party/graviola third-party/crosvm
export KAKUJI_ARTIFACTS_DIR="$PWD/target/kakuji-artifacts"
cargo build --release --locked
./target/aarch64-apple-darwin/release/kakuji run ./app.tar -- python3 -c 'print(42)'
./target/aarch64-apple-darwin/release/kakuji run --tty ./app.tar -- sh
```

To let `kakuji run` use [Apple Hypervisor](usage.md#apple-hypervisor) automatically, build with the macOS 15 SDK or later and sign the executable after each rebuild. The release workflow does this when packaging the macOS ZIP. The entitlement enables Apple's Hypervisor framework. It grants no network access. Use `--host-hvf` to verify that the signed executable can start a VM.

```bash
binary=./target/aarch64-apple-darwin/release/kakuji
codesign --force --sign - --entitlements assets/macos/hypervisor.entitlements "$binary"
"$binary" run --host-hvf ./app.tar -- uname -m
```

### Cross-compile for Windows x64 and ARM64

Build the Linux ARM64 guest once as above. Both Windows targets use the same artifacts. Install [LLVM-MinGW](https://github.com/mstorsjo/llvm-mingw/releases/tag/20261215) for the Linux build host and add its `bin` directory to `PATH`. The [workflow](../.github/workflows/build.yml) pins the Linux ARM64 UCRT package and verifies its checksum.

```bash
git submodule update --init --depth 1 -- third-party/crosvm
rustup target add x86_64-pc-windows-gnullvm aarch64-pc-windows-gnullvm
for arch in x86_64 aarch64; do
    target="$arch-pc-windows-gnullvm"
    triple=${target//-/_}
    env "CC_$triple=$arch-w64-mingw32-clang" "AR_$triple=llvm-ar" \
        "CARGO_TARGET_${triple^^}_LINKER=$arch-w64-mingw32-clang" \
        CARGO_PROFILE_RELEASE_STRIP=symbols \
        cargo build --release --locked --target "$target" --bin kakuji
    llvm-readobj --file-header --coff-imports "target/$target/release/kakuji.exe"
done
```

CI builds and packages the executables in Linux containers with networking disabled. Each Windows runner downloads its ZIP and boots the test image with the extracted executable. A Windows Firewall rule blocks outbound traffic for that executable during the test. The rule does not cover loopback or other processes. See [Windows usage](usage.md#windows) for the supported commands.

## Dependency licenses

Run the same offline [license check](distribution/licenses.md) as CI after changing dependencies or features. It works without guest artifacts.

```bash
cargo run --manifest-path tools/check-licenses/Cargo.toml --frozen
```

Append `-- --strict` to fail on any pending review, including those already recorded.

## Tests

After [building the guest artifacts](#build), run the library tests without any container images.

```bash
cargo test --release --lib
```

To test the [browser viewer](../assets/gui/) without a guest or browser, use the built-in Node.js test runner. No package installation is needed.

```bash
node --test scripts/tests/gui/*.test.mjs
```

### Set up the integration tests

On Linux ARM64, prepare the local files once. Use the same `build_dir` as the guest kernel build for the exFAT module. Docker is only needed to prepare images. If you already have the files, you can point `KAKUJI_TEST_IMAGES` at their directory instead of using `target/test-images`.

```bash
mkdir -p target/test-images
docker pull --platform linux/arm64 python:3.14-slim
docker save python:3.14-slim > target/test-images/python.tar
docker pull --platform linux/arm64 alpine:3
docker save alpine:3 > target/test-images/alpine.tar
docker build --platform linux/arm64 -t kakuji-test-tools - < .github/test-images/debian-tools.Dockerfile
docker save kakuji-test-tools > target/test-images/debian-tools.tar
cp "$build_dir/out/fs/exfat/exfat.ko" target/test-images/
```

Each test picks a file by calling an [image helper](../tests/images/mod.rs). For example, `images::registry::python()` looks for `python.tar` in the configured directory, and `images::custom::debian_tools()` looks for the [custom Debian image](../.github/test-images/debian-tools.Dockerfile) in `debian-tools.tar`. A missing file fails the test and reports its path. Tests never pull missing images from the internet.

### Run the tests

```bash
cargo test --release
```

The regular suite includes guest execution, filesystems, networking and container sessions. The host must allow loopback and filesystem Unix sockets. Cargo runs [host memory measurements](../tests/host_memory.rs) in a separate test binary so other tests do not affect the measurements.

For a focused run, use Cargo's test targets and name filters. Only the files needed by the selected tests are required.

```bash
cargo test --release --test run shell_runs_concurrent_pipeline_stages
cargo test --release --test run image_filesystems::
cargo test --release --test host_memory -- --nocapture
```

The [Linux ARM64 workflow](../.github/workflows/tests.yml) also runs two normally ignored library tests and the kernel build tool's own tests. The registry test serves Alpine on loopback and uses the built CLI. To run the same suite locally without sharding, use the default Cargo target directory and run the following after setup.

```bash
KAKUJI_TEST_CLI="$PWD/target/aarch64-unknown-linux-gnu/release/kakuji" \
  cargo test --release --no-fail-fast -- --include-ignored --skip guest_tracing::
cargo test --release --manifest-path tools/kernel-build/Cargo.toml
cargo test --release --manifest-path guest/display/Cargo.toml
```

CI disables external networking during tests. It splits Cargo's list across runners and checks both the combined assignments and the names that passed on each runner. New tests join automatically.

The `guest_tracing` tests require a [tracing kernel](#trace-guest-kernel-events) and a local `tracing.tar` with bpftrace, Linux userspace headers and `/bin/true`. Run them separately after building that kernel.

```bash
cargo test --release --test run -- --ignored guest_tracing::
```
