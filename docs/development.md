# Building and testing Kakuji

[Back to Kakuji](../README.md) · [Using Kakuji](usage.md)

## Build

Build the guest kernel on Linux ARM64. You need Git, tar, Rust and Cargo, Clang, GNU binutils, Make, Flex, Bison, M4 and the usual Linux kernel build prerequisites. The build was tested with Rust 1.100.1 and Clang 18.1.3.

Run the commands below from the repository root. Use a case-sensitive filesystem for the kernel build directory. The artifact output directory must not already exist.

For a Git checkout, fetch the pinned stable kernel, the Graviola source and the locked GUI assets. Skip this step if you extracted `kakuji-source-with-linux.tar.gz` on a case-sensitive filesystem. The archive includes these sources and the vendored Rust dependencies.

```bash
git submodule sync -- kernel/linux third-party/graviola
git submodule update --init --depth 1 -- kernel/linux third-party/graviola
npm ci --prefix assets/gui --ignore-scripts
```

Install the Rust target for the guest's static `/init` and build Kakuji.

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

On every host, Cargo uses Git to apply the [TLS provider patch](../third-party/rustls-graviola/KAKUJI.md) in its build directory. The Graviola checkout stays unchanged. Its nested submodules are unnecessary.

On Linux, Kakuji applies Landlock and seccomp to its workers independently when available. Neither is required to run a guest.

Cargo looks in `target/kakuji-artifacts` by default. If you regenerate the artifacts, choose a fresh output directory and set `KAKUJI_ARTIFACTS_DIR` to that path when building the CLI. You can reuse `$build_dir` for incremental builds with the same kernel revision.

When building from `kakuji-source-with-linux.tar.gz`, choose a fresh `build_dir` after editing `kernel/linux/`. The build tool caches a copy of the Linux sources by the revision in `REVISIONS`. In a Git checkout it always reads the Linux commit pinned by the repository.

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

Copy the artifact directory from a Linux ARM64 build of the same revision to `target/kakuji-artifacts` on the x86-64 host. In a Git checkout, fetch the provider and GUI assets as shown below. Build the CLI with a C compiler and Linux headers for the host.

```bash
git submodule update --init --depth 1 -- third-party/graviola
npm ci --prefix assets/gui --ignore-scripts
cargo build --release --locked
./target/x86_64-unknown-linux-gnu/release/kakuji --version
```

The [distribution workflow](../.github/workflows/build.yml) shows how to build the statically linked musl executables and check their dependencies.

### Build on Apple Silicon

Generate the guest artifacts on Linux ARM64 first. Use that artifact directory on the Mac, either through a shared checkout or by copying it. Run the following from the Kakuji checkout on the Mac.

```bash
git submodule update --init --depth 1 -- third-party/graviola
npm ci --prefix assets/gui --ignore-scripts
export KAKUJI_ARTIFACTS_DIR="$PWD/target/kakuji-artifacts"
cargo build --release --locked
./target/aarch64-apple-darwin/release/kakuji run ./app.tar -- python3 -c 'print(42)'
./target/aarch64-apple-darwin/release/kakuji run --tty ./app.tar -- sh
```

### Cross-compile for Windows x64 and ARM64

Build the Linux ARM64 guest once as above. Both Windows targets use the same artifacts. Install [LLVM-MinGW](https://github.com/mstorsjo/llvm-mingw/releases/tag/20261215) for the Linux build host and add its `bin` directory to `PATH`. The [workflow](../.github/workflows/build.yml) pins the Linux ARM64 UCRT package and verifies its checksum.

```bash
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

After building the artifacts, run the CLI and runtime tests. On Linux ARM64, also run the kernel build tool tests.

```bash
cargo test --release --locked
cargo test --release --locked --manifest-path tools/kernel-build/Cargo.toml
```

To check shell pipelines and background jobs, export `app.tar` from the public `python:3.14-slim` image as shown in [Local images](usage.md#local-images).

```bash
KAKUJI_TEST_IMAGE="$PWD/app.tar" cargo test --release --locked --test run -- --ignored shell_runs_concurrent_pipeline_stages_and_waits_for_their_status bash_can_wait_for_a_background_job_across_input_lines
```

On Linux, the following tests measure host memory use with one and four idle Bash guests and check that a running guest returns memory after releasing 64 MiB. They include the launcher and all its child processes.

```bash
KAKUJI_TEST_IMAGE="$PWD/app.tar" cargo test --release --locked --test run -- --ignored --nocapture --test-threads=1 host_memory::
```

To check that Linux keeps a filesystem module loaded while it is in use, supply a Linux ARM64 image with BusyBox and a formatted exFAT volume at `/exfat.img`. The test works on a copy of the volume and checks that data survives unloading and reloading the driver.

```bash
KAKUJI_TEST_IMAGE="$PWD/alpine-exfat.tar" KAKUJI_TEST_EXFAT_MODULE="$build_dir/out/fs/exfat/exfat.ko" cargo test --release --locked --test run -- --ignored image_filesystems::exfat_module
```
