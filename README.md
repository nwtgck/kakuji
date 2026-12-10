<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/fold-wordmark-dark.svg">
    <img src="assets/fold-wordmark.svg" alt="Kakuji" width="320">
  </picture>
</h1>

Kakuji aims to make Linux software easy to run and distribute across operating systems. Its approach is to run a Rust translation of the Linux kernel, with a separate kernel instance for each environment. Starting an environment should be as easy as launching a local command, without requiring elevated privileges.

Kakuji means "each individually" in Japanese. Its first part, *kaku*, also sounds like the Japanese word for "core" or "nucleus".

## Usage

Kakuji runs a single `linux/arm64` image saved as a local Docker image tar. It runs on Linux AArch64 with Landlock and seccomp. The guest root filesystem is read-only and guest networking is disabled. kwemu executes the guest's CPU instructions.

The image export below uses [Docker API 1.48 or later](https://docs.docker.com/reference/cli/docker/image/save/#save-a-specific-platform---platform).

```sh
docker pull --platform linux/arm64 python:3.14-slim
docker save --platform linux/arm64 -o app.tar python:3.14-slim

kakuji run ./app.tar
kakuji run ./app.tar python3
kakuji run ./app.tar -- ls -la
```

The image's default command runs when only the tar is given. Extra arguments replace the image's `Cmd` and are appended to its `Entrypoint` when one is configured.

## Build

The submodules pin the Linux and unkernel sources. The build was tested with Rust 1.100.1, Clang 18.1.3, Zig 0.16.0, and standard Kbuild host tools including Make, Flex, Bison, and M4.

```sh
git submodule update --init --depth 1
linux_src="$PWD/kernel/linux"
unkernel_src="$PWD/cpu/kwemu/upstream"
kernel_out="$PWD/target/linux"
mkdir -p "$kernel_out"
cp kernel/config/arm64.config "$kernel_out/.config"
export KBUILD_BUILD_USER=kakuji KBUILD_BUILD_HOST=kakuji
export KBUILD_BUILD_VERSION=1 KBUILD_BUILD_TIMESTAMP=2026-12-10

linux_make() { make -C "$linux_src" O="$kernel_out" ARCH=arm64 CC=clang "$@"; }
linux_make olddefconfig
linux_make -j4 init/version.o
linux_make -j4 \
  init/main.ll init/version.ll init/init_task.o init/initramfs.ll lib/string.ll mm/memblock.ll \
  arch/arm64/kernel/syscall.ll arch/arm64/kernel/sys.ll mm/mmap.ll mm/util.ll mm/vma.ll mm/mprotect.ll \
  kernel/fork.ll kernel/futex/syscalls.ll kernel/sys_ni.ll kernel/sys.ll drivers/char/random.ll lib/iov_iter.ll \
  kernel/time/posix-timers.ll kernel/time/time.ll fs/d_path.ll fs/stat.ll fs/open.ll fs/read_write.ll \
  fs/readdir.ll fs/select.ll kernel/signal.ll kernel/exit.ll fs/exec.ll fs/binfmt_elf.ll

cargo run --locked --manifest-path tools/kernel-build/Cargo.toml -- "$kernel_out" "$unkernel_src"
cargo build --locked
target/debug/kakuji run ./app.tar
```

The build tool writes to `target/kakuji-artifacts` by default. To use a different output directory, pass it as the tool's third argument and set `KAKUJI_ARTIFACTS_DIR` when building Kakuji. The executable accepts `kakuji-cpu` from that artifact directory or beside the `kakuji` binary.
