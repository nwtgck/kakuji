<h1>
  <p align="center">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/fold-wordmark-dark.svg">
      <img src="assets/fold-wordmark.svg" alt="Kakuji" width="320">
    </picture>
  </p>
</h1>

> [!NOTE]
> Most of this codebase was written by AI, with less human review than usual but enough for the author to feel comfortable with its security and privacy.

Kakuji aims to make Linux software easy to run and distribute across operating systems. Its approach is to run a Rust translation of the Linux kernel, with a separate kernel instance for each environment. Starting an environment should be as easy as launching a local command, without requiring elevated privileges.

Kakuji means "each individually" in Japanese. Its first part, *kaku*, also sounds like the Japanese word for "core" or "nucleus".

## Usage

Kakuji runs a `linux/arm64` image on Linux AArch64 and macOS on Apple silicon. The image is read-only. Each guest has its own writable `/tmp`, which is discarded when the guest exits. TCP is available on `127.0.0.1` within each guest.

The image export below uses [Docker API 1.48 or later](https://docs.docker.com/reference/cli/docker/image/save/#save-a-specific-platform---platform).

```sh
docker pull --platform linux/arm64 python:3.14-slim
docker save --platform linux/arm64 -o app.tar python:3.14-slim

kakuji run ./app.tar
kakuji run ./app.tar python3
kakuji run ./app.tar -- ls -la
```

Both `kakuji run` and `kakuji container run` use the Rust AArch64 interpreter by default. Guest instruction support is incomplete. To compare behavior on Linux AArch64, builds with the `kwemu` feature provide `kakuji run --use-kwemu ./app.tar`. This diagnostic option requires the `kakuji-cpu` helper and cannot be combined with `--memory`.

By default the Rust interpreter gives each guest a quarter of the host's RAM, capped at 4 GiB. On Linux this accounts for visible cgroup v2 memory limits. If the host limit cannot be determined, the default is 1 GiB. Use `kakuji run --memory 4G ./app.tar` to set a specific guest-wide limit. Page memory is allocated on demand. The guest reports the limit through `/proc/meminfo` and `sysinfo()`.

Each guest has one virtual CPU, CPU 0. Linux CPU counts, affinity and topology files report that CPU.

Prepare an image once to skip layer decompression on subsequent runs. Use the
same version of Kakuji to prepare and run the image.

```sh
kakuji prepare ./app.tar -o ./app.kakuji
kakuji prepare ./app.tar > ./app.kakuji
docker save --platform linux/arm64 python:3.14-slim | kakuji prepare > ./app.kakuji
kakuji run ./app.kakuji
```

The image's default command runs when only the image path is given. Extra arguments replace the image's `Cmd` and are appended to its `Entrypoint` when one is configured.

When all three standard streams use the same terminal, Kakuji opens a guest pseudoterminal. If the image does not set `TERM`, Kakuji supplies `TERM=xterm` for the pseudoterminal. Use the host shell to pipe input into a guest or redirect standard output and standard error independently.

```sh
printf 'print("Hello from Kakuji")\n' | kakuji run ./app.tar python3 > output.txt
kakuji run ./app.tar bash
```

`--tty` forces a pseudoterminal and combines the guest's standard output and standard error. `--no-tty` keeps the streams separate. In an interactive shell, Ctrl+C and Ctrl+Z are sent to the foreground guest job.

### Outbound network access

Outbound connections are denied by default. Guest loopback at `127.0.0.1` stays inside the guest unless a port is explicitly forwarded to the host. Use `--allow-net` to permit outbound TCP by IPv4 address, IPv4 CIDR, hostname, or hostname wildcard. Each rule can end with a destination port. Multiple rules are combined, and `--allow-net-all` allows all supported outbound TCP destinations.

```sh
kakuji run --allow-net example.com:443 --allow-net '*.example.org:443' ./app.tar
kakuji run --allow-net 192.168.1.10 --allow-net 192.168.2.0/24:8080 ./app.tar
```

Hostname rules use the guest DNS resolver and apply to the name and port used when connecting. A wildcard matches subdomains. The broker relays the TCP stream, so the rule applies at connection time. The built-in DNS resolver supports IPv4 name lookups. Use an explicit port forward to reach a host UDP endpoint.

### Port forwarding

`--port SOURCE=DESTINATION` forwards TCP by default. Add `/udp` to the destination for UDP. The option can be repeated.

```sh
kakuji run --port 8080=80 ./app.tar
kakuji run --port host:0.0.0.0:8080=guest:80 ./app.tar
kakuji run --port guest:5432=host:5432 ./app.tar
kakuji run --port guest:8080=host:192.168.1.10:80 ./app.tar
kakuji run --port 5353=53/udp --port guest:5053=host:53/udp ./app.tar
```

With no endpoint prefixes the source is on the host and the destination is in the guest. A bare host port uses `127.0.0.1`. Specify `0.0.0.0` on the host to publish on all IPv4 interfaces. For a guest-to-host rule, connect to the specified port on `127.0.0.1` inside the guest. The rule grants access to that one host destination. Other outbound connections still follow the network policy.

### Browser GUI

Export the wland desktop image and open the URL printed by Kakuji.

```sh
docker pull --platform linux/arm64 ghcr.io/pithings/wland:0.1.0-261124-100fbf2
docker save --platform linux/arm64 -o wland.tar ghcr.io/pithings/wland:0.1.0-261124-100fbf2
kakuji run --gui 8080 ./wland.tar -- l3afpad
```

A bare port binds to `127.0.0.1`. An explicit address such as
`--gui 0.0.0.0:8080` or `--gui '[::1]:8080'` selects a host interface.
Anyone who can reach the HTTP listener can view and control the guest.
Kakuji serves its embedded viewer and connects it to the wland session relay
on guest port 8080. The [asset notice](assets/gui/NOTICE) identifies the
embedded npm package, its licenses, and its corresponding sources.

### Use a named image

Use `--image` to select a public `linux/arm64` image from Docker Hub by name, tag, or digest. An omitted tag defaults to `latest`. Without `--image`, both `run` and `prepare` treat filenames as local paths.

```sh
kakuji run --image ubuntu
kakuji pull --image ubuntu:24.04
kakuji run --image --pull never --memory 4G ubuntu:24.04 -- ls -la
kakuji prepare --image ubuntu:24.04 > ubuntu.kakuji
kakuji prepare --image ubuntu:24.04 -o ubuntu.kakuji
kakuji run ./ubuntu.kakuji -- ls -la
```

`pull --image` downloads and prepares the image without running guest code. It prints the resolved name to standard output. `prepare --image` writes the prepared image itself to standard output or to the file specified by `-o`. Both commands send progress to standard error.

`run --image`, `prepare --image`, and `container run` share the same image store and pull policies.

| Policy | Behavior |
| --- | --- |
| `--pull missing` (default) | Download the image only when it is absent. |
| `--pull never` | Use the stored image or fail if it is absent. |
| `--pull always` | Refresh the stored image before using it. |

Pulling an image uses the host network. Guest network access still requires explicit permission. Each run starts a fresh guest.

Use `container` or its alias `cont` for Docker-style options. Images pulled through either interface are available to both.

```sh
kakuji container pull --platform linux/arm64 alpine:3
kakuji cont run --pull=never alpine:3 ls -la
kakuji cont run -it alpine:3 sh
```

With `container run`, `-i` attaches standard input and `-t` allocates a pseudoterminal. A pull prepares the image for direct file-range reads on subsequent runs.

Use `-p` or `--publish` with Docker's single-port syntax. A missing host IP publishes on all IPv4 interfaces. A missing host port selects an available port and prints it to standard error.

```sh
kakuji cont run -p 127.0.0.1:8080:80 example
kakuji cont run -p 5353:53/udp example
```

Pull progress goes to standard error. With `container pull -q`, standard output contains only the resolved image name.

On Linux, named images are stored under `$XDG_DATA_HOME/kakuji/`, with `~/.local/share/kakuji/` as the default. The same directory holds all persistent Kakuji data so it can be backed up or removed together.

## Build

The submodules pin Linux and the optional unkernel sources. The build was tested with Rust 1.100.1, Clang 18.1.3, and standard Kbuild host tools including Make, Flex, Bison, and M4. Only the kwemu diagnostic helper requires Zig (tested with 0.16.0).

Kbuild produces the LLVM IR and object files. The artifact builder translates the Linux code Kakuji uses into Rust and builds the helper binaries. Cargo reuses those artifacts when compiling and running Kakuji. By default, Cargo places the executable under `target/<host-target>/release` and uses a build cache for the absolute checkout path.

Install the locked GUI assets once before building. Kakuji embeds the browser
modules and WebAssembly, so Node.js and npm are build dependencies only.

```sh
npm ci --prefix assets/gui --ignore-scripts
```

```sh
git submodule update --init --depth 1 kernel/linux
linux_src="$PWD/kernel/linux"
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
  fs/readdir.ll fs/select.ll kernel/signal.ll kernel/exit.ll fs/exec.ll fs/binfmt_elf.ll \
  fs/binfmt_script.ll

cargo run --locked --manifest-path tools/kernel-build/Cargo.toml -- "$kernel_out"
cargo run --release -- run ./app.tar
```

The build tool writes to `target/kakuji-artifacts` by default. To choose a fresh directory, pass `"$kernel_out" - "$artifact_dir"` and set `KAKUJI_ARTIFACTS_DIR` to that directory when building Kakuji.

### Compare with kwemu on Linux AArch64

New features and regression tests target the Rust interpreter. Keep kwemu for diagnosing differences in guest behavior. To build the optional helper, pass the unkernel source directory as the second argument to the artifact builder.

```sh
git submodule update --init --depth 1 cpu/kwemu/upstream
export KAKUJI_ARTIFACTS_DIR="$PWD/target/kakuji-artifacts-kwemu"
cargo run --locked --manifest-path tools/kernel-build/Cargo.toml -- "$kernel_out" "$PWD/cpu/kwemu/upstream" "$KAKUJI_ARTIFACTS_DIR"
cargo run --release -- run --use-kwemu ./app.tar
```

Only `run --use-kwemu` needs `kakuji-cpu`. It looks beside the `kakuji` binary first, then in the artifact directory. Build with `--no-default-features` to omit kwemu support.

### Build on Apple Silicon

Generate the Linux guest artifacts with the Linux build above. Use that artifact directory on the Mac, either through a shared checkout or by copying it. Run the following from the Kakuji checkout on the Mac.

```sh
npm ci --prefix assets/gui --ignore-scripts
export KAKUJI_ARTIFACTS_DIR="$PWD/target/kakuji-artifacts"
cargo build --release --locked --no-default-features
./target/aarch64-apple-darwin/release/kakuji run ./app.tar -- python3 -c 'print(42)'
./target/aarch64-apple-darwin/release/kakuji run --tty ./app.tar -- sh
```

The Apple Silicon build uses the Rust CPU. It reads the Linux guest data from the artifact directory. The Linux worker sandbox object and CPU helper are optional inputs for this build. The guest uses the same Kakuji memory and syscall boundaries as on Linux.

## Tests

After building the artifacts, run `cargo test --release --locked`. To also run the tests that execute Python, export `app.tar` from the public `python:3.14-slim` image as shown under Usage and run:

```sh
KAKUJI_TEST_IMAGE="$PWD/app.tar" cargo test --release --locked --test run -- --ignored
```

With the optional helper and the `kwemu` feature on Linux AArch64, run `cargo test --release --locked --lib rust_engine_matches_kwemu -- --ignored` to compare CPU state. Set `KAKUJI_TEST_KWEMU=1` to repeat the interpreter-independent CLI tests with `--use-kwemu`. Tests of the default memory budget and explicit memory limits always use the Rust interpreter.
