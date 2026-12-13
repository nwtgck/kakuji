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

Kakuji runs a `linux/arm64` image on Linux AArch64 and macOS on Apple silicon. Each guest can create, modify, move, and delete files in its own view of the image. Changes are private to the guest and disappear when it exits. The original image stays unchanged. TCP is available on `127.0.0.1` within each guest.

The image export below uses [Docker API 1.48 or later](https://docs.docker.com/reference/cli/docker/image/save/#save-a-specific-platform---platform).

```sh
docker pull --platform linux/arm64 python:3.14-slim
docker save --platform linux/arm64 -o app.tar python:3.14-slim

kakuji run ./app.tar
kakuji run ./app.tar python3
kakuji run ./app.tar -- ls -la
```

Both `kakuji run` and `kakuji container run` use the Rust AArch64 interpreter by default. Guest instruction support is incomplete. To compare behavior on Linux AArch64, builds with the `kwemu` feature provide `kakuji run --use-kwemu ./app.tar`. This diagnostic option requires the `kakuji-cpu` helper and cannot be combined with `--memory` or `--host-cpus`.

By default the Rust interpreter gives each guest a quarter of the host's RAM, capped at 4 GiB. On Linux this accounts for visible cgroup v2 memory limits. If the host limit cannot be determined, the default is 1 GiB. Use `kakuji run --memory 4G ./app.tar` to set a specific guest-wide limit. Page memory is allocated on demand. The guest reports the limit through `/proc/meminfo` and `sysinfo()`.

Each guest has one virtual CPU, CPU 0. Linux CPU counts, affinity and topology files report that CPU.

Use `kakuji run --host-cpus 4 ./app.tar -- make -j4` to let up to four host processes execute guest instructions at once. The default is 1. Extra workers start on demand and handle independent stretches of computation in separate guest processes. Threads in the same guest process still take turns on one virtual CPU. System calls, shared memory operations and page faults run in the main worker. Workloads with frequent transitions can see little benefit or run more slowly. This option leaves the guest CPU count unchanged and does not limit host threads used for I/O.

The Rust interpreter allows up to 24 guest processes by default, including init. It initializes process slots on demand. Use `kakuji run --process-limit 8 ./app.tar` to set a lower limit. The diagnostic `kwemu` backend starts one helper per slot and defaults to 8 slots, or 24 with `--gui`.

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

### Run another command in a guest

Start a guest with a control socket in a private directory. Keep the shell open.

```sh
kakuji run --control ./dev.sock ./app.tar bash
```

From another terminal in that directory, use the same guest and its files.

```sh
printf 'hello\n' | kakuji exec ./dev.sock -- wc -c
kakuji exec ./dev.sock -- python3
```

Each additional command starts with the guest's initial user, working directory and environment. A later `cd` or `export` in the first shell applies only to that shell and its children. The usual terminal detection, `--tty` and `--no-tty` work with `exec`. Closing the connection stops the additional execution and its descendants. Exiting the original command ends the guest.

You can also use a loopback port such as `--control 8080` and `kakuji exec 8080 -- ls`. Anyone who can connect can execute guest commands and access files shared with the guest. TCP and HTTP control endpoints have no authentication or encryption. Use them only if you trust other users and processes on the host.

For HTTP clients, select `--control http://127.0.0.1:8080` or `--control http+unix:./dev.sock` explicitly. The GUI listener is independent.

#### Control a guest over standard input and output

When a program or an AI agent launches Kakuji as a subprocess, use `--control stdio:` with dedicated pipes. The parent can start additional commands, inspect guest processes and subscribe to events without opening a control port or creating a socket file. Keep the pipe handles private to the controller.

Kakuji reserves stdin and stdout for the protocol. The main command uses stream 0. This example sends a line to `cat` and closes its input.

```sh
kakuji run --control stdio: ./app.tar -- cat <<'EOF'
{"jsonrpc":"2.0","method":"data","params":{"stream":0,"fd":"stdin","data":"hello\n"}}
{"jsonrpc":"2.0","method":"eof","params":{"stream":0,"fd":"stdin"}}
EOF
```

The first message enables output. The controller reads JSON lines containing guest output, end-of-stream notifications and the exit status. Kakuji writes its own diagnostics to stderr.

#### Explore the protocol

Explore the protocol offline with the same Kakuji binary. Add `--json` to any of these commands for machine-readable output. The protocol and prepared image format can change independently.

```sh
kakuji control spec
kakuji control spec exec
kakuji control spec inspect
kakuji control spec events subscribe
kakuji control spec http
kakuji control spec --all
```

You can also [browse the protocol by topic](src/cli/test/resources/spec/) or [read the full specification](src/cli/test/resources/spec/all.txt) on GitHub. The CLI tests compare these files with the output of `kakuji control spec`.

### Guest environment variables

```sh
kakuji run -e MODE=dev --env LABEL= --env LANG ./app.tar python3
kakuji container run --env-file ./app.env -e MODE=dev python:3.14-slim
```

Kakuji supplies missing `HOME`, `HOSTNAME` and `PATH` values and sets `TERM=xterm` for a terminal if the image omits it. The default `HOME` comes from the guest account in `/etc/passwd` and falls back to `/`.

Both commands accept repeated `-e` or `--env` options. Use `NAME=value` to set a variable, `NAME=` for an empty value, or `NAME` to inherit the host value. If the host has no such variable, a bare name removes it from the guest. The last option for each name wins.

Only `container run` accepts Docker-style `--env-file` options. Files are read in order before explicit options. Each line contains `NAME=value` or a host variable name. Missing host names, blank lines and lines starting with `#` are skipped. Quotes and dollar signs in values are literal.

### Share host files

Use `--mount` to share an existing host file or directory as read-only. Use `--mount-rw` to let the guest change it. Writes and deletions affect the host immediately and persist after the guest exits. Repeat either option to share more paths.

```sh
mkdir -p data results
kakuji run --mount ./data=/data ./app.tar -- ls -la /data
kakuji run --mount host:./data=guest:/data --mount-rw ./results=/out ./app.tar -- sh -c 'ls /data > /out/files'
kakuji cont run -v ./data:/data:ro -v ./results:/out alpine:3 sh -c 'ls /data > /out/files'
```

The short form `./data=/data` means `host:./data=guest:/data`. Guest destinations must be absolute and must not overlap. Kakuji creates missing parent directories in the guest. The reverse direction (`guest:/data=host:./data`) is reserved and returns an error. Docker-style `container run -v` and `--volume` default to read-write and accept `:ro` and `:rw` for bind mounts.

Kakuji opens shared files on demand. Symlinks inside a share resolve in the guest namespace. Share only paths you intend to expose to the guest. Host shares do not support special files, hard link creation, changes of ownership, or shared memory mappings.

### Mount a directory inside the guest

You can run `mount --bind` as root inside the guest without elevated privileges on the host. Both paths refer to the same guest directory until you unmount it. This example prints `hello` and leaves the host filesystem unchanged.

```sh
kakuji run ./app.tar -- sh -ec '
  mkdir /data /view
  mount --bind /data /view
  echo hello > /data/message
  cat /view/message
  umount /view
'
```

Guest bind mounts cannot overlap a host share. Recursive and stacked bind mounts are unsupported.

### Create a virtual network interface inside a guest

Kakuji provides `/dev/net/tun` in each guest. Guest root can create TUN and TAP interfaces without root privileges on the host or access to a host TUN/TAP device. For example, use Alpine's BusyBox tools to create a TAP interface, assign it an address, inspect it and remove it. The interface and its routes belong to this guest alone.

```sh
kakuji run --image alpine:3 -- sh -ec '
  tunctl -t tap0
  ifconfig tap0 192.0.2.1 netmask 255.255.255.0 up
  ip addr show
  tunctl -d tap0
'
```

Guest programs can exchange IPv4 UDP datagrams through TUN and Ethernet frames carrying ARP and IPv4 UDP through TAP. Use Linux interface ioctls to configure a link. Netlink supports listing guest links and addresses with `ip link show` and `ip addr show`. Changing links through Netlink, TCP and IPv6 over these interfaces, and bridging to a host network are unsupported.

### Guest event log

Use `--event-log PATH` to diagnose a guest without mixing diagnostics into its output. Kakuji creates a new file on the host with owner-only permissions. Choose a fresh path for each run. You can read the JSON Lines file while the guest is running.

```sh
kakuji run --event-log ./events.jsonl --allow-net example.com:443 ./app.tar bash
```

Each line includes the elapsed microseconds since guest initialization (`elapsed_us`), the guest `pid` and `tid`, and one of these events.

- `syscall.unsupported` records an `ENOSYS` result with the AArch64 syscall number and its name when known. For an unsupported `prctl` operation, it records `EINVAL` and the requested `operation`. Invalid arguments to a supported operation do not trigger this event. Programs sometimes probe a feature and successfully fall back.
- `syscall.aborted` records the guest program counter, syscall number and name when an internal error interrupts syscall handling and ends the guest run. The guest receives no errno. See stderr for the diagnostic.
- `socket.unsupported_family` records `EAFNOSUPPORT` when `socket` requests an unsupported address family. It includes the numeric family, socket type with flags, and protocol.
- `socket.unsupported_option` records `ENOPROTOOPT` for `getsockopt` or `setsockopt`, including the socket protocol, numeric socket level and option number. The option value is never logged.
- `network.denied` records the protocol, destination, port when applicable, and reason. The built-in resolver can report a denied name. If networking is disabled and the guest cannot reach its own DNS server, the destination may be that server's IP address.
- `cpu.unsupported_instruction` records the guest program counter and instruction word in hexadecimal when the CPU reports an illegal instruction. The word may itself be invalid.
- `cpu.memory_fault` records the guest program counter, address, access type and signal code when a guest memory access causes `SIGSEGV` or `SIGBUS`. Normal demand paging produces no event.
- `cpu.breakpoint` records the guest program counter and instruction word when an AArch64 `BRK` instruction triggers `SIGTRAP`.

For CPU events, `action` is `handler` when Kakuji transfers control to the guest signal handler or `terminate` when the fault ends that process. A program can handle a fault and continue. An unhandled illegal instruction or invalid memory access in the main command normally gives exit status 132 or 139, respectively.

The log can contain guest addresses, hostnames and IP addresses. Kakuji omits command text, environment variables and packet contents. Repeated events produce separate lines. A write failure stops logging and produces a warning while the guest continues.

### Guest profiling

`--profile PATH` writes timing data to a new owner-only JSON Lines file. To view updates during an interactive session, run `tail -f ./profile.jsonl` in another terminal. You can also use `--event-log` with a separate path. Both files use the same monotonic clock, starting in the worker before image loading. Image downloads and launcher startup are outside the measurement.

```sh
kakuji run --profile ./profile.jsonl --event-log ./events.jsonl ./app.tar bash
```

- `profile.start` and `profile.ready` mark the start of image loading and the point when the guest is ready to execute. The latter splits setup into `image_us` and `boot_us`.
- `profile.sample` gives cumulative totals roughly once a second while the guest runs, including while it waits for input. `profile.finish` adds the guest exit code, or `null` if the worker encountered an error.
- `stdio.input` marks a successful guest read from standard input or the terminal. `stdio.output` marks the first guest write to standard output, standard error or the terminal, and the first such write after input. `since_input_us` measures time since the latest read. No stream contents are recorded. Host terminal echo is excluded. A guest line editor or background job can produce the first write before a command finishes.

All durations are wall time in microseconds. `setup_us` covers image loading and initialization. `cpu_us` covers the guest interpreter and page faults. It includes `page_fault_us`, the time spent resolving the `page_faults` reported by the guest CPU. `instructions` counts retired guest instructions across processes and threads. With multiple CPU workers, `cpu_us` counts overlapping execution once. `parallel_attempts` counts the individual instruction slices tried in parallel, and `parallel_commits` counts those completed without a retry. Discarded attempts add time but no retired instructions. `syscall_us` covers syscall handling, `idle_us` measures scheduler waits, and `other_us` includes scheduling, process setup and diagnostic overhead.

Each syscall row counts new calls and retries separately. Its `time_us` includes the work of retries and excludes time spent asleep in the scheduler. Out-of-table syscall numbers share a single row with a null number. Profiling adds measurement overhead and is off by default.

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
  arch/arm64/kernel/syscall.ll arch/arm64/kernel/sys.ll mm/mmap.ll mm/util.ll mm/vma.ll mm/mprotect.ll mm/mremap.ll mm/msync.ll \
  kernel/fork.ll kernel/futex/syscalls.ll kernel/sys_ni.ll kernel/sys.ll kernel/sched/build_policy.ll drivers/char/random.ll lib/iov_iter.ll \
  kernel/time/posix-timers.ll kernel/time/time.ll fs/d_path.ll fs/stat.ll fs/statfs.ll fs/open.ll fs/utimes.ll fs/read_write.ll fs/splice.ll \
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
