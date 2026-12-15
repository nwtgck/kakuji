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

Linux in an unprivileged process. Full root privileges inside, ordinary user privileges outside. Boots to a shell in under a second, powered by a Linux kernel translated into safe Rust.

```bash
kakuji run ./app.tar                 # Run a Docker image archive entirely offline
kakuji run ./app.kakuji              # Run a prepared image for faster startup
kakuji run --image python:3.14-slim  # Run an image from Docker Hub or another registry

# Read the guest kernel's boot log
kakuji run --image alpine:3 dmesg

# Mount a temporary filesystem
kakuji run --image alpine:3 mount -t tmpfs tmpfs /mnt

# Create new namespaces and see ps running as PID 1
kakuji run --image alpine:3 unshare -muinp --fork --mount-proc ps aux

# Create a virtual network interface
kakuji run --image alpine:3 tunctl -t tap0
```

Create a 1 TiB virtual disk and take a read-only Btrfs snapshot. This example assumes `./linux.tar` includes `btrfs-progs`, `util-linux` and standard shell tools, with root as the default guest user.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
truncate -s 1T /disk.img
mkfs.btrfs -q /disk.img
mount -o loop /disk.img /mnt
df -hT /mnt

echo before > /mnt/file
btrfs subvolume snapshot -r /mnt /mnt/snapshot
echo after > /mnt/file
grep -H . /mnt/file /mnt/snapshot/file

umount /mnt
du -h /disk.img
EOF
```

The live file reads `after` and the snapshot still reads `before`. The disk image is sparse, so `du` shows only a few MiB in use. It disappears when the guest exits.

[`kakuji run --help`](src/cli/test/resources/help_kakuji_run.txt)

You can run these examples as an ordinary user on the host, with no special permission flags. In Docker, by contrast, similar operations often require [relaxing the default security restrictions](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities) with `--cap-add`, `--device` or, in some cases, `--privileged`.

Kakuji means "each individually" in Japanese. The name also plays on *kaku* ("core") because each environment has its own Linux kernel.

## Philosophy

### Portable by design

Linux environments should be as easy to distribute as files.

- One executable includes the Linux kernel, init program and browser GUI.
- A Docker image archive or a prepared `.kakuji` file is enough to run offline.
- A registry is optional. You can pull an image once and take it with you.

### Unprivileged by design

You can give a program root privileges in its own Linux environment while keeping the host's existing restrictions in place.

- Independent filesystems, processes and network stacks.
- Software virtualization without KVM or other hardware virtualization support.
- Guest-local [mounts and FUSE](docs/usage.md#mount-a-directory-inside-the-guest), [ext4 and Btrfs disk images](docs/usage.md#mount-a-disk-image), [TUN/TAP](docs/usage.md#create-a-virtual-network-interface-inside-a-guest), [namespaces and cgroups](docs/usage.md#use-namespaces-and-cgroups).
- Explicit access to host files and external networks.

### Linux environments as processes

No daemon is required. By default, the guest exits when its main command finishes.

```bash
printf 'print(6 * 7)\n' | kakuji run --image python:3.14-slim python3
```

This prints `42`. Run the same command without the pipe in a terminal to get a Python prompt.

- [Standard streams, exit status and automatic terminal detection](docs/usage.md#commands-and-terminals).
- [Environment variables](docs/usage.md#guest-environment-variables) you choose to pass in.
- [Memory allocated on demand](docs/usage.md#memory-and-cpus) and returned to the host as Linux frees pages.
- A fresh filesystem on every run. The source image stays unchanged.

For shells and small scripts, try `--memory 1g` if the default guest RAM limit is higher than 1 GiB. A lower limit can reduce host memory use even when the guest is idle, especially if you run several guests at once.

```bash
kakuji run --memory 1g --image python:3.14-slim bash
```

## Host access

### Files

Give the guest read-only access to input files and a writable directory for results. Changes to writable shares affect the host immediately and persist after the guest exits.

```bash
mkdir -p data results
echo hello > data/message
kakuji run --mount ./data=/data --mount-rw ./results=/out --image alpine:3 cp /data/message /out/copy
cat results/copy
```

[Sharing files and directories](docs/usage.md#share-host-files)

### Network

Outbound connections are denied by default. Each guest has its own loopback interface. Allow outbound TCP to selected destinations or forward individual TCP or UDP ports.

```bash
# Allow one destination
kakuji run --allow-net example.com:443 --image alpine:3 sh

# Serve a guest directory at http://127.0.0.1:8080 on the host
kakuji run --port 8080=8000 --image python:3.14-slim python3 -m http.server 8000 --directory /tmp

# Let the guest reach a database on the host
kakuji run --port guest:5432=host:5432 --image alpine:3 sh
```

[Outbound permissions](docs/usage.md#outbound-network-access) · [Port forwarding](docs/usage.md#port-forwarding)

## Control

You can run more commands, inspect processes and transfer files in a running guest without installing any extra tools in the image.

Keep a shell open in one terminal.

```bash
kakuji run --control ./dev.sock --image python:3.14-slim bash
```

From a second terminal in the same directory, run more commands in that guest.

```bash
kakuji exec ./dev.sock -- python3
printf 'hello\n' | kakuji exec ./dev.sock -- wc -c
```

### What you can control

A single connection can carry multiple commands and live events.

- `exec` starts a command with its own input and output streams, working directory and environment.
- `fs.write` and `fs.read` let you [upload a program and retrieve its output files](docs/usage.md#start-a-guest-without-a-main-command) without mounting any host files. Use `fs.chmod` to make the program executable.
- `socket.connect` and `socket.listen` let a client [forward connections in either direction](docs/usage.md#forward-connections-through-a-control-client) after the guest starts.
- `inspect` lists processes and reports memory usage even if the image has no `ps` or `free`.
- `process.inspect` and `process.signal` let you check the status of a guest process and send it a signal.
- `events.subscribe` lets you see when a program tries to reach a blocked destination or calls an unsupported syscall.

### Run BusyBox without a container image

Place a statically linked BusyBox binary for Linux ARM64 at `./busybox`. Boot the guest with read-only access to just that file.

```bash
kakuji run --control 8080 --idle --mount ./busybox=/busybox
```

From another terminal, check the guest kernel and create a file. The next command can read it because all three commands run in the same guest.

```bash
kakuji exec 8080 -- /busybox uname -sm
# Linux aarch64
kakuji exec 8080 -- /busybox sh -c 'echo hello > /tmp/message'
kakuji exec 8080 -- /busybox cat /tmp/message
# hello
```

Anyone who can connect to `127.0.0.1:8080` can control this guest. Press Ctrl+C in the first terminal to stop it.

### How to connect

A program or AI agent can launch Kakuji as a subprocess and [control the guest through its pipes](docs/usage.md#control-a-guest-over-standard-input-and-output). With `stdio:`, there's no listening port or socket file. This works even in a sandbox that blocks listening sockets.

Try it without downloading an image. `--idle` boots Linux and waits for requests without starting a main command.

```bash
kakuji run --control stdio: --idle <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"inspect"}
EOF
```

Kakuji prints the guest's memory usage and process list as JSON, then exits when stdin closes. Keep stdin open to send more requests to the same guest.

<details>
<summary>Try the same <code>wc -c</code> example over standard input and output</summary>

This example uses a local copy of Alpine. Run `kakuji pull --image alpine:3` once where downloads are allowed, or replace `--image --pull never alpine:3` with `./alpine.tar`.

Send `hello` and a newline to the main command (stream 0), then close its input.

```bash
kakuji run --control stdio: --image --pull never alpine:3 wc -c <<'EOF'
{"jsonrpc":"2.0","method":"data","params":{"stream":0,"fd":"stdin","data":"hello\n"}}
{"jsonrpc":"2.0","method":"eof","params":{"stream":0,"fd":"stdin"}}
EOF
```

Kakuji replies with one JSON object per line on stdout. The first message carries the byte count. Keep reading until the `exit` message.

```json
{"jsonrpc":"2.0","method":"data","params":{"stream":0,"fd":"stdout","data":"6\n"}}
```

</details>

| `kakuji run` option | Connection |
| --- | --- |
| `--control stdio:` | Standard input and output |
| `--control ./dev.sock` | Unix domain socket |
| `--control 8080` | TCP on `127.0.0.1` |
| `--control http://127.0.0.1:8080` | [HTTP](src/cli/test/resources/spec/http.txt) over TCP |
| `--control http+unix:./dev.sock` | [HTTP](src/cli/test/resources/spec/http.txt) over a Unix domain socket |

Keep endpoints private. Anyone who can connect can run commands in the guest and access its shared resources.

### Explore the protocol offline

Control uses JSON-RPC 2.0 with newline-delimited JSON or CBOR sequences. The specification is built into Kakuji.

```bash
kakuji control spec
kakuji control spec exec
kakuji control spec inspect --json
kakuji control spec events subscribe
kakuji control spec --all --json
```

[Control examples](docs/usage.md#run-another-command-in-a-guest) · [All operations](src/cli/test/resources/spec/overview.txt) · [Full specification](src/cli/test/resources/spec/all.txt)

## Images

### Run offline

Export an ARM64 image once on a machine with Docker. You can then copy `python.tar` to a machine with Kakuji and run it offline.

```bash
docker pull --platform linux/arm64 python:3.14-slim
docker save --platform linux/arm64 -o python.tar python:3.14-slim

kakuji run ./python.tar
kakuji run ./python.tar bash
kakuji run ./python.tar -- ls -la
```

### Prepare once, run repeatedly

A prepared image skips layer decompression at startup. Use the same Kakuji version to prepare and run it.

```bash
kakuji prepare ./python.tar > python.kakuji
kakuji run ./python.kakuji python3
```

<details>
<summary>Example timings on Linux ARM64</summary>

These timings come from a release build running in a Linux ARM64 VM on Apple Silicon with a local `python:3.14-slim` image. Each command boots a fresh Linux kernel, runs the program and shuts down the guest. The `real` line shows the elapsed time.

```console
$ time kakuji run ./python.kakuji /bin/true

real    0m0.314s
user    0m0.236s
sys     0m0.043s

$ time kakuji run ./python.kakuji python3 -c 'print(6 * 7)'
42

real    0m0.812s
user    0m0.735s
sys     0m0.030s

$ time kakuji run ./python.tar python3 -c 'print(6 * 7)'
42

real    0m1.141s
user    0m0.918s
sys     0m0.167s
```

</details>

### Use a registry

With `--image`, Kakuji downloads a missing image from Docker Hub or another public registry. Pulling an image does not give the guest network access.

```bash
kakuji run --image mcr.microsoft.com/devcontainers/base:trixie bash
kakuji pull --image ubuntu:24.04
kakuji run --image --pull never ubuntu:24.04 bash
kakuji prepare --image ubuntu:24.04 > ubuntu.kakuji
```

[Local archives](docs/usage.md#local-images) · [Preparing from a pipe](docs/usage.md#prepared-images) · [Registries and pull policies](docs/usage.md#use-a-named-image)

### Version compatibility

The CLI and the `.kakuji` format may change between versions. Keep the original Docker tar so you can run it directly or use `kakuji prepare` again after an update.

### Docker-style commands

`kakuji run` is the native interface. Its options evolve around Kakuji's own way of running Linux.

`kakuji container` (alias `kakuji cont`) supports the [Docker-style commands](docs/usage.md#docker-style-commands) `run`, `ps`, `exec`, `cp`, `stop`, `pull`, `images`, `rmi`, `save` and `load`.

```bash
kakuji run --image python:3.14-slim bash
docker run -it python:3.14-slim bash
kakuji cont run -it python:3.14-slim bash
```

## GUI

Run a graphical Linux application with [wland](https://github.com/pithings/wland) and open the URL printed by Kakuji in your browser.

```bash
kakuji run --gui 8080 --image ghcr.io/pithings/wland:0.1.0-261124-100fbf2 -- l3afpad
```

The viewer listens on `127.0.0.1` by default. [Run the GUI from a local archive](docs/usage.md#browser-gui).

## Observability

Diagnose a program without mixing diagnostics into its output.

- [`--event-log events.jsonl`](docs/usage.md#guest-event-log) records unsupported syscalls and socket operations, selected CPU exceptions, denied connections and Linux worker protections.
- [`--profile profile.jsonl`](docs/usage.md#guest-profiling) shows time spent in setup, Linux, userspace and idle waits.
- [Control events](src/cli/test/resources/spec/events/overview.txt) let a client subscribe while a guest is running.

## How it works

Kakuji [translates Linux to safe Rust](tools/kernel-build/) at build time. A [software CPU](src/machine/) executes ARM64 instructions without generating machine code at runtime. Linux itself handles system calls, scheduling, virtual memory, filesystems and networking.

Kakuji allocates memory on demand and can return free pages to the host while the guest runs. Each guest has one virtual CPU. Some ARM64 instructions and devices are still unsupported.

## Development

[Build from source](docs/development.md#build) · [Run tests](docs/development.md#tests) · [CLI guide](docs/usage.md)

## Licenses

Kakuji's source code and prebuilt binaries are both available for free under open source licenses.

- **Source code** — Kakuji's original code uses the [MIT License](LICENSE).
- **Prebuilt binaries** — Each executable includes Linux and is distributed as a whole under [GPLv2 only](https://opensource.org/license/gpl-2-0).

For the corresponding source, download `kakuji-source-with-linux.tar.gz` from the same release or Actions run. GitHub's automatic source downloads omit the Linux and Graviola submodules. [License details](docs/distribution/licenses.md)
