# Using Kakuji

[Back to Kakuji](../README.md) · [Build and test](development.md)

- [Windows](#windows), [local images](#local-images), [raw filesystems](#raw-filesystems), [prepared images](#prepared-images) and [registries](#use-a-named-image)
- [Commands and terminals](#commands-and-terminals), [environment variables](#guest-environment-variables), [memory and CPUs](#memory-and-cpus), [temporary disks](#temporary-disk) and [keeping changes](#keep-changes-between-runs)
- [Host files](#share-host-files), [outbound access](#outbound-network-access), [network providers](#use-another-guest-as-a-network-provider) and [port forwarding](#port-forwarding)
- [Guest mounts and FUSE](#mount-a-directory-inside-the-guest), [disk images](#mount-a-disk-image), [namespaces and cgroups](#use-namespaces-and-cgroups) and [TUN/TAP](#create-a-virtual-network-interface-inside-a-guest)
- [Control and exec](#run-another-command-in-a-guest) and [stdio](#control-a-guest-over-standard-input-and-output)
- [Browser GUI](#browser-gui), [VNC](#vnc), [RDP](#rdp) and [display size and density](#display-size-and-density)
- [Event log](#guest-event-log) and [profiling](#guest-profiling)
- [Host access preview](#preview-host-access) and [CLI help](#cli-help)

## Preview host access

Put `--show-policy` before the command to see what Kakuji and the guest may access on the host. The preview exits before it opens the image, connects to a registry, or starts the guest.

```bash
kakuji --show-policy run --image alpine:3
kakuji --show-policy=json run --mount ./project=/src ./app.tar
```

Both output formats can change in minor releases. See [Host resource policy](host-resource-policy.md) for examples and the meaning of each entry.

## Windows

Look for `kakuji-windows-x86_64.zip` or `kakuji-windows-arm64.zip` in the [release assets](https://github.com/nwtgck/kakuji/releases) or [Actions artifacts](https://github.com/nwtgck/kakuji/actions/workflows/build.yml). Extract the ZIP. The executable contains the Linux kernel and init program. You can move `kakuji.exe` on its own.

Both Windows builds run **Linux ARM64** applications. Save a `linux/arm64` image on any machine with Docker using the [local image instructions](#local-images). Copy the tar to Windows, then run these commands in PowerShell from the directory containing the executable and the tar.

```powershell
.\kakuji.exe run .\app.tar python3 -c "print(6 * 7)"
.\kakuji.exe prepare .\app.tar -o .\app.kakuji
.\kakuji.exe run --memory 1G .\app.kakuji -- sh -c "uname -m"
```

Use `-o` with a new filename to avoid shell conversion of binary output. Docker archives can be plain, gzip or Zstandard. You can also run [raw ext4 and Btrfs images](#raw-filesystems) with a disposable writable layer.

- The guest has 1 GiB of RAM by default. The temporary disk defaults to 256 MiB and may occupy its full size on the host. Change these limits with `--memory` and `--disk`. For small, temporary writes, [`--disk-fs tmpfs`](#temporary-disk) uses guest RAM.
- Standard input, output and error are separate byte streams. Terminal emulation and job control are unavailable. Use pipes or files for binary data.
- Windows supports local [`run`](../src/cli/test/resources/windows/help_kakuji_run.txt) and [`prepare`](../src/cli/test/resources/windows/help_kakuji_prepare.txt). Named images, container commands, persistent writes, host mounts, external networking, Control, the browser GUI, VNC and RDP are unavailable. The CLI rejects unsupported options.

## Local images

Each `kakuji run` starts a fresh Linux guest from a `linux/arm64` image. By default, the image stays unchanged and guest changes disappear on exit. Use [`--disk-file`](#keep-changes-between-runs) or a [writable host share](#share-host-files) to keep files between runs. For a raw filesystem you can also [write directly to the image](#raw-filesystems).

For offline use, save the image as `app.tar` and pass its path to Kakuji. The export command requires [Docker API 1.48 or later](https://docs.docker.com/reference/cli/docker/image/save/#save-a-specific-platform---platform).

```bash
docker pull --platform linux/arm64 python:3.14-slim
docker save --platform linux/arm64 -o app.tar python:3.14-slim

kakuji run ./app.tar
kakuji run ./app.tar python3
kakuji run ./app.tar -- ls -la
```

The examples below use this `app.tar` unless they specify another image. You can also use a prepared file or select a [named image](#use-a-named-image) with `--image`.

`run`, `prepare` and `container load` recognize plain, gzip and Zstandard Docker tar archives by their contents. Kakuji expands compressed archives into a temporary file on each use. For repeated runs, [prepare the image](#prepared-images) once.

```bash
kakuji run ./app.tar.zst python3
kakuji prepare < app.tar.gz > app.kakuji
```

Both the input and the decoded tar can be up to 8 GiB. The maximum Zstandard window is 128 MiB. Each unpacked layer can be up to 8 GiB, with up to 16 GiB of file contents across layers. Each layer and the resulting filesystem can contain up to 250,000 entries and 128 MiB of paths and link targets.

## Raw filesystems

You can run a Linux root filesystem stored in a single raw ext4 or Btrfs file. Kakuji detects the filesystem from its contents. Use an unpartitioned image with ARM64 executables. The default command is `/bin/sh`.

```bash
kakuji run ./debian.img
kakuji run --disk-file ./work.img ./debian.img /bin/bash
```

Start with a cleanly unmounted filesystem. By default, Linux mounts the image read-only and skips journal or log replay. The guest writes changes to a separate disk.

Use `--in-place` to mount the original filesystem read-write as the guest's root. The guest has one disk and writes directly to it. Use an existing regular file and make a backup first.

```bash
kakuji run --in-place ./debian.img sh -c 'echo hello > /message'
kakuji run ./debian.img cat /message
```

Changes persist even when the command fails. Let the guest shut down cleanly. Forced termination can lose writes or damage the filesystem. Keep other writers and mounts away from the image while it is in use. Kakuji takes an exclusive lock for `--in-place` and rejects symbolic links to the image.

`--in-place` requires a raw ext4 or Btrfs file, including with `--idle`. It cannot be combined with `--image`, `--disk`, `--disk-fs` or `--disk-file`. Kakuji never creates or resizes the source file.

When you grant outbound access or [connect to a network provider](#use-another-guest-as-a-network-provider), Kakuji temporarily mounts its DNS settings over the guest's `/etc/resolv.conf`. If that path is a symbolic link, its target must already exist as a regular file. Repair a broken link before using `--in-place` or `--disk-file` with either kind of networking.

## Prepared images

To skip layer decompression on subsequent runs, choose one of the three ways below to prepare the image. Use the same version of Kakuji to prepare and run it.

```bash
kakuji prepare ./app.tar -o ./app.kakuji
kakuji prepare ./app.tar > ./app.kakuji
docker save --platform linux/arm64 python:3.14-slim | kakuji prepare > ./app.kakuji
kakuji run ./app.kakuji
```

## Use a named image

Use `--image` to select a public `linux/arm64` image by name, tag, or digest. Kakuji pulls anonymously over HTTPS. Include the registry host in the image name or omit it to use Docker Hub. An omitted tag defaults to `latest`. Without `--image`, both `run` and `prepare` treat filenames as local paths.

```bash
kakuji run --image ubuntu
kakuji run --image mcr.microsoft.com/devcontainers/base:trixie bash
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

Set `KAKUJI_USE_CURL=1` on the host to use `curl` from the host's `PATH` for registry downloads. This works even on CPUs that lack the instructions required for built-in TLS.

```bash
KAKUJI_USE_CURL=1 kakuji pull --image alpine:3
```

Only the value `1` selects the host command. Otherwise Kakuji uses built-in TLS and reports an error if the CPU is unsupported. Kakuji never switches clients after a connection or certificate error. Local archives, prepared files and previously pulled images used with `--pull never` work without `curl`.

### Docker-style commands

Use `container` or its alias `cont` for Docker-style options. Images pulled through either interface are available to both.

```bash
kakuji container pull --platform linux/arm64 alpine:3
kakuji cont run --pull=never alpine:3 ls -la
kakuji cont run -it alpine:3 sh
```

With `container run`, `-i` attaches standard input and `-t` allocates a pseudoterminal. A pull prepares the image for direct file-range reads on subsequent runs.

Use `-p` or `--publish` with Docker's single-port syntax. A missing host IP publishes on all IPv4 interfaces. A missing host port selects an available port and prints it to standard error.

```bash
kakuji cont run -p 127.0.0.1:8080:80 example
kakuji cont run -p 5353:53/udp example
```

Pull progress goes to standard error. With `container pull -q`, standard output contains only the resolved image name.

### Build a local image

Use `kakuji cont build -t my-app .` to build from `./Dockerfile` with the current directory as the context. Use `-f - .` to read the Dockerfile from standard input with the same context, or `-` alone for a Dockerfile without a local context.

```bash
kakuji cont build -t greeting - <<'DOCKERFILE'
FROM alpine:3
WORKDIR /app
ENV NAME=world
RUN echo "Hello, $NAME" > message
CMD ["cat", "message"]
DOCKERFILE
kakuji cont run greeting
```

Kakuji pulls a missing base image. Use `--pull` to refresh it. Each `RUN` executes inside a separate Linux guest with outbound networking disabled. Its filesystem changes become a new image layer. A successful build stores the tagged result for `cont run` and `cont save`.

Use one stage with `FROM` (including `scratch`), `ARG` (`--build-arg NAME=VALUE`), `ENV NAME=VALUE`, `WORKDIR`, `USER`, `SHELL`, `RUN`, `COPY`, `ENTRYPOINT` and `CMD`. Commands accept shell and JSON forms. `COPY` accepts literal paths, octal `--chmod` and inline files. `RUN` and `COPY` support a single heredoc per instruction.

`WORKDIR` and `COPY` resolve destination symlinks inside the image. `WORKDIR` creates missing directories as the current image user and preserves the ownership and permissions of existing directories.

Build layers omit extended attributes, including file capabilities. Hard links created together in one `RUN` are preserved. If a later `RUN` writes to one of them, OverlayFS can copy that file into the new layer while the other name still refers to the earlier version.

Keep only intended build inputs in the context. Kakuji applies `.dockerignore` rules for paths, `*`, `?`, `**` directory components and `!` exceptions. An adjacent `Dockerfile.dockerignore` inside the context takes precedence. Directory copies preserve symbolic links without following them. An explicit `COPY` source cannot be a symbolic link.

### Work with running containers

Start a container in one terminal. The name is optional.

```bash
kakuji cont run --name box -it alpine:3 sh
```

In another terminal, select it by name, full ID or a unique ID prefix. Use `ps -q` for IDs only or `ps --no-trunc` for full IDs.

```bash
kakuji cont ps
kakuji cont exec -it box sh
printf 'hello\n' | kakuji cont exec -i box sh -c 'cat > /tmp/message'
kakuji cont cp box:/tmp/message ./message
kakuji cont cp ./message box:/tmp/copy
kakuji cont stop -t 5 box
```

`exec` starts another command with the container's initial environment and working directory. Use `-i` to send input and `-t` to request a terminal. `stop` sends SIGTERM to the main command, then SIGKILL after the timeout (10 seconds by default).

`cp` copies regular files and directories in either direction. End a source directory with `/.` to copy its contents. Container paths start at `/`, even without a leading slash. The destination's parent must exist. Symbolic links, special files and tar streams are unsupported.

Only running `container run` guests appear in `ps`. Plain `kakuji run` never registers a container, even with `--image` or `--control`. Anyone who can connect to a [control endpoint](#run-another-command-in-a-guest) you enable can still access that guest.

Each `container run` launcher uses private Unix sockets scoped to the same host user and Kakuji data directory. There is no daemon or container history. If the host prohibits Unix sockets, an unnamed foreground run can still start without registration. Using `--name` requires sockets.

### Save and load images

Use `container save` to export local images as a Docker image tar. A repository name without a tag selects all its local tags. The archive contains the original image configuration and layers. Changes made inside a running guest stay in that guest.

```bash
kakuji cont save alpine:3 > alpine.tar
kakuji cont load < alpine.tar
kakuji cont save -o images.tar alpine ubuntu:24.04
kakuji cont load -i images.tar
kakuji cont run --pull=never alpine:3 ls -la
```

Both commands work offline. They support tagged `linux/arm64` images and accept `--platform linux/arm64`. Use a tag when pulling images for transfer. Digest-only references and untagged image IDs are unsupported. Loading a tag replaces the previous local image for that tag. With `load -q`, only the loaded names are printed.

`load` accepts the same [Docker tar formats](#local-images) with `manifest.json`. A tar may contain up to 64 images and 256 tags. Loading stages up to 32 GiB of source archives and prepared images before replacing local tags.

### List and remove local images

```bash
kakuji cont images
kakuji cont images --digests ubuntu
kakuji cont images -q --no-trunc ubuntu:24.04
kakuji cont rmi alpine:3 ubuntu:24.04
```

`images` lists one row per local reference. Filter by repository or tag. `IMAGE ID` is the SHA-256 of the original image configuration. Use `--no-trunc` to see the full ID. `--digests` also shows the registry digest from a pull. Imported Docker archives have no verified registry digest. `CREATED` is the creation date from the image configuration when available.

`SIZE` measures the stored Docker archive for that reference. The prepared cache uses additional space. Multiple tags can share the same files.

`rmi` removes a tag or an explicitly pulled digest reference. An omitted tag means `latest`. You can also specify a full or unambiguous short image ID. Removing all references to the same ID requires `-f` when there is more than one. Removing an image leaves guests that already opened it running.

### Image storage

On Linux, named images are stored under `$XDG_DATA_HOME/kakuji/`, with `~/.local/share/kakuji/` as the default. On macOS the directory is `~/Library/Application Support/kakuji/`. The same directory holds all persistent Kakuji data so it can be backed up or removed together.

Pulling or loading stores a Docker archive alongside the prepared image. Kakuji can prepare the local archive again if the cache is missing or the prepared format changes, even with `--pull never`. An older store with only a prepared image needs a new pull or load before `container save` can export it. Such entries also lack the name and ID needed for `container images`. You can still remove one by passing its exact name to `container rmi`.

## Commands and terminals

The image's default command runs when only the image path is given. Extra arguments replace the image's `Cmd` and are appended to its `Entrypoint` when one is configured.

When all three standard streams use the same terminal, Kakuji opens a guest pseudoterminal. If the image does not set `TERM`, Kakuji supplies `TERM=xterm` for the pseudoterminal. Use the host shell to pipe input into a guest or redirect standard output and standard error independently.

```bash
printf 'print("Hello from Kakuji")\n' | kakuji run ./app.tar python3 > output.txt
kakuji run ./app.tar bash
```

`--tty` forces a pseudoterminal and combines the guest's standard output and standard error. `--no-tty` keeps the streams separate. In an interactive shell, Ctrl+C and Ctrl+Z are sent to the foreground guest job.

## Guest environment variables

```bash
kakuji run -e MODE=dev --env LABEL= --env LANG ./app.tar python3
kakuji container run --env-file ./app.env -e MODE=dev python:3.14-slim
```

Kakuji supplies missing `HOME`, `HOSTNAME` and `PATH` values and sets `TERM=xterm` for a terminal if the image omits it. The default `HOME` comes from the guest account in `/etc/passwd` and falls back to `/`.

Both commands accept repeated `-e` or `--env` options. Use `NAME=value` to set a variable, `NAME=` for an empty value, or `NAME` to inherit the host value. If the host has no such variable, a bare name removes it from the guest. The last option for each name wins.

Only `container run` accepts Docker-style `--env-file` options. Files are read in order before explicit options. Each line contains `NAME=value` or a host variable name. Missing host names, blank lines and lines starting with `#` are skipped. Quotes and dollar signs in values are literal.

## Memory and CPUs

By default each guest gets a quarter of the host's RAM, with a minimum of 64 MiB and a maximum of 4 GiB. On Linux this accounts for visible cgroup v2 memory limits. If the host limit cannot be determined, the default is 1 GiB.

Use `kakuji run --memory 1g ./app.tar bash` to set the guest's RAM to 1 GiB. You can choose a size from 64 MiB to 64 GiB in multiples of 4 KiB. This limit applies to guest RAM. The Kakuji process also needs memory for the runtime.

Kakuji allocates host memory on demand and can return free pages while the guest is running. Linux still needs memory to track the pages available to each guest. Reducing the guest's RAM can shrink that overhead even before you start an application.

Each guest has one virtual CPU. `--host-cpus` sets an upper limit on the host CPUs that can execute guest instructions at once. The default is 1. Raising the limit does not yet enable parallel execution. Host I/O threads are outside this limit.

### Fewer devices at startup

Use `kakuji run --minimal-devices ./app.tar uname -a` to reduce startup time. Kakuji chooses which devices to skip based on measured startup costs. When you use this option, the list can change even in minor or patch releases.

This version skips creating `/dev/tty1` through `/dev/tty63` and the two virtual Wi-Fi radios. Pseudoterminals and the usual `--tty` behavior on Linux and macOS are unchanged. Leave the option off for programs like `openvt` that need a numbered console, or for programs that need a virtual wireless interface.

### KVM

On Linux, Kakuji uses its software CPU by default and never opens the host's `/dev/kvm` unless you request it. On Linux ARM64, use `--host-kvm` to run on the host's KVM device. This can speed up CPU-intensive work, but startup can be slower, especially inside a virtual machine. If Kakuji cannot initialize KVM, it reports the reason and exits before starting the guest. It never retries the command on another CPU.

Use `--kvm` to give the guest its own KVM device. Kakuji runs the outer guest on the software CPU with ARM virtualization extensions. The guest kernel creates `/dev/kvm` and manages any virtual machines inside it. This works without access to the host's `/dev/kvm`. For an inner Linux VM, use one ARM64 CPU and a GICv2 interrupt controller.

```bash
kakuji run --kvm --image alpine:3 -- ls -l /dev/kvm
kakuji run --host-kvm ./app.tar -- uname -a
```

`--kvm` and `--profile` require the software CPU. Only the software CPU reports unsupported syscalls and selected CPU exceptions in the [event log](#guest-event-log) or over Control. It also records unsupported socket operations in the local event log. All CPU backends report network denials.

### Apple Hypervisor

On Apple silicon with macOS 15 or later, `kakuji run` automatically uses Apple's Hypervisor framework (HVF) when available. If HVF is unavailable or macOS denies access, Kakuji falls back to the software CPU. Other startup errors still stop the command. Once the guest starts, Kakuji never retries the command on another CPU.

```bash
kakuji run ./app.tar -- uname -m                # Choose automatically
kakuji run --host-hvf ./app.tar -- uname -m     # Require HVF or fail before boot
kakuji run --no-host-hvf ./app.tar -- uname -m  # Skip HVF
```

With HVF, the host CPU runs the bundled ARM64 Linux kernel directly. The guest uses the same Kakuji devices and external network access still requires [explicit permission](#outbound-network-access). Kakuji allocates RAM on demand and releases whole regions that Linux reports as free.

If you set `--memory`, choose a multiple of 16 KiB to use HVF. Other valid sizes, `--kvm` and `--profile` select the software CPU. Explicit `--host-hvf` rejects these combinations and conflicts with `--host-kvm` and `--no-host-hvf`. For a local build, [sign the executable](development.md#build-on-apple-silicon) to enable HVF.

Use the [event log](#guest-event-log) to see which CPU ran the guest. Use `--no-host-hvf` for software CPU diagnostics such as unsupported syscalls. `kakuji container run` and `kakuji container build` continue to use the software CPU.

## Temporary disk

By default, each guest writes its changes to a temporary ext4 disk of 64 GiB on Linux and macOS or 256 MiB on Windows. Use `--disk` and `--disk-fs` on `kakuji run` to change the size and filesystem. The Docker-style `container run` uses the defaults.

```bash
kakuji run --memory 1G --disk 8G ./app.tar df -h /
kakuji run --disk 32G --disk-fs btrfs ./app.tar bash
kakuji run --memory 1G --disk-fs tmpfs --disk 256M ./app.tar df -h /
```

Specify 64 MiB to 1 TiB in multiples of 4 KiB, using bytes or a `K`, `M`, `G` or `T` suffix. Linux uses OverlayFS to combine the read-only image with a writable layer. The guest's `/` and `/tmp` share this space. Filesystem metadata uses part of the capacity. `/dev/shm` uses guest memory separately.

With Btrfs, you can use reflinks between files on the writable layer. A file that still lives in the read-only image cannot share its blocks with a file on the temporary disk.

On Linux and macOS, ext4 and Btrfs use a sparse file in the host temporary directory. Kakuji allocates space as the disk fills, so writes can fail if the host runs out of space first. On Linux, when the host filesystem supports hole punching, the guest can return freed blocks to the host while running. On macOS and other hosts without this support, the guest can reuse the space and the host reclaims it when the guest exits.

For short-lived tasks with small writes, `--disk-fs tmpfs` keeps changes in guest RAM and skips creating a writable disk. The default limit is about half the RAM visible to Linux. Use `--disk` to set a different ceiling. Files compete with applications for memory as you write them, so the guest can run out of RAM before reaching that ceiling. You cannot combine tmpfs with `--disk-file` or `--in-place`.

## Keep changes between runs

Use `--disk-file PATH` to save guest changes in a sparse ext4 or Btrfs file on the host. The first run creates the file. Later runs reuse its existing size and filesystem. If you specify `--disk` or `--disk-fs`, the value must match the existing disk.

```bash
kakuji run --disk 8G --disk-file ./dev.img ./app.tar sh -c 'echo hello > /message'
kakuji run --disk-file ./dev.img ./app.tar cat /message
```

You can also use this option with prepared images, named images, raw filesystems and `--idle`. The file contains OverlayFS changes in `upper/` and an internal `work/` directory. It normally lacks the programs needed to run on its own. Keep the original image. Kakuji does not record or check which image you use, so switching images can leave stale files, hide files or cause Linux to reject the mount.

Use a dedicated file for each running guest. Let the guest exit normally so Linux can finish writing and unmount the disk. Forced termination can lose changes or damage the filesystem. On hosts without hole punching, deleting a guest file frees space for reuse within the disk, but the disk file may retain its allocated host space.

Kakuji detaches loop devices when saving a disk. If another guest service such as device mapper still holds a loop open, Linux may be unable to finish unmounting the disk. Remove those mappings before exit. If Kakuji reports a disk still in use, check the filesystem before reusing it.

With [outbound access](#outbound-network-access), Kakuji mounts temporary DNS settings over `/etc/resolv.conf` for this run. Existing settings remain on disk. A symbolic link must point to a regular file.

## Share host files

Use `--mount` to share an existing host file or directory as read-only. Use `--mount-rw` to let the guest change it. Writes and deletions affect the host immediately and persist after the guest exits. Repeat either option to share more paths.

```bash
mkdir -p data results
kakuji run --mount ./data=/data ./app.tar -- ls -la /data
kakuji run --mount host:./data=guest:/data --mount-rw ./results=/out ./app.tar -- sh -c 'ls /data > /out/files'
kakuji cont run -v ./data:/data:ro -v ./results:/out alpine:3 sh -c 'ls /data > /out/files'
```

The short form `./data=/data` means `host:./data=guest:/data`. Guest destinations must be absolute and must not overlap. Kakuji creates missing parent directories in the guest. The reverse direction (`guest:/data=host:./data`) is reserved and returns an error. Docker-style `container run -v` and `--volume` default to read-write and accept `:ro` and `:rw` for bind mounts.

Kakuji opens shared files on demand. Symlinks inside a share resolve in the guest namespace. Share only paths you intend to expose to the guest. Host shares do not support special files, hard link creation, changes of ownership, or shared memory mappings.

Share the containing directory if your editor replaces files when saving. A single-file mount stays attached to the original file. On Linux and macOS hosts, guest programs can use inotify to detect host edits, even on read-only shares.

All shares in one guest use a common budget of up to 8,192 open files and directories, capped at three quarters of the host process's file descriptor limit. Linux hosts can monitor up to 16,384 shared files or directories per guest. Deep paths, host inotify limits and guest resource limits can lower these counts.

On macOS, watching a directory also uses a host file descriptor for each regular file directly inside it. Watches can use up to half the shared descriptor budget. Use polling for large directory trees or if your application needs paired rename events or notifications when a writer closes a file.

Existing host files appear to belong to root in the guest. On Linux hosts with ext2, ext3, ext4, XFS, Btrfs or tmpfs, Kakuji can remember the guest user and group that created a file or directory for the lifetime of that mount. The host owner stays unchanged. This uses a separate pool of up to 16,384 inotify watches per guest, subject to the host user's inotify limit. If tracking is unavailable or events are lost, affected files appear to belong to guest root. A non-root user may then be unable to reopen a private file.

## Outbound network access

Outbound traffic is denied by default. Guest loopback at `127.0.0.1` stays inside the guest unless a port is explicitly forwarded to the host.

Use `--allow-tcp` or `--allow-udp` to permit just one protocol. Use `--allow-net` for all supported protocols and `--allow-net-all` for all protocols and destinations. Both currently allow TCP and UDP. **Even a patch release may add protocols to these two options.**

Each destination can be a hostname, hostname wildcard, IPv4 address or IPv4 CIDR, optionally followed by `:PORT`. Repeat or combine rules to grant additional access. A narrower rule never revokes an earlier grant.

```bash
kakuji run --allow-net example.com:443 --allow-net '**.example.com:443' ./app.tar
kakuji run --allow-tcp 192.168.1.10 --allow-udp 192.168.2.0/24:123 ./app.tar
```

Quote wildcards so the shell passes them to Kakuji. The patterns follow the convention used by [Docker Sandboxes](https://docs.docker.com/reference/cli/sbx/policy/allow/network/).

| Pattern | `example.com` | `api.example.com` | `v2.api.example.com` |
| --- | --- | --- | --- |
| `example.com` | Yes | No | No |
| `*.example.com` | No | Yes | No |
| `**.example.com` | No | Yes | Yes |

Use `*.` for exactly one level and `**.` for one or more levels. To include the domain itself, add it separately as in the first example.

`--allow-net '**'` is equivalent to `--allow-net-all`. Both allow hostnames and IPv4 addresses. Use `--allow-tcp '**'` for TCP to all destinations or `--allow-udp '**:443'` for UDP to port 443 across all destinations. A bare `*` is an error.

Kakuji gives the guest a local IPv4 alias for each permitted name. It checks the name, protocol and port together before resolving the name on the host. Allowing a name such as `localhost` can give the guest access to host services.

Port forwarding and outbound TCP share up to 256 simultaneous TCP connections per guest. Low file descriptor limits can reduce this number. Connections between programs inside the guest do not use the relay.

Outbound UDP tracks up to 64 guest socket and destination pairs per guest. Reply routes expire after 60 seconds of inactivity. Only the selected peer can send replies. With standard IPv4 headers the relay accepts payloads up to 65,503 bytes from the guest and 65,507 bytes in reply. Larger datagrams are dropped. The network or host OS may impose smaller limits.

## Use another guest as a network provider

On Linux and macOS, you can keep VPN keys, routes and firewall rules in a separate guest. A root process in the working guest can change its own network settings without changing the provider's.

For example, use a provider image that brings up WireGuard on `wg0`, installs routes through it and forwards DNS queries to a resolver on the VPN. Replace the example VPN endpoint with your own. Run both commands from a private directory, in separate terminals.

```bash
# Terminal 1. Only the provider has permission to reach the VPN endpoint directly.
kakuji run --allow-udp 192.0.2.10:51820 --provide-net ./vpn.sock \
  --provide-net-uplink wg0 --provide-net-forward-with-nat ./vpn.tar

# Terminal 2. The working guest gets a default IPv4 route through the provider.
kakuji run --net-from ./vpn.sock ./app.tar -- sh
```

`--net-from` cannot be combined with outbound permissions or `--port`. If the link goes down, the guest stays running without a fallback to the host relay. Choose a provider you trust. It can see the traffic it forwards, including plaintext.

Giving the provider `--allow-net` lets its own applications make outbound connections. Sharing a network also requires a routable interface in the provider, such as a VPN tunnel or a link to another provider. The host relay for `--allow-net` does not forward client traffic.

<details>
<summary>Try it offline with two guests and no VPN</summary>

Use an image with `iproute2` and `ping`. In the first terminal, put an address in a separate network namespace inside the provider. Leave the shell open.

```bash
kakuji run --provide-net ./lab.sock --provide-net-uplink lab0 \
  --provide-net-forward-with-nat ./linux.tar -- sh -ec '
    ip netns add target
    ip link add lab0 type veth peer name peer0 netns target
    ip addr add 192.0.2.1/30 dev lab0
    ip link set lab0 up
    ip -n target addr add 192.0.2.2/30 dev peer0
    ip -n target link set peer0 up
    exec sh
  '
```

In the second terminal, ping the target through the provider. The target has no route back to the client subnet, so the reply also exercises source NAT.

```bash
kakuji run --net-from ./lab.sock ./linux.tar -- ping -n -c 1 192.0.2.2
```

Exit the first shell to stop the provider. The virtual interfaces and namespace disappear with the guest.

</details>

### Who controls forwarding?

- `--provide-net` connects guests without enabling IP forwarding. Set up your own forwarding, firewall and NAT rules inside the provider if you want full control.
- `--provide-net-uplink wg0` restricts downstream forwarding to `wg0`, even if Linux selects a different route. The provider itself can still use its own outbound permissions to establish the VPN.
- `--provide-net-forward-with-nat` requires an explicit uplink. It enables IPv4 forwarding on the relevant interfaces and masquerades downstream traffic. Setup starts when the named interface appears. The VPN can still be connecting, and the provider image must configure its addresses and routes.

**The two forwarding options are especially likely to change as we improve isolation.** To keep the same forwarding rules across upgrades, use `--provide-net` alone and manage the rules in your provider image.

Each client gets a separate Ethernet link for IPv4 traffic. The provider uses `lan0`, `lan1`, and so on. The client uses `wan0`. The first link from a standalone provider uses `10.203.1.1/30` on the provider and `10.203.1.2/30` on the client. Further links use different /30 subnets in `10.203.0.0/16`. Avoid overlapping routes. The default rules block connections between clients, requests to the provider itself and unsolicited connections to the client.

The client sends DNS queries to the provider's address on that link. Configure the provider to forward UDP and TCP port 53 to your chosen DNS server through the VPN. Kakuji does not pick a VPN resolver for you. You can [inspect the guest network](#inspect-the-guest-network) to see which route Linux selects.

To put a second firewall between your application and the VPN, have an intermediate guest receive and supply a network at the same time.

```bash
kakuji run --net-from ./vpn.sock --provide-net ./filtered.sock \
  --provide-net-uplink wan0 --provide-net-forward-with-nat ./firewall.tar
kakuji run --net-from ./filtered.sock ./app.tar -- sh
```

With automatic forwarding through `wan0`, the intermediate guest also forwards downstream DNS queries to its own provider.

### Choose a connection between guests

For guests on the same host, use a Unix socket in a private directory. Use matching versions of Kakuji at both ends. The link protocol may change in minor releases.

| Endpoint for `--provide-net` or `--net-from` | Behavior |
| --- | --- |
| `./vpn.sock`, `unix:./vpn.sock` | Unix stream. Both sides check for the same host user. |
| `@vpn`, `unix:@vpn` | Linux abstract Unix stream. No filesystem permissions. Use `./@vpn` for a file. |
| `unix-seqpacket:./vpn.sock`, `unix-dgram:@vpn` | Linux only. Both accept paths and abstract names. Only SEQPACKET checks the host user. |
| `8080`, `tcp:8080`, `udp:8080` | IPv4 loopback. A bare port selects TCP. |
| `192.0.2.2:8080`, `tcp:[::1]:8080`, `udp:192.0.2.2:8080` | Explicit TCP or UDP address. Use a numeric address to listen. |
| `fd:3` | One connected socket inherited from the parent process. Kakuji detects the socket type. Use a dedicated descriptor numbered 3 or higher. |
| `stdio:` | One client over dedicated stdin and stdout pipes. Guest stdin gets EOF and guest output goes to stderr. Use a separate endpoint for Control. |

Only `--net-from` accepts hostnames. Use `tcp:vpn:8080` or `udp:vpn:8080`. For TCP you can omit the prefix for dotted names and `localhost`, as in `vpn.example.com:8080`.

The protocol provides no encryption or peer authentication. Anyone who can reach a TCP or UDP listener can request network access through the provider. A VPN inside the provider does not protect the link to the client.

A listener accepts up to nine clients per run. A disconnected client's interface stays reserved. Restart the provider to recover the slots.

UDP links use a guest MTU of 1380 bytes to leave room for headers on a 1500-byte path. For smaller paths, consider a stream. Datagram links time out after 15 seconds without receiving a packet.

For `fd:N`, Linux and macOS support Unix stream and datagram sockets. Linux also supports Unix SEQPACKET, TCP and UDP sockets.

For a single client with two pipes, specify the **read end first, then the write end**. Each argument is an inherited pipe such as `fd:3` or an existing FIFO path. Reverse the order at the other end.

```bash
# In a private directory, create the pipes once.
mkfifo to-provider to-client

# Start these in separate terminals, within ten seconds of each other.
kakuji run --provide-net-rwpair ./to-provider ./to-client ./router.tar
kakuji run --net-from-rwpair ./to-client ./to-provider ./app.tar -- sh
```

Here `router.tar` manages forwarding itself. Kakuji leaves the FIFOs in place after exit.

## Port forwarding

`--port SOURCE=DESTINATION` forwards TCP by default. Add `/udp` to the destination for UDP. The option can be repeated.

```bash
kakuji run --port 8080=80 ./app.tar
kakuji run --port host:0.0.0.0:8080=guest:80 ./app.tar
kakuji run --port guest:5432=host:5432 ./app.tar
kakuji run --port guest:8080=host:192.168.1.10:80 ./app.tar
kakuji run --port 5353=53/udp --port guest:5053=host:53/udp ./app.tar
```

With no endpoint prefixes the source is on the host and the destination is in the guest. A bare host port uses `127.0.0.1`. Specify `0.0.0.0` on the host to publish on all IPv4 interfaces. For a guest-to-host rule, connect to the specified port on `127.0.0.1` inside the guest. The rule grants access to that one host destination. Other outbound connections still follow the network policy.

The relay connects to guest services at `127.0.0.1`. Bind the service to that address or `0.0.0.0`. The relay does not preserve the original client address.

## Mount a directory inside the guest

You can run `mount --bind` as root inside the guest without elevated privileges on the host. Both paths refer to the same guest directory until you unmount it. This example prints `hello` and leaves the host filesystem unchanged.

```bash
kakuji run ./app.tar -- sh -ec '
  mkdir /data /view
  mount --bind /data /view
  echo hello > /data/message
  cat /view/message
  umount /view
'
```

The guest also supports FUSE. A filesystem server can use `/dev/fuse` inside the guest without installing FUSE on the host.

## Mount a disk image

As root inside the guest, run `mount -o loop disk.img /mnt` to mount an ext4 or Btrfs filesystem from a guest file. The loop devices belong to the guest. No host privileges are required. Use an image with the appropriate filesystem tools to create disks or take Btrfs snapshots.

## Simulate a disk failure

Use an image with `dmsetup`, `util-linux` and `coreutils`. Create a virtual disk, tell the guest's device mapper to fail all I/O, then restore the original mapping. Flushing the buffer cache makes the next read go to the device.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
truncate -s 1M /disk.img
disk=$(losetup --find --show /disk.img)
dmsetup create demo --table "0 2048 linear $disk 0"
dmsetup mknodes demo
test -b /dev/mapper/demo
echo hello > /dev/mapper/demo
head -c 6 /dev/mapper/demo
blockdev --flushbufs /dev/mapper/demo

dmsetup reload demo --table '0 2048 error'
dmsetup resume demo
if head -c 6 /dev/mapper/demo; then exit 1; fi

dmsetup reload demo --table "0 2048 linear $disk 0"
dmsetup resume demo
head -c 6 /dev/mapper/demo
EOF
```

The first and last reads print `hello`. The middle read reports `Input/output error`. Both the disk and the mapping disappear when the guest exits.

## Use namespaces and cgroups

With util-linux installed, run `unshare --user --map-root-user id -u` as a regular guest user. It prints `0` inside the new user namespace. Guest root can also create cgroup v2 groups under `/sys/fs/cgroup` to limit CPU time, memory or process counts within the guest.

Give a child process 8 MiB and have it request a 32 MiB buffer.

```bash
kakuji run --image alpine:3 -- sh -e <<'EOF'
cd /sys/fs/cgroup
echo +memory > cgroup.subtree_control
mkdir demo
echo 8M > demo/memory.max
sh -c 'echo 0 > demo/cgroup.procs; exec dd if=/dev/zero of=/dev/null bs=32M count=1' || echo "Child exited with status $?"
grep '^oom_kill ' demo/memory.events
echo "Parent shell is still running"
EOF
```

The guest kernel kills the child. The parent stays outside the cgroup and prints `oom_kill 1` from its event counters.

You can also give one process a different view of the system's uptime. In this example, the middle reading is one day ahead. The wall clock stays the same.

```bash
kakuji run --image python:3.14-slim -- sh -e <<'EOF'
cat /proc/uptime
unshare --time --fork --boottime 86400 --monotonic 86400 cat /proc/uptime
cat /proc/uptime
EOF
```

## Start a service with systemd

Use a Debian image with systemd and util-linux installed. A new PID namespace lets systemd run as PID 1 while Kakuji's init process continues to supervise the guest. This service prints the name of PID 1 and its own cgroup, then asks systemd to exit.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
cat >/etc/systemd/system/demo.service <<'UNIT'
[Unit]
DefaultDependencies=no
SuccessAction=exit
FailureAction=exit

[Service]
Type=oneshot
ExecStart=/bin/cat /proc/1/comm /proc/self/cgroup
StandardOutput=file:/tmp/result
UNIT
container=kakuji unshare --pid --fork --mount-proc --uts /lib/systemd/systemd --unit=demo.service
cat /tmp/result
EOF
```

Expect `systemd` and `0::/system.slice/demo.service`.

## Run a container with runc

Use an image with runc, a statically linked BusyBox and standard shell tools. Run as root inside the guest. The example creates an OCI bundle in a temporary directory and sends a command to the inner shell over a pipe.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
cd "$(mktemp -d)"
mkdir -p rootfs/bin
cp "$(command -v busybox)" rootfs/bin/
ln -s busybox rootfs/bin/sh
runc spec
sed -i 's/"terminal": true/"terminal": false/' config.json
printf '%s\n' 'echo "PID $$"; /bin/busybox hostname; /bin/busybox ps' | runc run demo
runc list
EOF
```

The shell runs as PID 1 inside the container. After it exits, `runc list` shows no running containers.

## Create a virtual network interface inside a guest

Kakuji provides `/dev/net/tun` in each guest. Guest root can create TUN and TAP interfaces without root privileges on the host or access to a host TUN/TAP device. For example, use Alpine's BusyBox tools to create a TAP interface, assign it an address, inspect it and remove it. The interface and its routes belong to this guest alone.

```bash
kakuji run --image alpine:3 -- sh -ec '
  tunctl -t tap0
  ifconfig tap0 192.0.2.1 netmask 255.255.255.0 up
  ip addr show
  tunctl -d tap0
'
```

Creating a TUN or TAP interface does not connect the guest to the host network.

## Run another command in a guest

Start a guest with a control socket in a private directory. Keep the shell open.

```bash
kakuji run --control ./dev.sock ./app.tar bash
```

From another terminal in that directory, use the same guest and its files.

```bash
printf 'hello\n' | kakuji exec ./dev.sock -- wc -c
kakuji exec ./dev.sock -- python3
```

Each additional command starts with the guest's initial user, working directory and environment. A later `cd` or `export` in the first shell applies only to that shell and its children. The usual terminal detection, `--tty` and `--no-tty` work with `exec`. You can run up to 16 additional commands at once in each guest. Disconnecting signals the process groups started through that connection. Exiting the original command ends the guest.

Kakuji removes `./dev.sock` on normal exit. If the launcher is killed, the socket file can remain. Kakuji leaves existing paths alone, so use a new path or confirm the guest has stopped before removing its socket.

On Linux, `--control @dev` and `kakuji exec @dev` use an abstract Unix socket. Both sides check for the same host user. Abstract sockets have no filesystem permissions. Use `./@dev` for a file named `@dev`. HTTP over Unix sockets always takes a filesystem path.

You can also use a loopback port such as `--control 8080` and `kakuji exec 8080 -- ls`. Anyone who can connect can execute guest commands and access files shared with the guest. TCP and HTTP control endpoints have no authentication or encryption. Use them only if you trust other users and processes on the host.

For HTTP clients, select `--control http://127.0.0.1:8080` or `--control http+unix:./dev.sock` explicitly. The GUI listener is independent.

### Control a guest over standard input and output

When a program or an AI agent launches Kakuji as a subprocess, use `--control stdio:` with dedicated pipes. The parent can start additional commands, inspect guest processes and subscribe to events without opening a control port or creating a socket file. Keep the pipe handles private to the controller.

Kakuji reserves stdin and stdout for the protocol. The main command uses stream 0. This example sends a line to `cat` and closes its input.

```bash
kakuji run --control stdio: ./app.tar -- cat <<'EOF'
{"jsonrpc":"2.0","method":"data","params":{"stream":0,"fd":"stdin","data":"hello\n"}}
{"jsonrpc":"2.0","method":"eof","params":{"stream":0,"fd":"stdin"}}
EOF
```

The first message enables output. The controller reads JSON lines containing guest output, end-of-stream notifications and the exit status. Kakuji writes its own diagnostics to stderr.

### Start a guest without a main command

Use `--idle` with `--control` to wait for requests. You can omit the image and start Linux with a temporary writable root. This example takes one snapshot and exits when stdin closes.

```bash
kakuji run --control stdio: --idle <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"inspect"}
EOF
```

To use an image's files, user, working directory and environment without starting its entrypoint or default command, add a source such as `./app.tar` after `--idle`.

An idle guest has no stream 0. Keep stdin open for streaming operations. For example, send `fs.write` with a guest path and wait for `result.stream`. Send the file on that stream with `data` and `eof`, then check that `fs.done` reports `errno` 0. Use `fs.chmod` to set execute permissions before starting an uploaded static Linux arm64 program with `exec`. Use `fs.read` to stream a file back.

Closing stdin cancels outstanding streams and stops an idle stdio guest. Socket clients can disconnect and reconnect. Send `machine.shutdown` to end an idle guest explicitly.

### Inspect the guest network

List interfaces and ask guest Linux how it would route a packet. This works without an image or the `ip` command. When available, `ipv4_forwarding` shows whether Linux forwards IPv4 packets arriving on that interface.

```bash
kakuji run --control stdio: --idle <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"net.interface.list"}
{"jsonrpc":"2.0","id":2,"method":"net.route.get","params":{"destination":"127.0.0.1"}}
EOF
```

Use `net.route.list` for a summary of all guest routing tables. A lookup does not send a packet or check firewall rules or host permissions.

### Work with guest files and processes

Use `fs.list` and `fs.stat` to explore the guest filesystem. Paths resolve with the initial guest user's permissions and working directory. To keep a file open across requests, call `fs.open` and use the returned handle on the same connection. You can read, write, seek and sync the file even after renaming it. Finish with `fs.close`. Each open handle uses one guest command slot.

Use `process.list` to find a guest PID, `process.inspect` to read its Linux status and `process.signal` to send a signal. An `exec` request can set `cwd` and `env` just for that command.

### Forward connections through a control client

Use a direct connection over stdio, TCP or a Unix socket for guest sockets and open file handles. HTTP supports individual path and process operations. The controller chooses which client-side services to expose. Guest sockets use the guest's network permissions.

- To reach a guest service from the client, call `socket.connect` with `{"kind":"tcp","address":"127.0.0.1:5173"}`. Wait for `result.stream` and relay bytes between that stream and the client-side connection.
- To reach a client service from the guest, call `socket.listen` with `{"kind":"tcp","address":"127.0.0.1:0"}`. The guest can connect to the address in `result.local`. For each `socket.accepted` notification, relay its new stream to a destination chosen in advance by the controller.

Send `data` on stdin and receive it on stdout. To finish sending while still reading a response, send `eof` on stdin. Use `socket.close` to close both directions. The same operations work with guest Unix stream sockets. For UDP and Unix datagrams, use `socket.bind` and `socket.datagram` to preserve message boundaries.

### Explore the protocol

Explore the protocol offline with the same Kakuji binary. Add `--json` to any of these commands for machine-readable output. The protocol and prepared image format can change independently.

```bash
kakuji control spec
kakuji control spec exec
kakuji control spec inspect
kakuji control spec fs write
kakuji control spec process
kakuji control spec net route get
kakuji control spec socket listen
kakuji control spec machine shutdown
kakuji control spec events subscribe
kakuji control spec http
kakuji control spec --all
```

You can also [browse the protocol by topic](../src/cli/test/resources/spec/) or [read the full specification](../src/cli/test/resources/spec/all.txt) on GitHub. The CLI tests compare these files with the output of `kakuji control spec`.

## Browser GUI

On Linux and macOS, `--gui` starts Kakuji's Wayland display server inside the guest and provides a virtual sound card. Use a standard `linux/arm64` image with the app installed. You don't need to install a desktop environment or a display server in the image. X11-only apps are unsupported.

For example, start Firefox from a Debian image with `firefox-esr` installed. Open the printed URL in your host browser.

```bash
kakuji run --gui 8080 ./firefox.tar -- firefox-esr
```

`--gui` does not grant [outbound network access](#outbound-network-access). To visit a specific site, allow its HTTPS endpoint. Use `--gui 0` to let the host pick a free port.

```bash
kakuji run --gui 0 --allow-net example.com:443 ./firefox.tar -- firefox-esr https://example.com
```

- **Reconnect.** Closing the viewer tab leaves the app running. Open the URL again or click **Reconnect** after a disconnect. Opening the viewer in another tab transfers control to that tab.
- **Sound.** Click the speaker icon (**Enable sound**) to hear guest audio. Click it again (**Mute sound**) to mute it. Sound starts muted on each connection.
- **Text input.** You can use your host's input method (IME) in supported apps. The guest needs fonts for the characters you type, such as `fonts-noto-cjk` on Debian for Japanese.
- **Clipboard.** Transfer up to 4 MiB of plain text at a time. Copy with Ctrl+C or Ctrl+Insert and cut with Ctrl+X (⌘C or ⌘X on macOS). The browser must allow clipboard writes. To paste into the guest, use your browser's paste shortcut. The viewer skips pastes that contain no text or exceed the size limit.
  If a copy is still in progress, wait for it to finish and paste again. If the transfer failed or was interrupted, the viewer skips the next paste so you can check your clipboard. To paste from the guest's own clipboard, use the app's **Edit → Paste** menu.

A bare port binds to `127.0.0.1`. An explicit address such as
`--gui 0.0.0.0:8080` or `--gui '[::1]:8080'` selects a host interface.
Anyone who can reach the HTTP listener can view and control the guest.
Kakuji serves the embedded viewer over plain HTTP without authentication. Focusing the viewer alone does not share your clipboard with the guest.

For a wland image that serves its own viewer on port 8080, run `kakuji run --port 59080=8080 ./wland.tar -- l3afpad` and open `http://127.0.0.1:59080/`.

## VNC

On Linux and macOS, use `--vnc` instead of `--gui` to open a Wayland app in a VNC client. Kakuji provides the VNC server, so the guest image only needs the app and its dependencies.

```bash
kakuji run --vnc 5900 ./firefox.tar -- firefox-esr
```

Connect to `127.0.0.1` on TCP port `5900`. Use `--vnc 0` to let the host pick a free port and print the address. You can also specify an IP address and port, such as `--vnc '[::1]:5900'`. This does not grant the guest [outbound network access](#outbound-network-access).

**Keep the listener on loopback.** By default, anyone who can connect can view and control the guest. To require a password, use `--vnc-password-file`. Classic VNC authentication does not encrypt the session.

```bash
kakuji run --vnc 5900 --vnc-password-file ./vnc-password ./firefox.tar -- firefox-esr
```

Use a plain text file with one password of 1 to 8 bytes. Kakuji reads it once on the host before starting the guest. Spaces count. The password cannot contain NUL, CR or LF, but the file may end with a single LF or CRLF. For a local demo in Bash or Zsh, try `--vnc-password-file <(echo 'demo')`.

Disconnecting leaves the app running. A new viewer takes over only after completing the VNC handshake, including password authentication if enabled. The default desktop is 1280×720.

Click a window to bring it to the front. If your VNC client forwards the shortcuts, use `Alt+Tab` to cycle through windows and `Alt+Shift+Tab` to go back. Minimizing a window moves it behind the others.

VNC supports a mouse and a US keyboard layout. For host IME input, sound or clipboard sharing, use the [browser GUI](#browser-gui).

## RDP

On a Linux or macOS host, use `--rdp` to open a Wayland app in a Remote Desktop client. Kakuji provides the RDP server. You only need the app and its dependencies in the guest image.

```bash
kakuji run --rdp 3389 ./firefox.tar -- firefox-esr
```

Connect to `127.0.0.1:3389`. Use `--rdp 0` to let the host pick a free port, or specify an IP address and port such as `--rdp '[::1]:3389'`. The listener runs on the host and grants the guest no [outbound network access](#outbound-network-access).

**Keep the listener on loopback.** Kakuji does not authenticate clients. Anyone who can connect can view and control the guest. Choose a client that supports TLS without Network Level Authentication (NLA). Do not enter real login credentials.

Kakuji requires TLS and generates a new self-signed certificate for each run. Compare the SHA-256 fingerprint in your client with the one Kakuji prints to standard error. If the host CPU cannot run the built-in TLS implementation, `--rdp` fails before guest startup.

For example, open a second terminal and run FreeRDP 3. Replace `FINGERPRINT` with the value after `RDP certificate SHA-256:`, including the colons. The placeholder username and empty password prevent login prompts.

```bash
xfreerdp3 /v:127.0.0.1:3389 /u:guest /p: \
  /cert:fingerprint:sha256:FINGERPRINT -clipboard
```

Kakuji sets the [display size and density](#display-size-and-density) when the guest starts. The default is 1280×720 at 1× density. Disconnecting leaves the app running. A new client takes over after completing the connection.

RDP supports a mouse and a US keyboard layout. If your client sends Unicode text, apps that support Wayland text input can receive it. For host IME composition, sound or clipboard sharing, use the [browser GUI](#browser-gui).

## Display size and density

For sharper text and icons on a HiDPI display, try `--display-density 2`. This asks apps to draw with twice as many pixels in each direction while keeping the same workspace. For more room to fit windows, increase `--display-size`.

```bash
kakuji run --vnc 5900 --display-density 2 ./firefox.tar -- firefox-esr
```

Both options work with `--gui`, `--vnc` and `--rdp`. Choose one viewer per guest. The following VNC and RDP examples all send the same number of pixels.

| VNC or RDP options | Workspace seen by apps | Image sent to the viewer |
| --- | --- | --- |
| `--display-size 2560x1440` | 2560×1440 | 2560×1440 |
| `--display-density 2` | 1280×720 | 2560×1440 |
| `--display-size 2560x1440 --display-density 1.25` | 2048×1152 | 2560×1440 |

The browser GUI follows the browser window size and pixel density by default. Setting only the density keeps the workspace responsive to window resizing. Setting `--display-size WIDTHxHEIGHT` fixes the workspace, with a default density of 1.

`--display-density` accepts values from 1 to 4, including 1.25 and 1.5, rounded to the nearest 1/120. This range applies only to explicit settings. With a fixed size, Kakuji divides each dimension by the density and rounds to the nearest whole unit, with a minimum of 1. VNC and RDP use the requested pixel dimensions. The browser receives each window separately, so its pixel count can vary with rounding and how the app handles the requested density.

`--display-size` allows up to 8192 pixels per side and 14,745,600 pixels in total. High densities use more memory and bandwidth. Apps that round the density to a whole number may hit rendering or buffer limits sooner.

## Guest event log

Use `--event-log PATH` to diagnose a guest without mixing diagnostics into its output. Kakuji creates a new file on the host with owner-only permissions. Choose a fresh path for each run. You can read the JSON Lines file while the guest is running.

```bash
kakuji run --event-log ./events.jsonl --allow-net example.com:443 ./app.tar bash
```

For live diagnostics, use `kakuji run --event-log /dev/stderr ./app.tar bash`. Kakuji writes events to its standard error stream, which can also carry guest output and warnings. Use a separate file if you need to parse every line as JSON.

Each record includes the elapsed time in microseconds (`elapsed_us`) and one of these events.

- On Linux hosts, `host.sandbox` is the first record. It identifies the CPU backend (`cpu` is `software` or `kvm`) and reports `landlock` and `seccomp` as `applied` or `unavailable` for the worker before it loads the image. When KVM is active, `kvm` reports the same protections for the virtual CPU process. Only the local event log receives this record.
- On Apple silicon, `host.cpu` identifies the CPU backend selected for the guest (`cpu` is `hvf` or `software`). Only the local event log receives this record.
- `syscall.unsupported` records an `ENOSYS` result with the AArch64 syscall number and its name when known. Programs sometimes probe a feature and successfully fall back.
- `socket.unsupported_family` records the requested address family, socket type and protocol when `socket` returns `EAFNOSUPPORT`.
- `socket.unsupported_option` records the operation, level and option number when `getsockopt` or `setsockopt` returns `ENOPROTOOPT`. The option value stays private.
- `cpu.exception` records an undefined instruction, breakpoint or alignment fault. Linux decides how to handle the exception. The program may continue running.
- `network.denied` records a DNS lookup, TCP connection or UDP datagram rejected by an outbound permission rule. With outbound access disabled, requests stay inside the guest and produce no such event. Failures after authorization also produce no such event.

The guest process and thread IDs (`pid` and `tid`) are available for syscall and socket events and `cpu.exception`. Both are `null` for network denials, `host.sandbox` and `host.cpu`.

The log can contain guest addresses, hostnames and IP addresses. Kakuji omits command text, environment variables and packet contents. Repeated events produce separate lines. A write failure stops logging and produces a warning while the guest continues.

## Guest profiling

`--profile PATH` writes timing data to a new owner-only JSON Lines file. To view updates during an interactive session, run `tail -f ./profile.jsonl` in another terminal. You can also use `--event-log` with a separate path. Both files use the same monotonic clock, starting in the worker before image loading. Image downloads and launcher startup are outside the measurement.

```bash
kakuji run --profile ./profile.jsonl --event-log ./events.jsonl ./app.tar bash
```

- `profile.start` marks the start of setup. `profile.ready` marks the point just before the guest kernel begins executing.
- `profile.sample` gives cumulative totals roughly once a second while the guest runs, including while it waits for input. `profile.finish` adds the guest exit code, or `null` if the worker encountered an error.
- `stdio.input` marks delivery of input to the guest console. `stdio.output` marks the first output and the first output after input. Terminal echo or a background job can produce output before the command finishes.

Times are in microseconds. For a breakdown of elapsed time, add `setup_us`, `cpu_us`, `syscall_us`, `idle_us` and `other_us`. Use `user_us` and `kernel_us` to compare time spent running applications and Linux. Those counters overlap the breakdown. Profiling adds overhead and is off by default.

## CLI help

Choose a command to read its full help text. For your installed version, append `--help` to the command.

- [`kakuji`](../src/cli/test/resources/help_kakuji.txt)
  - [`kakuji run`](../src/cli/test/resources/help_kakuji_run.txt)
  - [`kakuji pull`](../src/cli/test/resources/help_kakuji_pull.txt)
  - [`kakuji prepare`](../src/cli/test/resources/help_kakuji_prepare.txt)
  - [`kakuji exec`](../src/cli/test/resources/help_kakuji_exec.txt)
  - [`kakuji control`](../src/cli/test/resources/help_kakuji_control.txt)
    - [`kakuji control spec`](../src/cli/test/resources/help_kakuji_control_spec.txt)
  - [`kakuji container`](../src/cli/test/resources/help_kakuji_container.txt) (alias `kakuji cont`)
    - [`kakuji container build`](../src/cli/test/resources/help_kakuji_container_build.txt)
    - [`kakuji container run`](../src/cli/test/resources/help_kakuji_container_run.txt)
    - [`kakuji container ps`](../src/cli/test/resources/help_kakuji_container_ps.txt)
    - [`kakuji container exec`](../src/cli/test/resources/help_kakuji_container_exec.txt)
    - [`kakuji container cp`](../src/cli/test/resources/help_kakuji_container_cp.txt)
    - [`kakuji container stop`](../src/cli/test/resources/help_kakuji_container_stop.txt)
    - [`kakuji container pull`](../src/cli/test/resources/help_kakuji_container_pull.txt)
    - [`kakuji container save`](../src/cli/test/resources/help_kakuji_container_save.txt)
    - [`kakuji container load`](../src/cli/test/resources/help_kakuji_container_load.txt)
    - [`kakuji container images`](../src/cli/test/resources/help_kakuji_container_images.txt)
    - [`kakuji container rmi`](../src/cli/test/resources/help_kakuji_container_rmi.txt)
