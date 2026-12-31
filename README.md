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

Linux in an unprivileged process. Full root privileges inside, ordinary user privileges outside. Boots to a shell in under a second. Translating Linux into safe Rust makes hardware virtualization optional.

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

# Bring up a WireGuard interface in the guest kernel
kakuji run --image alpine:3 -- sh -ec 'ip link add wg0 type wireguard; ip link set wg0 up; ip link show wg0'
```

On Windows, use a local image with `kakuji.exe`. See [Windows downloads, examples and limitations](docs/usage.md#windows).

Run Kakuji as a regular user on the host. Each example below runs as root in a fresh guest. For `./linux.tar`, use a `linux/arm64` Docker image archive with the listed tools and root as the default user.

<details>
<summary><h3>Run unprivileged — WireGuard, virtual Wi-Fi, TAP, and netem</h3></summary>

#### Connect two network namespaces over WireGuard

Use an image with `iproute2`, `wireguard-tools` and `ping`. Both ends of the tunnel live in the guest. WireGuard carries the ping over the guest's loopback interface, so you can try it offline.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
ip netns add peer
for dev in wg0 wg1; do
  ip link add "$dev" type wireguard
  wg genkey | wg set "$dev" private-key /dev/stdin
done
wg set wg1 listen-port 51820 peer "$(wg show wg0 public-key)" allowed-ips 192.0.2.1/32
wg set wg0 peer "$(wg show wg1 public-key)" allowed-ips 192.0.2.2/32 endpoint 127.0.0.1:51820

ip link set wg1 netns peer
ip addr add 192.0.2.1/24 dev wg0
ip -n peer addr add 192.0.2.2/24 dev wg1
ip link set wg0 up
ip -n peer link set wg1 up
ping -c 1 192.0.2.2
ip netns exec peer ping -c 1 192.0.2.1
wg show wg0
EOF
```

Both pings should receive a reply. Look for the latest handshake and the transfer counters in the output of `wg show`.

#### Connect a client to a virtual Wi-Fi access point

Use an image with `hostapd`, `iw`, `iproute2`, `iputils-ping` and `coreutils`. Linux simulates two radios inside the guest. Put the client in its own network namespace so the ping travels over the simulated link. The host's Wi-Fi stays untouched.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
ip netns add client
iw phy phy1 set netns name client
printf '%s\n' interface=wlan0 ssid=Kakuji hw_mode=g channel=1 > /tmp/ap.conf
hostapd -B /tmp/ap.conf
ip addr add 192.0.2.1/24 dev wlan0
ip -n client link set wlan1 up
ip -n client addr add 192.0.2.2/24 dev wlan1
ip netns exec client timeout 10 iw dev wlan1 connect -w Kakuji 2412
ip netns exec client iw dev wlan1 link
ip netns exec client ping -n -c 1 -W 5 192.0.2.1
EOF
```

#### Add 200 ms of latency to a round trip on localhost

Use an image with `tc` and `ping`. The guest kernel delays both the request and the reply by 100 ms. Only the middle ping sees the extra delay.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
ping -c 1 127.0.0.1
tc qdisc add dev lo root netem delay 100ms
ping -c 1 127.0.0.1
tc qdisc del dev lo root
ping -c 1 127.0.0.1
EOF
```

You can also [assign an address to a TAP interface](docs/usage.md#create-a-virtual-network-interface-inside-a-guest) without giving the guest access to the host's network.

</details>

<details>
<summary><h3>Run unprivileged — Btrfs, LVM, LUKS, Device Mapper, and FUSE</h3></summary>

#### Take a Btrfs snapshot on a 1 TiB virtual disk using only a few MiB

Use an image with `btrfs-progs`, `util-linux` and standard shell tools.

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

#### Double an LVM volume without unmounting ext4

Use an image with `lvm2`, `e2fsprogs`, `util-linux` and `coreutils`. Add a second virtual disk to the volume group, then grow the volume and its filesystem. Since the guest runs the shell directly, let LVM create the device nodes without waiting for udev.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
truncate -s 128M /a.img /b.img
vgcreate demo "$(losetup --find --show /a.img)"
lvcreate --config 'activation { udev_rules=0 }' -n data -l 100%FREE demo
mkfs.ext4 -q /dev/demo/data
mount /dev/demo/data /mnt
echo hello > /mnt/file
df -h /mnt

vgextend demo "$(losetup --find --show /b.img)"
lvextend -l +100%FREE /dev/demo/data
resize2fs /dev/demo/data
df -h /mnt
cat /mnt/file
EOF
```

The second `df` shows the extra space. The filesystem stays mounted and the file still reads `hello`.

#### Encrypt a virtual disk with LUKS and open it again

Use an image with `cryptsetup`, `e2fsprogs`, `util-linux` and `coreutils`. This demo uses a random key and a small memory budget for key derivation. Both the key and the disk disappear when the guest exits.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
cd "$(mktemp -d)"
truncate -s 64M disk.img
head -c 64 /dev/urandom > key
cryptsetup luksFormat --batch-mode --type luks2 --key-file key \
  --pbkdf-memory 16384 --pbkdf-force-iterations 4 disk.img
cryptsetup open --key-file key disk.img vault
cryptsetup status vault
mkfs.ext4 -q /dev/mapper/vault
mount /dev/mapper/vault /mnt
echo hello > /mnt/message
umount /mnt
cryptsetup close vault

cryptsetup open --key-file key disk.img vault
mount /dev/mapper/vault /mnt
cat /mnt/message
umount /mnt
cryptsetup close vault
EOF
```

The status shows a LUKS2 mapping. After reopening the disk, `cat` prints `hello`.

#### Simulate a bad disk block and recover from it

Use an image with `dmsetup`, `util-linux` and GNU `coreutils`. The guest's Device Mapper makes one block fail on read. Writing a new block clears the fault.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
truncate -s 1M /disk.img
disk=$(losetup --find --show /disk.img)
dmsetup create demo --table "0 2048 dust $disk 0 4096"
dmsetup mknodes demo
dmsetup message demo 0 addbadblock 1
dmsetup message demo 0 enable
read_block() {
  dd if=/dev/mapper/demo of=/dev/null bs=4096 skip=1 count=1 iflag=direct status=none
}
if read_block; then exit 1; fi
dd if=/dev/zero of=/dev/mapper/demo bs=4096 seek=1 count=1 oflag=direct status=none
read_block
echo "Read succeeded"
dmsetup remove demo
losetup -d "$disk"
EOF
```

The first read reports an I/O error. The second prints `Read succeeded`.

#### Mount a FUSE filesystem without installing FUSE on the host

Use an image with `fuse-overlayfs` and `fuse3`. The guest mounts a writable overlay on top of the original files.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
mkdir /lower /upper /work
echo original > /lower/file
fuse-overlayfs -o lowerdir=/lower,upperdir=/upper,workdir=/work /mnt
cat /mnt/file
echo edited > /mnt/file
grep -H . /lower/file /mnt/file /upper/file
fusermount3 -u /mnt
EOF
```

The edit appears in `/mnt` and `/upper`. The file in `/lower` still reads `original`.

Use [Device Mapper to simulate a disk failure](docs/usage.md#simulate-a-disk-failure) and restore access to the data.

</details>

<details>
<summary><h3>Run unprivileged — Kernel modules, eBPF, namespaces, and cgroups</h3></summary>

#### Load a kernel module to create a network interface

Use an image with `insmod`, `rmmod` and `ip`, such as Alpine. Take [`dummy.ko` from the same build as the guest kernel](docs/development.md#guest-kernel-modules). The interface appears in the guest and disappears when you unload the module.

```bash
kakuji run --mount ./dummy.ko=/dummy.ko ./linux.tar -- sh -e <<'EOF'
insmod /dummy.ko
ip link show dummy0
rmmod dummy
test ! -e /sys/class/net/dummy0
EOF
```

#### Read and write an eBPF map in the guest kernel

Use an image with `bpftool`. The last command prints the value 42 as `2a 00 00 00` in hexadecimal.

```bash
kakuji run ./linux.tar -- sh -e <<'EOF'
bpftool map create /sys/fs/bpf/demo type array key 4 value 4 entries 1 name demo
bpftool map update name demo key 0 0 0 0 value 42 0 0 0
bpftool map dump name demo
EOF
```

#### Give a child process 8 MiB of memory

The child asks for 32 MiB, so the guest kernel kills it. The parent shell stays outside the cgroup and prints `oom_kill 1`.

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

Try [giving one process a different system uptime](docs/usage.md#use-namespaces-and-cgroups) with a time namespace.

</details>

<details>
<summary><h3>Run unprivileged — KVM, systemd, and runc</h3></summary>

#### Run Kakuji inside Kakuji

Give the guest its own `/dev/kvm` even when the host has none. This example uses host mounts on Linux or macOS. Save an ARM64 Alpine image as `alpine.tar` and the Linux ARM64 release binary as `kakuji-linux-arm64`.

```bash
kakuji run --kvm --memory 768M \
  --mount ./kakuji-linux-arm64=/kakuji --mount ./alpine.tar=/alpine.tar \
  ./alpine.tar -- /kakuji run --host-kvm --memory 128M /alpine.tar -- uname -a
```

**For faster nested runs, use `--kvm` for the outer guest and `--host-kvm` for the inner guest.** The inner Kakuji uses the outer guest's `/dev/kvm` to run a second Linux kernel without adding another layer of CPU emulation.

#### Start a service with systemd as PID 1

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

#### Run a container inside the guest with runc

Use an image with `runc`, a statically linked BusyBox and standard shell tools. This example creates an OCI bundle in a temporary directory and sends commands to the container's shell over a pipe.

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

</details>

[`kakuji run --help`](src/cli/test/resources/help_kakuji_run.txt)

In Docker, similar operations often require [relaxing the default security restrictions](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities) with `--cap-add`, `--device` or, in some cases, `--privileged`.

Kakuji means "each individually" in Japanese. The name also plays on *kaku* ("core") because each environment has its own Linux kernel.

## Use cases

- Run privileged Linux workloads without weakening your existing sandbox.
- Give each AI agent its own Linux environment.
- [Route multiple guests through a shared VPN or firewall.](#network-gateways)
- Experiment with Linux kernel features.
- Test software across Linux distributions.
- Spin up disposable development environments.
- Run Linux applications on macOS.

## Philosophy

### Portable by design

Linux environments should be as easy to distribute as files.

- One executable includes the Linux kernel, init program and browser GUI.
- A Docker image archive or a prepared `.kakuji` file is enough to run offline.
- A registry is optional. You can pull an image once and take it with you.

### Unprivileged by design

You can give a program root privileges in its own Linux environment while keeping the host's existing restrictions in place.

- Independent filesystems, processes and network stacks.
- No host KVM device or hardware virtualization required.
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
- A fresh [temporary disk](docs/usage.md#temporary-disk) by default. Only `--in-place` writes back to the source image.

### Memory on demand

Setting [`--memory 4G`](docs/usage.md#memory-and-cpus) doesn't allocate 4 GiB of host memory up front. Kakuji allocates memory as needed and uses `virtio-balloon` free page reporting to return unused memory to the host while the guest is still running.

This makes it practical to run multiple independent Linux environments side by side.

For shells and small scripts, try `--memory 1g` if the default guest RAM limit is higher than 1 GiB. A lower limit can reduce host memory use even when the guest is idle.

```bash
kakuji run --memory 1g --image python:3.14-slim bash
```

### Disk space on demand

On Linux and macOS, each guest gets a 64 GiB temporary disk by default. A sparse file on the host grows as you write. Use [`--disk` and `--disk-fs`](docs/usage.md#temporary-disk) to choose the capacity and filesystem or keep changes in guest RAM with `--disk-fs tmpfs`.

```bash
kakuji run --memory 1G --disk 8G --disk-fs btrfs --image alpine:3 df -h /
```

Use [`--disk-file`](docs/usage.md#keep-changes-between-runs) to keep changes in a separate file between runs.

```bash
kakuji run --disk-file ./work.img --image alpine:3 sh -c 'echo hello > /message'
kakuji run --disk-file ./work.img --image alpine:3 cat /message
```

With a [raw ext4 or Btrfs filesystem](docs/usage.md#raw-filesystems), you can also write directly to the image. With `--in-place`, changes persist even if the command fails.

```bash
kakuji run ./debian.img                          # Discard changes on exit
kakuji run --disk-file ./delta.img ./debian.img  # Keep changes in delta.img
kakuji run --in-place ./debian.img               # Write directly to debian.img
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

Outbound traffic is denied by default. Each guest has its own loopback interface. You can allow outbound TCP or UDP to selected destinations and forward individual ports.

```bash
# Allow both TCP and UDP to one destination
kakuji run --allow-net example.com:443 --image alpine:3 sh

# Allow TCP only
kakuji run --allow-tcp example.com:443 --image alpine:3 sh

# Serve a guest directory at http://127.0.0.1:8080 on the host
kakuji run --port 8080=8000 --image python:3.14-slim python3 -m http.server 8000 --directory /tmp

# Let the guest reach a database on the host
kakuji run --port guest:5432=host:5432 --image alpine:3 sh
```

[Outbound permissions](docs/usage.md#outbound-network-access) · [Port forwarding](docs/usage.md#port-forwarding)

## Network gateways

On Linux and macOS, you can keep VPN keys and firewall rules in a separate gateway guest. Root access in an application guest doesn't extend to the gateway.

You can share a gateway across guests and chain gateways together. Here, an AI agent and a development shell share a VPN. The agent's traffic passes through a separate firewall first.

```mermaid
flowchart LR
    agent[AI agent] --> firewall[Firewall] --> vpn[VPN gateway]
    shell[Development shell] --> vpn
    vpn --> internet[Internet]
```

Run each command in a separate terminal from the same private directory. Start with an image that sets up WireGuard on `wg0`, routes traffic through it and forwards DNS queries over the VPN. Replace the example endpoint with your own.

```bash
kakuji run --provide-net ./vpn.sock --allow-udp 192.0.2.10:51820 \
  --provide-net-uplink wg0 --provide-net-forward-with-nat ./vpn.tar
```

The firewall guest uses `--net-from` to reach the VPN gateway through `wan0` and `--provide-net` to serve the agent. Use an image that loads your firewall rules.

```bash
kakuji run --net-from ./vpn.sock --provide-net ./filtered.sock \
  --provide-net-uplink wan0 --provide-net-forward-with-nat ./firewall.tar
```

Once both gateways are ready, connect the two guests.

```bash
kakuji run --net-from ./filtered.sock ./agent.tar
kakuji run --net-from ./vpn.sock ./dev.tar -- sh
```

Each connection gets its own virtual network interface on the gateway. If a link goes down, guests using `--net-from` have no fallback to the host network.

Without changing the agent's image, you can run `tcpdump` in the firewall guest to see which IP addresses the agent contacts.

[Try it offline without a VPN](docs/usage.md#use-another-guest-as-a-network-provider) · [Configure forwarding](docs/usage.md#who-controls-forwarding) · [Connection types](docs/usage.md#choose-a-connection-between-guests)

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

For LLMs and AI agents, we recommend starting with `kakuji control spec --json`. Then look up one operation at a time, such as `kakuji control spec fs write --json`, to get its parameters, results and message examples.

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

`run`, `prepare` and `cont load` also accept Docker archives compressed with gzip or Zstandard. Kakuji detects the format from the file contents.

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

`kakuji container` (alias `kakuji cont`) supports the [Docker-style commands](docs/usage.md#docker-style-commands) `run`, `ps`, `exec`, `cp`, `stop`, `build`, `pull`, `images`, `rmi`, `save` and `load`.

```bash
kakuji run --image python:3.14-slim bash
docker run -it python:3.14-slim bash
kakuji cont run -it python:3.14-slim bash
```

## GUI

Run a Wayland app directly from a standard `linux/arm64` image. This example uses a Debian image with `firefox-esr` installed.

```bash
kakuji run --gui 8080 ./firefox.tar -- firefox-esr
```

Open the printed URL in your [browser](docs/usage.md#browser-gui). To use a desktop client, replace `--gui 8080` with [`--vnc 5900`](docs/usage.md#vnc) or [`--rdp 3389`](docs/usage.md#rdp). All three listen on `127.0.0.1` by default.

## Observability

Diagnose a program without mixing diagnostics into its output.

- [`--event-log events.jsonl`](docs/usage.md#guest-event-log) records denied connections, the selected CPU backend on Apple silicon and worker protections on Linux. The software CPU also reports unsupported syscalls and socket operations and selected CPU exceptions.
- [`--profile profile.jsonl`](docs/usage.md#guest-profiling) shows time spent in setup, Linux, userspace and idle waits.
- [Control events](src/cli/test/resources/spec/events/overview.txt) let a client subscribe while a guest is running.

## How it works

Kakuji bundles an ARM64 Linux kernel and [translates it to safe Rust](tools/kernel-build/) at build time. Its [software CPU](src/machine/) uses that translation without generating machine code at runtime. With hardware virtualization, the host CPU runs the ARM64 kernel directly. In both cases, Linux handles system calls, scheduling, virtual memory, filesystems and networking.

On Apple silicon with macOS 15 or later, `kakuji run` uses [Apple Hypervisor](docs/usage.md#apple-hypervisor) when available. Use `--no-host-hvf` to keep using the software CPU. On Linux ARM64, hardware acceleration requires [`--host-kvm`](docs/usage.md#kvm).

Kakuji allocates memory on demand and can return free pages to the host while the guest runs. Each guest has one virtual CPU. Some ARM64 instructions and devices are still unsupported.

## Development

[Build from source](docs/development.md#build) · [Run tests](docs/development.md#tests) · [CLI guide](docs/usage.md) · [Changelog](CHANGELOG.md)

## Licenses

Kakuji's source code and prebuilt binaries are both available for free under open source licenses.

- **Source code** — Kakuji's original code uses the [MIT License](LICENSE).
- **Prebuilt binaries** — Each executable includes Linux and is distributed as a whole under [GPLv2 only](https://opensource.org/license/gpl-2-0).

For the corresponding source, download `kakuji-source-with-linux.tar.gz` from the same release or Actions run. GitHub's automatic source downloads omit the Linux, Graviola and crosvm submodules. [Verify a download](docs/distribution/attestation.md) · [License details](docs/distribution/licenses.md)
