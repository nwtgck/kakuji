# Host resource policy

[Using Kakuji](usage.md) · [Building and testing](development.md)

Run `kakuji --show-policy` before a command to see what it may access on the
host. The command exits after the preview. You can run it with a missing
image, a closed control socket, or a Dockerfile that has yet to be written.

```bash
kakuji --show-policy run --image alpine:3
kakuji --show-policy=json run --mount ./project=/src --allow-tcp '*.example.test:443' ./app.tar
```

In the first example Kakuji can contact a registry if the image is missing.
The guest has no outbound TCP or UDP access. In the second, the guest can
read `./project` at `/src` and connect over TCP to a single subdomain level
such as `api.example.test` on port 443. The host resolves allowed names,
which can include names that resolve to local addresses.

## Reading the report

The report groups operations by who can use them. These groups help you
review an invocation. Each component receives a narrower set of operations
when Kakuji runs.

| JSON subject | What to review |
| --- | --- |
| `kakuji` | Resources selected by the caller, such as input files, image downloads, session lookup, and log creation. |
| `guest` | Host resources the guest can use, such as streams, shared paths, disk writes, and outbound connections. |
| `client` | Host endpoints that accept clients, including control, the GUI, and forwarded ports. A controller can use the access already granted to the guest. |
| `runtime` | Resources needed to run the command, such as workers, memory sizing, temporary files, and optional hardware acceleration. |

Linux inside the guest decides guest-only operations. For example, enabling
guest KVM with `--kvm` does not request the host's `/dev/kvm`. The separate
`--host-kvm` option does.

On Apple silicon, `kakuji run` can select [Apple Hypervisor](usage.md#apple-hypervisor)
automatically. The preview reports `cpu.hvf` under `runtime` with the condition
`hvf_available` when the command allows automatic selection. It never probes
the framework. `--host-hvf` makes this operation mandatory and
`--no-host-hvf` omits it. The [event log](usage.md#guest-event-log) records
the actual choice in `host.cpu`.

The preview describes possible access. It does not inspect file contents,
resolve paths or names, read requested environment values, contact services,
probe the terminal, or start workers. It reports conditions such as
`image_missing` and `named_base` instead. The actual command can still fail
when it tries to acquire a resource. A preview reserves nothing for a later
invocation. The report covers application-level access. Incidental OS and
library activity, such as the files a system resolver consults, is outside
its scope.

JSON includes `schema`, `platform`, `command`, and an array of `entries`.
Each entry identifies the `subject`, `operation`, `target`, `reason`,
`condition`, and `lifetime`. Paths normally use strings. Paths that cannot
be represented as Unicode use `unix_bytes` or `windows_wide` arrays.
Both formats may change incompatibly in minor releases.

Host paths, variable names, image names, and addresses can appear in the
report. Guest arguments, literal environment values, and build argument
values stay out of it. A bare `--env NAME` requests the host value if set.
An explicit `--env NAME=value` needs no such lookup.

See a complete Linux example in [text](../src/cli/test/resources/policy/run_image.txt)
or [JSON](../src/cli/test/resources/policy/run_image.json).

## Command coverage

Each row lists the scopes the command can request. The selected arguments
and platform determine which apply. All commands can report diagnostics.
`cont` is the fixed alias for `container`.

| Command | Host operations and delegated access |
| --- | --- |
| `run` | Read a local image, obtain a named image or start empty with `--idle`. Select storage, runtime, guest environment, streams, shares, egress, forwards, Control, GUI and optional diagnostics. Never register a container. |
| `prepare` | Read a tar or stdin, or obtain a named image. Prepare or copy it into a dedicated stdout stream or a selected output file. |
| `pull` | Fetch the selected public image and publish the archive and prepared cache in the local image store. |
| `exec` | Connect to the chosen direct Unix or loopback TCP Control endpoint. Bridge streams and optional terminal. The remote guest's existing grants are unknown locally. |
| `control spec` | Print built-in documentation. No running guest, store or connection required. |
| `container build` | Read the selected context, ignore rules and Dockerfile, including an explicit external `-f` or stdin. Obtain the base selected by `FROM`. Run build steps in guests, use scratch storage and publish the specified tags. |
| `container pull` | Fetch and publish the selected image using the shared store. |
| `container run` | Obtain a named image. Select guest streams, environment imports including `--env-file`, volumes and published ports. Request a private session registration and its cleanup. |
| `container ps` | Enumerate active registrations. Session lookup can create the private directory, take locks and remove stale records and sockets. |
| `container exec` | Look up one session, including possible housekeeping, then connect and bridge streams. |
| `container cp` | Look up one session and connect. Read the chosen local source or publish under the chosen local destination. The client owns the host path. |
| `container stop` | Look up the selected sessions, send stop requests and wait for lock release. No general host process control. |
| `container save` | Read selected local archives and tags under store locks. Write a tar to stdout or publish a file. |
| `container load` | Read a tar or stdin. Validate embedded references, prepare images, lock and publish within the image store. |
| `container images` | Read the local catalog and take lookup locks. |
| `container rmi` | Lock and remove selected local references, their associated store files and empty repository directories. |

Neither offline image commands nor a local source imply a registry connection.
Help and version use built-in text. Private worker commands are a separate
protocol for receiving a subset of an existing invocation's resources.

## Rules for binding resources

**Shared paths.** A share binds one host source and its access mode to a
guest location. The launcher opens the source and handles subsequent names
relative to directory handles. Read and write requests keep the identity of
the share. A writable alias of a file can still change what a read-only
alias sees.

```bash
kakuji run --mount ./project=/src --mount-rw ./project/dist=/out ./app.tar
```

| Host | Guest | Access through this share |
| --- | --- | --- |
| `./project` | `/src` | Read only, including `/src/dist` |
| `./project/dist` | `/out` | Read and write |

**Files.** Local images open read-only by default. `--disk-file` selects a
separate persistent disk. Only `--in-place` requests write access to the
source itself, which must be an existing raw filesystem. Unix launchers pin
output directories, check conflicting destinations, and hand off selected
files. Logs use new files or, for `--event-log /dev/stderr`, the existing
stderr stream. If stdout is reserved for a protocol or archive and stderr
shares its destination, Kakuji redirects stderr to `/dev/null`.

**Network.** A forwarded port has a fixed destination. Guest-selected
connections use their own [outbound rules](usage.md#outbound-network-access).
The relay checks the protocol, destination, and port together. An allowed
name does not grant direct access to its resolved IP. Authorization to fetch
an image never supplies a guest network rule.

For [guest network links](usage.md#use-another-guest-as-a-network-provider),
the launcher opens only the selected transport. A client may need a host
DNS lookup to locate the provider. The guest sends frames to that provider
through its virtual interface and gets no direct host relay. The preview
describes the local endpoint. Destinations reachable through the provider
depend on that guest's routing and firewall rules.

**Stored images.** A missing image and a failed lookup have different
outcomes. With `--pull missing`, only the former authorizes a download.
`--pull never` still permits a prepared cache to be rebuilt from the local
archive. Image acquisition cannot pass its registry permissions to a worker.

## Implementation

The [host policy declarations](../src/host/policy/mod.rs) describe host
resources independently of the CLI. They cover [storage](../src/host/policy/storage.rs),
[shares](../src/host/policy/mount.rs), [network access](../src/host/policy/network.rs),
[images](../src/host/policy/images.rs), and [sessions](../src/host/policy/session.rs).
The CLI [combines these permissions](../src/cli/policy/commands.rs) when a
command needs several resources.

To review a command, start with its implementation of
[`CliCommand`](../src/cli/policy/mod.rs). In [`run`](../src/cli/run/mod.rs) look at
two functions.

1. `build_host_policy_and_input` turns arguments into a `RunHostPolicy` and
   ordinary input without acquiring host resources. For example, the policy
   holds the shares while the input holds the guest command.
2. `execute` passes each resource owner just the policy it needs. For example,
   `mount::prepare(host_policy.shares)` opens the selected shares. The
   [share server](../src/host/mount/server.rs) and [network relay](../src/host/policy/network/authorize.rs)
   check guest requests as they arrive.

The [launcher](../src/cli/policy/launch.rs) requires every public command to
implement both functions. It either borrows the host policy for preview or
passes it to `execute` with the separate input and an execution permit. Only
the launcher can construct that permit or the result returned by the command
dispatcher. The [operation names](../src/cli/policy/operations.rs) label the
report and confer no permissions.

Normal execution builds no display inventory. The grants use concrete Rust
types. An open file can serve repeated reads without traversing a policy
tree. Validation, locking, handle transfer, and dynamic checks still take
work. Preview formatting and JSON serialization run only on request.

These checks belong to Kakuji. They require no additional OS sandbox.
Trusted Rust code still has access to the standard library. The tests for
[selection and reporting](../src/cli/test/boundary.rs) and
[translated Linux and the software CPU](../src/test/translation.rs) catch
direct dependencies. They cannot prove that every indirect call respects
the boundary. Review new host operations alongside the [CLI scenarios](../tests/run/host_access.rs).
