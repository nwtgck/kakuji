use crate::control::{ControlError, ControlResult};
use crate::guest::network::GuestInterfaceIndex;
use std::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;

use super::super::bridge::network::{
    GuestInterface, GuestRoute, InterfaceName, InterfaceStats, NetworkReport,
};
use super::super::bridge::{
    CHUNK, MAX_ARG_BYTES, MAX_ARGS, MAX_CHILDREN, NetworkQuery, ProcessInfo, Snapshot,
};
use super::resources::{ControlFileHandle, GuestPid};
use super::schema::{Fault, Field, Method, Operation};
use super::{ClientStreamId, ControlRequestId};
use super::{
    EVENT_NAMES, Fd, FileAction, Format, HandleOp, MAX_ACTIVE, MAX_FRAME, MAX_ID, Message, Outcome,
    Resource, Size, encode,
};
use super::{Half, SocketAction};

fn runtime() -> String {
    format!(
        "This runtime supports up to {MAX_CHILDREN} simultaneous additional commands per guest over direct sockets, HTTP or stdio. Available resources may allow fewer commands. Inspect reads guest Linux state on demand. Event subscriptions report unsupported Linux system calls, outbound network policy denials and selected guest CPU exceptions."
    )
}

const START: &str = "Start a guest with kakuji run --control ENDPOINT SOURCE [COMMAND] or kakuji run --control ENDPOINT --idle [SOURCE]. Use kakuji exec ENDPOINT -- COMMAND to start another process in that guest. The CLI requests a terminal when all three standard streams share one. Use --tty to force a terminal or --no-tty for separate pipes.";
const IDLE: &str = "Use kakuji run --control stdio: --idle to start Linux without an image or main command. The guest starts with a writable temporary root. An optional image supplies files, user, environment and working directory. There is no stream 0. Keep stdin open for streaming operations. EOF finishes pending inspections and subscription requests, cancels streams and ends the guest. Socket disconnects only cancel that client's streams. Use machine.shutdown to end an idle guest explicitly.";
const FILES: &str = "Paths resolve under the original guest user and working directory. Path operations return result.stream except fs.open. Read data on stdout and stderr until both EOFs, then check fs.done for errno 0 or a guest Linux error. A failed notification ends an interrupted operation. Use cancel to stop an operation. File operations share the concurrent execution limit.";
const HANDLES: &str = "On direct connections fs.open keeps a Linux file open in the guest, using one command slot. Wait for errno 0 and use the returned handle on the same connection. Use fs.read with handle and count or fs.write with handle and data. These return one result with errno instead of a stream. They share the current file offset. Send one operation at a time per handle. Closing a busy handle interrupts that request. Disconnecting closes all handles.";
const PROCESSES: &str = "Use guest Linux PIDs from process.list or inspect. PIDs can be reused. The guest user must have permission for each operation. Check result.errno for the guest Linux error number or 0 on success.";
const NETWORK: &str = "Query the guest's initial network namespace on demand, including with --idle and no image. Check result.errno for 0 or a guest Linux error. Interface names use the same encoding as exec arguments. Lists take no parameters. A snapshot can cover up to 128 interfaces, 512 addresses and 512 routes. Oversized snapshots return an error without partial results.";
const ROUTES: &str = "Routes include destination (IP/prefix), table, metric and Linux type, protocol and scope numbers. Optional fields are gateway, prefsrc (preferred source), oif (output interface index) and oif_name. A lookup queries Linux routing only. It does not resolve names, test connectivity or check firewall or host permissions.";
const SOCKETS: &str = "Use stdio, TCP or a Unix control connection for guest sockets. Keep it open. Wait for result.stream and result.local before use. Each connect, listen or bind uses one guest command slot until closed. A listener can have up to 16 accepted streams. Port 0 requests a guest-assigned port. A Unix socket path remains after close. The guest's network permissions apply. Forward only to destinations chosen by the controller.";
const CONNECTIONS: &str = "On a connected or accepted stream send data with fd stdin, receive data with fd stdout. End writes with eof on stdin and keep receiving until eof on stdout. A socket.closed notification ends the stream. socket.close closes both directions. Closing a listener ends its accepted streams. A failed notification indicates an interrupted operation.";
const DATAGRAMS: &str = "Use socket.bind for UDP or Unix datagrams. Send one socket.datagram notification per packet and read the same notifications for incoming packets. The peer is the destination on send and the source on receive. Use up to 65535 bytes subject to guest Linux limits. In JSON send text or an object with a base64 key. Receive a base64 object. In CBOR use bytes.";
const WRITE: &str = "The two fs.write examples are alternatives. Each writes the bytes 00 ff. With path, wait for result.stream, send data on stdin, then send eof. Wait for fs.done and check params.errno. If the server discards a malformed data notification, fs.done can still report errno 0 for an empty or incomplete file. Read the file back to verify its contents. New files start with mode 0600. Cancellation or an error can leave a partial file. With a handle from fs.open, include data in the fs.write request itself and check result.errno and result.count. A short write requires another request for the remaining bytes.";
const ENDPOINTS: &str = "For direct control use a Unix socket path, unix:PATH, a loopback IP and port, or tcp:IP:PORT. PORT and tcp:PORT select 127.0.0.1. On Linux, @NAME and unix:@NAME are abstract sockets without file permissions. Both ends must use the same host account. Use ./@NAME for a file. Anyone able to connect can run guest commands and access shared files.";
const STDIO: &str = "With run --control stdio: the controller uses stdin and stdout. Send a JSON request or notification first to enable output. When a main command is present, stream 0 carries its data without a terminal. Closing the input pipe ends input on all streams. Read until exit for a main command or EOF for an idle guest. Socket endpoints keep the main command on its original streams.";
const FRAMING: &str = "Start with one UTF-8 JSON-RPC 2.0 object per LF-terminated line. Batch arrays are unsupported.";
const HELLO: &str = "The optional hello must be first. Wait for its JSON reply before switching both directions. The reply selects a format. Image validation and guest startup may still be in progress. Without hello, keep using ndjson. With cbor-seq, send a sequence of individual CBOR maps with the same keys, including jsonrpc, without line delimiters.";
const CBOR: &str = "Use CBOR maps with text keys. Control accepts definite and indefinite lengths for maps, arrays, UTF-8 text and byte strings. Each text chunk must be valid UTF-8. Other values are booleans, null, integers from -2^63 to 2^64-1 and finite floats, subject to each field's type. Only the optional outer tag 55799 is supported. Limit each item to 16 nested containers (including indefinite strings) and 16384 values (including keys, containers and tags, excluding string chunks). Invalid encoding or exceeding these limits ends the direct connection.";
const IDS: &str = "Requests carry a nonnegative integer id. Keep it unique until the result or error arrives. Notifications omit id and expect no reply. Stream numbers belong to one connection. Multiple executions can overlap.";
const ARGUMENTS: &str = "The command starts with the initial guest user, working directory and environment. Optional cwd and env apply only to this command. Each env entry adds or replaces a guest variable. No host variables are inherited. Default TERM=xterm applies only to terminal commands. Explicit settings take precedence. Arguments use text strings. For non-UTF-8 arguments use a JSON object with a single base64 key or a CBOR byte string. Arguments must contain no NUL bytes. The program name must be nonempty.";
const STREAM_DATA: &str = r#"In a JSON data notification, "data":"AP8=" with "encoding":"base64" sends the bytes 00 ff. Without encoding it sends the literal text AP8=. Use standard padded Base64 and decode each chunk independently. The base64 object used for exec arguments, paths and handle writes is invalid here. Malformed data notifications can be silently discarded. In CBOR use a byte string and omit encoding."#;
const INPUT: &str = "For exec and path-based fs.write, wait for result.stream and use that number in each stdin notification. Send data, then eof when finished. Notifications omit id and receive no reply. The server can send output before stdin closes. On a terminal, eof sends the configured EOF character in canonical mode. It sends no bytes in raw mode.";
const OUTPUT: &str = "Read stdout and stderr concurrently. Each preserves its own byte order. A terminal merges both into stdout. After both output EOFs expect exit for a command or fs.done for a file operation. A failed notification ends the execution abnormally. A disconnect before completion leaves the result unknown.";
const EMPTY_PARAMS: &str = "Omit params or send an empty object for machine.shutdown, inspect, fs.sync, process.list, events.subscribe (all events) and events.unsubscribe.";
const EVENTS: &str = "Event subscriptions observe the whole guest, including additional commands, independently of --event-log. Only the software CPU reports syscall.unsupported and cpu.exception. On Apple silicon, Kakuji can select hardware acceleration automatically. To receive these events, start the guest with kakuji run --no-host-hvf and omit --host-kvm. A successful subscribe or unsubscribe reply confirms that the guest has applied the change. Wait for the reply before triggering the action you want to observe. There is no replay. A slow subscriber can lose observations without affecting guest execution. cpu.exception reports entry into Linux from user space for undefined_instruction, breakpoint, pc_alignment or data_alignment. The record includes pid, tid, kind, pc and instruction (null if unavailable). For alignment faults it also gives address and access (execute, read or write). Linux decides how to handle the exception. A record does not imply an unhandled signal. With outbound access enabled, network.denied reports a DNS lookup, TCP connection or UDP datagram rejected by policy. The record includes protocol (dns, tcp or udp), host, reason (policy) and the destination port for TCP and UDP. Guest pid and tid are null because the relay cannot identify the task. Connection failures after authorization and guest routing errors are excluded.";
const CLOSE: &str = "Closing a connection cancels its commands and releases its files and sockets. The guest ends when its main command exits. Use machine.shutdown to stop an idle guest. The protocol and the prepared image format may change independently.";
const HTTP: &[&str] = &[
    "Start with run --control http://127.0.0.1:8080 or http+unix:./dev.sock. A bare port uses direct TCP. The exec CLI uses direct endpoints. HTTP is local, unencrypted and unauthenticated. Anyone who can connect can run guest commands and access shared files.",
    "Send one HTTP/1.1 POST per connection. Use the listener address in Host or localhost for a Unix socket. No protocol upgrade or hello is needed. Use Content-Type application/json or application/cbor for a single parameter object without a JSON-RPC wrapper.",
    "See kakuji control spec hello for the CBOR types and limits.",
    "POST /exec takes the parameters of exec plus an optional boolean stdin (default false). The response starts with result.stream and continues with output, EOFs and exit or failed. Read the response while uploading input.",
    r#"  curl -N -H 'Content-Type: application/json' -d '{"argv":["echo","hello"]}' http://127.0.0.1:8080/exec"#,
    "POST /exec/{stream}/stdin sends one application/octet-stream body when stdin was requested. Content-Length and chunked transfer are supported. A successful upload ends input. POST /exec/{stream}/cancel takes an empty body. Both return 204 on acceptance. Read completion on the original response.",
    "Use POST /fs/METHOD for all path operations except fs.open. Streams end in fs.done or failed. Upload fs.write input via /exec/{stream}/stdin. File handles and socket methods require a direct connection. POST /fs/sync, /machine/shutdown, /process/list, /process/inspect and /process/signal return a single response.",
    "POST /inspect takes {} and returns one snapshot. POST /events/subscribe takes {} or a list of event names in the events field and streams the subscription result and event notifications.",
    "POST /net/interface/list and /net/route/list take {}. POST /net/route/get takes the parameters of net.route.get. Each returns one response.",
    "After sending the complete request, you may close the write side and keep reading the response. Closing the connection ends the subscription or execution once detected. An idle TCP connection can take time to detect. Use POST /exec/{stream}/cancel for prompt cancellation.",
    "Responses use the direct protocol messages with request ID 1. Use Accept application/x-ndjson (default) or application/cbor-seq for streams, application/json (default) or application/cbor for single responses. A rejected command returns 422 with one error. Excess HTTP streams receive 429. Unsupported request and response formats return 415 and 406 before execution.",
];
const RULES: &[&str] = &[
    START,
    SOCKETS,
    CONNECTIONS,
    DATAGRAMS,
    IDLE,
    FILES,
    HANDLES,
    PROCESSES,
    NETWORK,
    ROUTES,
    WRITE,
    ENDPOINTS,
    STDIO,
    FRAMING,
    HELLO,
    CBOR,
    IDS,
    ARGUMENTS,
    STREAM_DATA,
    INPUT,
    OUTPUT,
    EMPTY_PARAMS,
    EVENTS,
    CLOSE,
];

#[derive(Serialize)]
struct Limits {
    frame_bytes: usize,
    data_bytes: usize,
    arguments: usize,
    argument_bytes: usize,
    max_id: u64,
    active: usize,
}

const LIMITS: Limits = Limits {
    frame_bytes: MAX_FRAME,
    data_bytes: CHUNK,
    arguments: MAX_ARGS,
    argument_bytes: MAX_ARG_BYTES,
    max_id: MAX_ID,
    active: MAX_ACTIVE,
};

#[derive(Serialize)]
struct Entry {
    #[serde(flatten)]
    operation: Operation,
    examples: Vec<Value>,
}

#[derive(Serialize)]
struct Spec {
    runtime: String,
    rules: &'static [&'static str],
    #[serde(skip_serializing_if = "empty")]
    http: &'static [&'static str],
    limits: Limits,
    #[serde(skip_serializing_if = "empty")]
    events: &'static [&'static str],
    error: &'static [Field],
    error_example: Value,
    methods: Vec<Entry>,
}

fn empty(items: &&[&str]) -> bool {
    items.is_empty()
}

fn example(message: Message) -> ControlResult<Value> {
    Ok(serde_json::from_slice(&encode(Format::Json, message)?)?)
}

impl Method {
    fn entry(self) -> ControlResult<Entry> {
        let id = ControlRequestId::from_raw(1);
        let stream = ClientStreamId::from_raw(7);
        let binary = [0x00, 0xff];
        let data = |fd, bytes: &[u8]| Message::Data {
            stream,
            fd,
            bytes: bytes.to_vec(),
        };
        let path = |action| {
            vec![
                Message::File {
                    id,
                    path: b"/tmp/hello".to_vec(),
                    action,
                },
                Message::Started { id, stream },
            ]
        };
        let query = |op, value| vec![Message::Resource { id, op }, Message::Outcome { id, value }];
        let local_route = || GuestRoute {
            destination: "127.0.0.1/32".into(),
            gateway: None,
            prefsrc: Some("127.0.0.1".into()),
            oif: Some(GuestInterfaceIndex::LOOPBACK),
            oif_name: Some(InterfaceName(b"lo".to_vec())),
            table: 255,
            metric: 0,
            route_type: 2,
            protocol: 2,
            scope: 254,
        };
        const EXAMPLE_HANDLE: ControlFileHandle =
            ControlFileHandle::from_wire(3).expect("valid example file handle");
        let handle = |op| Resource::Handle {
            handle: EXAMPLE_HANDLE,
            op,
        };
        let socket = |action, kind: &str, port: u16| {
            vec![
                Message::SocketOpen {
                    id,
                    action,
                    kind: kind.into(),
                    address: format!("127.0.0.1:{port}"),
                },
                Message::SocketReady {
                    id,
                    stream,
                    local: "127.0.0.1:42001".into(),
                },
            ]
        };
        let examples = match self {
            Self::Stat => path(FileAction::Stat(true)),
            Self::List => path(FileAction::List),
            Self::Mkdir => path(FileAction::Mkdir(0o755)),
            Self::Rename => path(FileAction::Rename(b"/tmp/renamed".to_vec())),
            Self::Unlink => path(FileAction::Unlink),
            Self::Rmdir => path(FileAction::Rmdir),
            Self::Chown => path(FileAction::Chown(Some(1000), Some(1000))),
            Self::Link => path(FileAction::Link(b"/tmp/hardlink".to_vec())),
            Self::Symlink => path(FileAction::Symlink(b"target".to_vec())),
            Self::Readlink => path(FileAction::Readlink),
            Self::Truncate => path(FileAction::Truncate(42)),
            Self::OpenFile => query(
                Resource::Open {
                    path: b"/tmp/hello".to_vec(),
                    flags: vec!["read".into(), "write".into(), "create".into()],
                    mode: 0o600,
                },
                Outcome::Opened(EXAMPLE_HANDLE),
            ),
            Self::Fsync => query(handle(HandleOp::Fsync), Outcome::Status(0)),
            Self::Close => query(handle(HandleOp::Close), Outcome::Status(0)),
            Self::Seek => query(
                handle(HandleOp::Seek {
                    offset: 0,
                    whence: "start".into(),
                }),
                Outcome::Position(0),
            ),
            Self::Sync => query(Resource::Sync, Outcome::Status(0)),
            Self::NetInterfaceList => query(
                Resource::Network(NetworkQuery::Interfaces),
                Outcome::Network(NetworkReport::Interfaces(vec![GuestInterface {
                    ifindex: GuestInterfaceIndex::LOOPBACK,
                    name: InterfaceName(b"lo".to_vec()),
                    mtu: 65536,
                    up: true,
                    carrier: true,
                    ipv4_forwarding: Some(false),
                    link_address: Some("00:00:00:00:00:00".into()),
                    stats: Some(InterfaceStats {
                        rx_packets: 0,
                        tx_packets: 0,
                        rx_bytes: 0,
                        tx_bytes: 0,
                    }),
                    addresses: vec!["127.0.0.1/8".into(), "::1/128".into()],
                }])),
            ),
            Self::NetRouteList => query(
                Resource::Network(NetworkQuery::Routes),
                Outcome::Network(NetworkReport::Routes(vec![local_route()])),
            ),
            Self::NetRouteGet => query(
                Resource::Network(NetworkQuery::Route {
                    destination: std::net::Ipv4Addr::LOCALHOST.into(),
                    source: None,
                    iif: None,
                    ipproto: Some(6),
                }),
                Outcome::Network(NetworkReport::Route(GuestRoute {
                    table: 254,
                    protocol: 0,
                    scope: 0,
                    ..local_route()
                })),
            ),
            Self::ProcessList => query(
                Resource::ProcessList,
                Outcome::Processes(vec![ProcessInfo {
                    pid: 1,
                    name: "init".into(),
                    state: "S".into(),
                }]),
            ),
            Self::ProcessInspect => query(
                Resource::ProcessInspect(const { GuestPid::new(1).expect("valid example PID") }),
                Outcome::Process("Name:\tinit\nState:\tS (sleeping)\n".into()),
            ),
            Self::ProcessSignal => query(
                Resource::Signal {
                    pid: const { GuestPid::new(42).expect("valid example PID") },
                    signal: 15,
                },
                Outcome::Status(0),
            ),
            Self::SocketConnect => socket(SocketAction::Connect, "tcp", 5173),
            Self::SocketListen => socket(SocketAction::Listen, "tcp", 0),
            Self::SocketBind => socket(SocketAction::Bind, "udp", 0),
            Self::SocketAccepted => vec![Message::SocketAccepted {
                listener: stream,
                stream: ClientStreamId::from_raw(8),
                peer: "127.0.0.1:42002".into(),
            }],
            Self::SocketClose => vec![Message::SocketClose { stream }],
            Self::SocketClosed => vec![Message::SocketClosed { stream, errno: 0 }],
            Self::SocketShutdown => vec![Message::SocketShutdown {
                stream,
                how: Half::Write,
            }],
            Self::SocketDatagram => vec![Message::SocketDatagram {
                stream,
                peer: "127.0.0.1:42002".into(),
                bytes: b"test".to_vec(),
            }],
            Self::ReadFile => vec![
                Message::File {
                    id,
                    path: b"/proc/version".to_vec(),
                    action: FileAction::Read,
                },
                Message::Started { id, stream },
                Message::Resource {
                    id: ControlRequestId::from_raw(2),
                    op: handle(HandleOp::Read(5)),
                },
                Message::Outcome {
                    id: ControlRequestId::from_raw(2),
                    value: Outcome::Read(b"hello".to_vec()),
                },
            ],
            Self::WriteFile => vec![
                Message::File {
                    id,
                    path: b"/tmp/hello".to_vec(),
                    action: FileAction::Write,
                },
                Message::Started { id, stream },
                data(Fd::Stdin, &binary),
                Message::Eof {
                    stream,
                    fd: Fd::Stdin,
                },
                Message::Eof {
                    stream,
                    fd: Fd::Stdout,
                },
                Message::Eof {
                    stream,
                    fd: Fd::Stderr,
                },
                Message::FileDone { stream, errno: 0 },
                Message::Resource {
                    id: ControlRequestId::from_raw(2),
                    op: handle(HandleOp::Write(binary.to_vec())),
                },
                Message::Outcome {
                    id: ControlRequestId::from_raw(2),
                    value: Outcome::Written(binary.len() as u32),
                },
            ],
            Self::Chmod => vec![
                Message::File {
                    id,
                    path: b"/tmp/hello".to_vec(),
                    action: FileAction::Chmod(0o755),
                },
                Message::Started { id, stream },
            ],
            Self::FileDone => vec![
                Message::FileDone { stream, errno: 0 },
                Message::FileDone { stream, errno: 2 },
            ],
            Self::Shutdown => vec![Message::Shutdown { id }, Message::ShuttingDown { id }],
            Self::Inspect => vec![
                Message::Inspect { id },
                Message::Snapshot {
                    id,
                    snapshot: Snapshot {
                        memory_limit: Some(1073741824),
                        memory_used: Some(2097152),
                        processes: vec![
                            ProcessInfo {
                                pid: 1,
                                name: "init".into(),
                                state: "S".into(),
                            },
                            ProcessInfo {
                                pid: 2,
                                name: "bash".into(),
                                state: "S".into(),
                            },
                        ],
                    },
                },
            ],
            Self::Subscribe => vec![
                Message::Subscribe {
                    id,
                    events: vec!["syscall.unsupported".into()],
                },
                Message::Subscription {
                    id,
                    subscribed: true,
                },
            ],
            Self::Unsubscribe => vec![
                Message::Unsubscribe { id },
                Message::Subscription {
                    id,
                    subscribed: false,
                },
            ],
            Self::Event => vec![Message::Event {
                record: serde_json::json!({
                    "elapsed_us": 1234, "pid": 2, "tid": 2, "event": "syscall.unsupported",
                    "number": 999, "name": null, "errno": "ENOSYS",
                }),
            }],
            Self::Dropped => vec![Message::Dropped { count: 3 }],
            Self::Hello => vec![
                Message::Hello {
                    id,
                    accept: vec!["cbor-seq".into(), "ndjson".into()],
                },
                Message::Selected {
                    id,
                    format: Format::Cbor,
                },
            ],
            Self::Exec => vec![
                Message::Exec {
                    options: super::super::bridge::ExecOptions {
                        cwd: Some("/tmp".into()),
                        env: [("LANG".into(), "C".into())].into(),
                    },
                    id,
                    argv: vec![b"cat".to_vec()],
                    tty: None,
                },
                Message::Started { id, stream },
                data(Fd::Stdin, b"hello\n"),
                data(Fd::Stdin, &binary),
                Message::Eof {
                    stream,
                    fd: Fd::Stdin,
                },
                data(Fd::Stdout, b"hello\n"),
                data(Fd::Stdout, &binary),
                Message::Eof {
                    stream,
                    fd: Fd::Stdout,
                },
                Message::Eof {
                    stream,
                    fd: Fd::Stderr,
                },
                Message::Exit {
                    stream,
                    code: 0,
                    signal: None,
                },
            ],
            Self::Data => vec![
                data(Fd::Stdin, b"hello\n"),
                data(Fd::Stdin, &binary),
                data(Fd::Stdout, &binary),
            ],
            Self::Eof => vec![
                Message::Eof {
                    stream,
                    fd: Fd::Stdin,
                },
                Message::Eof {
                    stream,
                    fd: Fd::Stdout,
                },
                Message::Eof {
                    stream,
                    fd: Fd::Stderr,
                },
            ],
            Self::Resize => vec![Message::Resize {
                stream,
                size: Size { rows: 24, cols: 80 },
            }],
            Self::Cancel => vec![Message::Cancel { stream }],
            Self::Exit => vec![
                Message::Exit {
                    stream,
                    code: 0,
                    signal: None,
                },
                Message::Exit {
                    stream,
                    code: 130,
                    signal: Some(2),
                },
            ],
            Self::Failed => vec![Message::Failed {
                stream,
                message: "Guest exited".into(),
            }],
        };
        Ok(Entry {
            operation: self.spec(),
            examples: examples
                .into_iter()
                .map(example)
                .collect::<ControlResult<Vec<_>>>()?,
        })
    }
}

#[derive(Serialize)]
struct Listing {
    method: &'static str,
    description: &'static str,
    command: String,
}

fn overview(topic: Option<&str>, json: bool) -> ControlResult<String> {
    let events = topic == Some("events");
    let sockets = topic == Some("socket");
    let files = topic == Some("fs");
    let processes = topic == Some("process");
    let net = matches!(topic, Some("net" | "net.route" | "net.interface"));
    let routes = topic == Some("net.route");
    let mut methods = Vec::new();
    for method in Method::ALL {
        let op = method.spec();
        if topic.is_none_or(|group| {
            op.method
                .strip_prefix(group)
                .is_some_and(|tail| tail.starts_with('.'))
        }) {
            methods.push(Listing {
                method: op.method,
                description: op.description,
                command: format!("kakuji control spec {}", op.method.replace('.', " ")),
            });
        }
    }
    let summary = if routes {
        ROUTES
    } else if net {
        NETWORK
    } else if processes {
        PROCESSES
    } else if sockets {
        SOCKETS
    } else if files {
        FILES
    } else if events {
        EVENTS
    } else {
        "Use kakuji run --control stdio: --idle to start Linux without an image or main command. Control a guest over a Unix socket, loopback TCP or dedicated stdin and stdout pipes. Send one JSON-RPC 2.0 object per line. Use hello to select CBOR. HTTP requires an explicit HTTP endpoint."
    };
    let next = if routes {
        "kakuji control spec net route get"
    } else if net {
        "kakuji control spec net interface list"
    } else if processes {
        "kakuji control spec process list"
    } else if sockets {
        "kakuji control spec socket connect"
    } else if files {
        "kakuji control spec fs write"
    } else if events {
        "kakuji control spec events subscribe"
    } else {
        "kakuji control spec exec"
    };
    let details = "kakuji control spec --all";
    if json {
        let mut body = serde_json::json!({
            "summary": summary, "runtime": runtime(), "methods": methods, "details": details,
        });
        if events {
            body["events"] = serde_json::json!(EVENT_NAMES);
        } else if topic.is_none() {
            body["topics"] = serde_json::json!({"socket":"kakuji control spec socket","process":"kakuji control spec process","net":"kakuji control spec net","fs":"kakuji control spec fs", "events":"kakuji control spec events", "http":"kakuji control spec http"});
        }
        return Ok(serde_json::to_string_pretty(&body)? + "\n");
    }
    let mut text = String::from(if routes {
        "Kakuji control routes\n"
    } else if topic == Some("net.interface") {
        "Kakuji control interfaces\n"
    } else if net {
        "Kakuji control networking\n"
    } else if processes {
        "Kakuji control processes\n"
    } else if sockets {
        "Kakuji control sockets\n"
    } else if files {
        "Kakuji control files\n"
    } else if events {
        "Kakuji control events\n"
    } else {
        "Kakuji control\n"
    });
    if topic.is_none() {
        writeln!(
            text,
            "\nFor LLMs and AI agents, use kakuji control spec --json to list operations. Run kakuji control spec fs write --json for an example with parameters, results and messages."
        )?;
    }
    writeln!(text, "\n{}\n\n{summary}\n", runtime())?;
    if events {
        writeln!(text, "Event names")?;
        for name in EVENT_NAMES {
            writeln!(text, "  {name}")?;
        }
        writeln!(text)?;
    }
    writeln!(text, "Methods")?;
    for op in methods {
        writeln!(text, "  {:<19} {}", op.method, op.description)?;
    }
    writeln!(text, "\nExplore\n  {next}")?;
    if topic.is_none() {
        writeln!(text, "  kakuji control spec socket")?;
        writeln!(text, "  kakuji control spec fs")?;
        writeln!(text, "  kakuji control spec process")?;
        writeln!(text, "  kakuji control spec net")?;
        writeln!(text, "  kakuji control spec events")?;
        writeln!(text, "  kakuji control spec http")?;
    } else if topic == Some("net") {
        writeln!(text, "  kakuji control spec net route")?;
    }
    writeln!(
        text,
        "  {details}\n\nAdd --json for machine-readable output."
    )?;
    Ok(text)
}

impl Method {
    fn rules(self) -> &'static [&'static str] {
        match self {
            Self::SocketBind | Self::SocketDatagram => &[SOCKETS, DATAGRAMS],
            Self::SocketConnect | Self::SocketListen | Self::SocketAccepted => {
                &[SOCKETS, CONNECTIONS, STREAM_DATA]
            }
            Self::SocketShutdown | Self::SocketClose | Self::SocketClosed => {
                &[SOCKETS, CONNECTIONS]
            }
            Self::Hello => &[FRAMING, HELLO, CBOR, IDS],
            Self::Stat
            | Self::List
            | Self::Mkdir
            | Self::Rename
            | Self::Unlink
            | Self::Rmdir
            | Self::Chown
            | Self::Link
            | Self::Symlink
            | Self::Readlink
            | Self::Truncate
            | Self::Chmod
            | Self::FileDone => &[FILES],
            Self::ReadFile => &[FILES, STREAM_DATA, HANDLES],
            Self::WriteFile => &[WRITE, STREAM_DATA, FILES, HANDLES],
            Self::OpenFile | Self::Close | Self::Seek | Self::Fsync => &[HANDLES],
            Self::Sync => &[EMPTY_PARAMS],
            Self::ProcessList | Self::ProcessInspect | Self::ProcessSignal => &[PROCESSES],
            Self::NetInterfaceList => &[NETWORK],
            Self::NetRouteGet | Self::NetRouteList => &[NETWORK, ROUTES],
            Self::Shutdown => &[IDLE, EMPTY_PARAMS],
            Self::Inspect => &[FRAMING, EMPTY_PARAMS],
            Self::Subscribe | Self::Unsubscribe => &[FRAMING, EMPTY_PARAMS, EVENTS],
            Self::Event | Self::Dropped => &[EVENTS],
            Self::Exec => &[ARGUMENTS, STREAM_DATA, INPUT, OUTPUT, CLOSE],
            Self::Data => &[STREAM_DATA, INPUT, OUTPUT],
            Self::Eof => &[INPUT, OUTPUT],
            Self::Resize | Self::Exit | Self::Failed | Self::Cancel => &[OUTPUT, CLOSE],
        }
    }
}

pub(crate) fn spec(path: &[String], all: bool, json: bool) -> ControlResult<String> {
    crate::diagnostic::ensure!(
        !all || path.is_empty(),
        "Use --all without an operation name"
    );
    if !all && path.is_empty() {
        return overview(None, json);
    }
    if path == ["http"] {
        return if json {
            Ok(serde_json::to_string_pretty(
                &serde_json::json!({"http":HTTP, "runtime":runtime()}),
            )? + "\n")
        } else {
            Ok(format!(
                "HTTP control\n\n{}\n\n{}\n",
                runtime(),
                HTTP.join("\n\n")
            ))
        };
    }
    if path == ["process"] {
        return overview(Some("process"), json);
    }
    if path == ["socket"] {
        return overview(Some("socket"), json);
    }
    if path == ["fs"] {
        return overview(Some("fs"), json);
    }
    if path == ["events"] {
        return overview(Some("events"), json);
    }
    let name = path.join(".");
    if matches!(name.as_str(), "net" | "net.interface" | "net.route") {
        return overview(Some(&name), json);
    }
    let operation = if all {
        None
    } else {
        Some(Method::parse(&name).ok_or_else(|| ControlError::UnknownMethod(name.clone()))?)
    };
    let methods = if let Some(op) = operation {
        vec![op.entry()?]
    } else {
        Method::ALL
            .iter()
            .copied()
            .map(Method::entry)
            .collect::<ControlResult<_>>()?
    };
    let spec = Spec {
        runtime: runtime(),
        rules: operation.map_or(RULES, Method::rules),
        limits: LIMITS,
        http: if all { HTTP } else { &[] },
        events: if all || name.starts_with("events.") {
            EVENT_NAMES
        } else {
            &[]
        },
        error: Fault::FIELDS,
        error_example: example(Message::Error {
            id: Some(ControlRequestId::from_raw(1)),
            code: -32602,
            message: "Invalid arguments".into(),
        })?,
        methods,
    };
    if json {
        return Ok(serde_json::to_string_pretty(&spec)? + "\n");
    }
    let mut text = String::new();
    if all {
        writeln!(text, "Kakuji control")?;
    }
    if !all {
        entry_text(&mut text, &spec.methods[0])?;
    }
    writeln!(text, "\n{}", spec.runtime)?;
    for rule in spec.rules {
        writeln!(text, "\n{rule}")?;
    }
    if all {
        writeln!(text, "\nHTTP control\n\n{}", spec.http.join("\n\n"))?;
    }
    let limits = spec.limits;
    writeln!(text, "\nLimits")?;
    writeln!(
        text,
        "  {} bytes per message including any LF",
        limits.frame_bytes
    )?;
    writeln!(
        text,
        "  {} decoded bytes per data notification",
        limits.data_bytes
    )?;
    writeln!(
        text,
        "  {} arguments, {} bytes total counting 4 extra bytes per argument",
        limits.arguments, limits.argument_bytes
    )?;
    writeln!(text, "  {} maximum ID or stream number", limits.max_id)?;
    writeln!(
        text,
        "  {} active executions and pending inspections per connection",
        limits.active
    )?;
    if !spec.events.is_empty() {
        writeln!(text, "\nEvent names")?;
        for name in spec.events {
            writeln!(text, "  {name}")?;
        }
    }
    if operation.is_none_or(|op| op.spec().result.is_some()) {
        writeln!(text, "\nErrors")?;
        fields(&mut text, "error", spec.error)?;
        writeln!(text, "  {}", spec.error_example)?;
    }
    if all {
        for entry in &spec.methods {
            writeln!(text)?;
            entry_text(&mut text, entry)?;
        }
    }
    Ok(text)
}

fn entry_text(text: &mut String, entry: &Entry) -> std::fmt::Result {
    let op = &entry.operation;
    let kind = if op.result.is_some() {
        "request"
    } else {
        "notification"
    };
    writeln!(
        text,
        "{} ({} {kind})\n  {}",
        op.method,
        if op.direction == "both" {
            "client or server"
        } else {
            op.direction
        },
        op.description
    )?;
    fields(text, "params", op.params)?;
    if let Some(reply) = op.result {
        fields(text, "result", reply)?;
    }
    let mut sender = "";
    for example in &entry.examples {
        let from = match op.direction {
            "client" if op.result.is_none() => "Client",
            "server" => "Server",
            "both" if op.method == "socket.datagram" => "Client or server",
            _ if example.get("id").is_some() && example.get("method").is_some()
                || example["params"]["fd"] == "stdin" =>
            {
                "Client"
            }
            _ => "Server",
        };
        if from != sender {
            writeln!(text, "  {from}")?;
            sender = from;
        }
        writeln!(text, "    {example}")?;
    }
    Ok(())
}

fn fields(text: &mut String, group: &str, fields: &[Field]) -> std::fmt::Result {
    for field in fields {
        let optional = if field.required { "" } else { " (optional)" };
        writeln!(
            text,
            "  {group}.{}{optional}  {}",
            field.name, field.description
        )?;
    }
    Ok(())
}
