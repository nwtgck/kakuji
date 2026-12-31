use super::super::bridge::Snapshot;
use super::super::bridge::network::{GuestInterface, GuestRoute};
use super::cbor::Value;
use super::{ClientStreamId, Fd, Format};
use serde::{Deserialize, Deserializer, Serialize};

#[derive(Serialize)]
pub(super) struct Field {
    pub name: &'static str,
    pub required: bool,
    pub description: &'static str,
}

// Missing optional fields use their defaults. An explicit null must still
// deserialize as the declared type (except the ID of an error response).
pub(super) fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

// Generate both the Serde payload and the fields printed by control spec.
macro_rules! record {
    ($name:ident { $( $field:ident: $ty:ty => $desc:expr, )* }
        $( optional { $( $optional:ident: $opt_ty:ty => $opt_desc:expr, )* } )?
    ) => {
        #[derive(Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub(super) struct $name {
            $(pub $field: $ty,)*
            $($(
                #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
                pub $optional: Option<$opt_ty>,
            )*)?
        }

        impl $name {
            pub const FIELDS: &'static [Field] = &[
                $(Field { name: stringify!($field), required: true, description: $desc },)*
                $($(Field { name: stringify!($optional), required: false, description: $opt_desc },)*)?
            ];
        }
    };
}

const STREAM: &str = "Stream number on this connection.";
const FD: &str = "stdin from the client, stdout or stderr from the server.";
const ROWS: &str = "Terminal height in rows, 1 to 65535.";
const COLS: &str = "Terminal width in columns, 1 to 65535.";

const ENDPOINT: &str = "Guest numeric IP:port (bracket IPv6), or a guest Unix socket path.";
const TRANSPORT: &str = "tcp or unix for byte streams.";
record!(SocketConnect {
    kind: String => TRANSPORT,
    address: String => ENDPOINT,
});
record!(SocketListen {
    kind: String => TRANSPORT,
    address: String => ENDPOINT,
});
record!(SocketBind {
    kind: String => "udp or unixgram for datagrams.",
    address: String => ENDPOINT,
});
record!(SocketReady {
    stream: ClientStreamId => STREAM,
    local: String => "Bound address in the guest, including any assigned port. Empty for unnamed sockets.",
});
record!(SocketAccepted {
    listener: ClientStreamId => "The listening socket's stream.",
    stream: ClientStreamId => "New stream for this connection.",
    peer: String => "Remote address, empty for an unnamed peer.",
});
record!(SocketShutdown {
    stream: ClientStreamId => STREAM,
    how: super::Half => "read, write or both.",
});
record!(SocketClose { stream: ClientStreamId => STREAM, });
record!(SocketClosed {
    stream: ClientStreamId => STREAM,
    errno:i32 => "Zero on close, otherwise a guest Linux errno.",
});
record!(SocketDatagram {
    stream: ClientStreamId => STREAM,
    peer:String => "Destination on send, source on receive. Use the address format of the bound socket.",
    data:Value => "One datagram, possibly empty. Use text or a base64 object in JSON, bytes in CBOR.",
});
record!(Hello {
    accept: Vec<String> => "Ordered array of format names. Choose from ndjson and cbor-seq.",
});
record!(Selected {
    format: Format => "The selected format, ndjson or cbor-seq.",
});
record!(Exec {
    argv: Vec<Value> => "Array of arguments. The first identifies the program. No shell expansion.",
} optional {
    cwd: String => "Guest working directory, absolute or relative to the initial working directory.",
    env: std::collections::BTreeMap<String, String> => "Guest variable names and string values to add or replace for this execution only.",
    tty: bool => "Allocate a terminal. Defaults to false.",
    rows: u16 => "Initial terminal height in rows, 1 to 65535. Defaults to 24.",
    cols: u16 => "Initial terminal width in columns, 1 to 65535. Defaults to 80.",
});
record!(Started {
    stream: ClientStreamId => "Positive stream number assigned to this operation.",
});
record!(Fault {
    code: i32 => "Signed integer error code.",
    message: String => "Description of the error.",
});
record!(Data {
    stream: ClientStreamId => STREAM,
    fd: Fd => FD,
    data: Value => "Always a string in JSON. Use a byte string in CBOR.",
} optional {
    encoding: String => r#"For binary data in JSON, set "encoding":"base64" alongside "data". Omit for UTF-8 text and CBOR."#,
});
record!(Eof {
    stream: ClientStreamId => STREAM,
    fd: Fd => FD,
});
record!(Resize {
    stream: ClientStreamId => STREAM,
    rows: u16 => ROWS,
    cols: u16 => COLS,
});
record!(Cancel {
    stream: ClientStreamId => STREAM,
});
record!(Exit {
    stream: ClientStreamId => STREAM,
} optional {
    code: u8 => "Exit status from 0 to 255. Supply exactly one of code and signal.",
    signal: u8 => "Linux signal number from 1 to 64.",
});
record!(Failed {
    stream: ClientStreamId => STREAM,
    message: String => "Reason the server could not complete the execution.",
});

const PATH: &str = "Guest path, absolute or relative to the initial working directory. Use 1 to 4095 bytes without NUL, encoded like an exec argument.";
const HANDLE: &str = "File handle returned by fs.open on this connection.";
const ERRNO: &str = "Zero on success, otherwise the guest Linux errno.";
const PID: &str = "Positive guest Linux process ID.";
const DESTINATION: &str = "New guest path with the same encoding as path.";
record!(ReadFile {} optional {
    path: Value => PATH,
    handle: u64 => HANDLE,
    count: u32 => "Maximum bytes to read from a handle, up to 16384. Defaults to 16384.",
});
record!(WriteFile {} optional {
    path: Value => PATH,
    handle: u64 => HANDLE,
    data: Value => r#"With handle only, up to 16384 bytes. In JSON use text or an object such as {"base64":"AP8="}. In CBOR use bytes."#,
});
record!(ReadResult {} optional {
    stream: ClientStreamId => "Output stream for a path.",
    errno: u8 => ERRNO,
    data: Value => r#"With handle only. In JSON expect text or an object such as {"base64":"AP8="}. Empty at EOF."#,
});
record!(WriteResult {} optional {
    stream: ClientStreamId => "With path only. Send data notifications to this stream, then eof.",
    errno: u8 => ERRNO,
    count: u32 => "Bytes written for a successful handle write. This can be a short write.",
});
record!(Stat { path: Value => PATH, } optional {
    follow: bool => "Follow the final symbolic link. Defaults to true.",
});
record!(List { path: Value => PATH, });
record!(Mkdir { path: Value => PATH, } optional {
    mode: u16 => "Requested permissions before umask. Defaults to 511 (0777).",
});
record!(Rename { path: Value => PATH, destination: Value => DESTINATION, });
record!(Unlink { path: Value => PATH, });
record!(Rmdir { path: Value => PATH, });
record!(Chown { path: Value => PATH, } optional {
    uid: u32 => "New guest user ID. Omit to keep the owner.",
    gid: u32 => "New guest group ID. Omit to keep the group.",
});
record!(Link { path: Value => PATH, destination: Value => DESTINATION, });
record!(Symlink { path: Value => PATH, target: Value => "Stored link target, encoded like path.", });
record!(Readlink { path: Value => PATH, });
record!(Truncate { path: Value => PATH, size: u64 => "New file length in bytes.", });
record!(OpenFile { path: Value => PATH, } optional {
    flags: Vec<String> => "Array of read, write, append, create, exclusive, truncate and nonblock. Defaults to [read]. Write or append enables creation with create or exclusive.",
    mode: u16 => "Creation permissions before umask. Defaults to 384 (0600).",
});
record!(Opened { errno: u8 => ERRNO, } optional { handle: u64 => HANDLE, });
record!(Close { handle: u64 => HANDLE, });
record!(Seek { handle: u64 => HANDLE, offset: i64 => "Signed byte displacement.", } optional {
    whence: String => "start, current or end. Defaults to start.",
});
record!(Position { errno: u8 => ERRNO, } optional { offset: u64 => "New absolute file offset on success.", });
record!(Fsync { handle: u64 => HANDLE, });
record!(Sync {});
record!(Status { errno: u8 => ERRNO, });
record!(ProcessList {});
record!(NetInterfaceList {});
record!(NetRouteList {});
record!(NetRouteGet {
    destination: String => "Numeric IPv4 or IPv6 address, without a port, prefix length or zone.",
} optional {
    source: String => "Numeric source IP in the same address family as destination.",
    iif: Value => "Guest input interface name for a forwarded packet. Use 1 to 15 bytes without NUL, encoded like an exec argument.",
    ipproto: u8 => "IP protocol number from 1 to 255. Linux supports TCP (6), UDP (17), IPv4 ICMP (1) and ICMPv6 (58). Unsupported protocols return a guest errno. Omit for the Linux default.",
});
record!(NetInterfaces { errno: u8 => ERRNO, } optional {
    interfaces: Vec<GuestInterface> => "Each entry has ifindex, name, mtu, up (IFF_UP), carrier (IFLA_CARRIER) and addresses (IP/prefix strings). Carrier can be true on a down interface. Neither flag confirms VPN readiness. When available, ipv4_forwarding is a boolean indicating whether Linux enables forwarding of IPv4 packets received on this interface. Routes and firewall rules still apply. Optional link_address is IFLA_ADDRESS in colon-separated hex (a MAC address on Ethernet). Optional stats has rx_packets, tx_packets, rx_bytes and tx_bytes.",
});
record!(NetRoutes { errno: u8 => ERRNO, } optional {
    routes: Vec<GuestRoute> => "Up to 512 route summaries across all guest tables. Multipath details are omitted.",
});
record!(NetRoute { errno: u8 => ERRNO, } optional {
    route: GuestRoute => "The route resolved by Linux for the supplied packet fields.",
});
record!(ProcessInspect { pid: u32 => PID, });
record!(ProcessSignal { pid: u32 => PID, signal: u8 => "Linux signal number from 1 to 31.", });
record!(ProcessTable { errno: u8 => ERRNO, } optional {
    processes: Vec<super::super::bridge::ProcessInfo> => "Guest pid, name and state for up to 512 processes.",
});
record!(ProcessDetails { errno: u8 => ERRNO, } optional {
    status: String => "Guest /proc/PID/status text, up to 16384 bytes, with invalid UTF-8 replaced.",
});
record!(Chmod {
    path: Value => PATH,
    mode: u16 => "Permission bits as an integer from 0 to 4095. For example, 493 is octal 0755.",
});
record!(FileDone {
    stream: ClientStreamId => STREAM,
    errno: u8 => "Zero on success, otherwise the guest Linux errno.",
});
record!(Shutdown {});
record!(ShuttingDown {
    stopping: bool => "True when the launcher accepts shutdown.",
});
record!(Inspect {});

// The snapshot is also used on the internal bridge. Its example builds a
// concrete Snapshot and ProcessInfo, so new fields require updating the spec.
impl super::super::bridge::Snapshot {
    pub(in crate::control::wire) const FIELDS: &'static [Field] = &[
        Field {
            name: "memory_limit",
            required: true,
            description: "Guest Linux MemTotal in bytes.",
        },
        Field {
            name: "memory_used",
            required: true,
            description: "Guest Linux MemTotal minus MemAvailable in bytes.",
        },
        Field {
            name: "processes",
            required: true,
            description: "Up to 512 guest processes. Each has pid (guest integer PID), name (comm, up to 64 bytes before UTF-8 conversion) and state (one character).",
        },
    ];
}
record!(Subscribe {} optional {
    events: Vec<String> => "Array of event names. An omitted or empty array selects every event.",
});
record!(Unsubscribe {});
record!(Subscription {
    subscribed: bool => "Whether this connection has an active subscription.",
});
record!(Event {
    record: serde_json::Value => "One --event-log object, including event, elapsed_us, pid and tid.",
});
record!(Dropped {
    count: u64 => "Number of diagnostic records omitted because of backpressure.",
});

#[derive(Serialize)]
pub(super) struct Operation {
    pub method: &'static str,
    pub direction: &'static str,
    pub description: &'static str,
    pub params: &'static [Field],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<&'static [Field]>,
}

// Every method has a single name for dispatch, encoding and discovery.
// Adding a variant also requires updating the exhaustive matches in the
// decoder and the examples.
macro_rules! methods {
    ($($name:ident, $method:literal, $direction:literal, $desc:literal $(, $result:ident)?;)*) => {
        // Serialize the typed parameters directly, keeping payload bytes out
        // of intermediate map objects. The payload determines the method.
        #[derive(Serialize)]
        #[serde(untagged)]
        pub(super) enum Params { $($name($name),)* }
        impl Params {
            pub fn name(&self) -> &'static str {
                match self { $(Self::$name(_) => $method,)* }
            }
        }
        $(impl From<$name> for Params {
            fn from(value: $name) -> Self { Self::$name(value) }
        })*

        #[derive(Clone, Copy)]
        pub(super) enum Method { $($name,)* }
        impl Method {
            pub const ALL: &'static [Self] = &[$(Self::$name,)*];
            pub fn parse(name: &str) -> Option<Self> {
                match name {
                    $($method => Some(Self::$name),)*
                    _ => None,
                }
            }
            pub fn spec(self) -> Operation {
                match self {
                    $(Self::$name => Operation {
                        method: $method, direction: $direction, description: $desc,
                        params: $name::FIELDS, result: methods!(@reply $($result)?),
                    },)*
                }
            }
        }
    };
    (@reply $result:ident) => { Some($result::FIELDS) };
    (@reply) => { None };
}

methods! {
    Hello, "hello", "client", "Select a format in the first JSON request.", Selected;
    Exec, "exec", "client", "Start a command in the running guest.", Started;
    Data, "data", "both", "Send a chunk of input or output.";
    Eof, "eof", "both", "End one input or output stream.";
    Resize, "resize", "client", "Change the dimensions of one terminal.";
    Cancel, "cancel", "client", "Stop a stream operation or an additional command and its descendants.";
    Exit, "exit", "server", "Report completion once both output streams have ended.";
    Failed, "failed", "server", "Report abnormal termination of a command or stream operation.";
    ReadFile, "fs.read", "client", "Supply path to stream to stdout, or handle for one bounded read.", ReadResult;
    WriteFile, "fs.write", "client", "Supply path to create or truncate and write stdin, or handle and data for one bounded write.", WriteResult;
    Stat, "fs.stat", "client", "Stream one JSON line of Linux metadata to stdout. Mode includes the file type.", Started;
    List, "fs.list", "client", "Stream NUL-terminated entry names to stdout, excluding dot and dot-dot.", Started;
    Mkdir, "fs.mkdir", "client", "Create one guest directory.", Started;
    Rename, "fs.rename", "client", "Rename a guest file or directory.", Started;
    Unlink, "fs.unlink", "client", "Unlink a guest file or symbolic link.", Started;
    Rmdir, "fs.rmdir", "client", "Remove an empty guest directory.", Started;
    Chown, "fs.chown", "client", "Set the guest owner, group or both. Follows symbolic links.", Started;
    Link, "fs.link", "client", "Make a hard link to a guest file.", Started;
    Symlink, "fs.symlink", "client", "Create a symbolic link at path.", Started;
    Readlink, "fs.readlink", "client", "Stream the raw link target to stdout without a trailing newline.", Started;
    Truncate, "fs.truncate", "client", "Change the length of an existing guest file.", Started;
    OpenFile, "fs.open", "client", "Open a file and retain its guest file description on this connection.", Opened;
    Close, "fs.close", "client", "Release an open guest file.", Status;
    Seek, "fs.seek", "client", "Move the shared position of an open guest file.", Position;
    Fsync, "fs.fsync", "client", "Ask guest Linux to synchronize an open file.", Status;
    Sync, "fs.sync", "client", "Ask guest Linux to synchronize its filesystems.", Status;
    Chmod, "fs.chmod", "client", "Change permissions on a guest path.", Started;
    FileDone, "fs.done", "server", "Report the file operation result after both output EOFs.";
    ProcessList, "process.list", "client", "List guest processes on demand.", ProcessTable;
    ProcessInspect, "process.inspect", "client", "Read the guest Linux status of a single process.", ProcessDetails;
    ProcessSignal, "process.signal", "client", "Send a signal to one guest process using a guest pidfd.", Status;
    NetInterfaceList, "net.interface.list", "client", "List guest interfaces, addresses and available counters.", NetInterfaces;
    NetRouteList, "net.route.list", "client", "List IPv4 and IPv6 routes in the guest.", NetRoutes;
    NetRouteGet, "net.route.get", "client", "Ask guest Linux which route it would use for a numeric destination.", NetRoute;
    SocketConnect, "socket.connect", "client", "Connect from the guest to a stream server.", SocketReady;
    SocketListen, "socket.listen", "client", "Listen in the guest for incoming streams.", SocketReady;
    SocketAccepted, "socket.accepted", "server", "Forward a new guest connection to its controller.";
    SocketBind, "socket.bind", "client", "Bind a guest datagram socket.", SocketReady;
    SocketDatagram, "socket.datagram", "both", "Send or receive one datagram.";
    SocketShutdown, "socket.shutdown", "client", "Shut down one or both directions of a connected stream.";
    SocketClose, "socket.close", "client", "Close a socket. Closing a listener also closes its accepted streams.";
    SocketClosed, "socket.closed", "server", "Report completion or a guest socket error.";
    Shutdown, "machine.shutdown", "client", "End an idle guest and all of its operations.", ShuttingDown;
    Inspect, "inspect", "client", "Read memory usage and processes from guest procfs. An oversized snapshot or a two-second timeout returns an error.", Snapshot;
    Subscribe, "events.subscribe", "client", "Create or replace this connection's subscription.", Subscription;
    Unsubscribe, "events.unsubscribe", "client", "Stop the subscription on this connection.", Subscription;
    Event, "events.record", "server", "Deliver one matching guest event.";
    Dropped, "events.dropped", "server", "Report missing events for a slow reader.";
}
