// Control peers negotiate one representation per connection. The protocol and
// the prepared image format can each change incompatibly and independently.
mod cbor;
mod codec;
mod ids;
mod schema;
mod spec;
#[cfg(test)]
mod test;

use super::bridge::{ExecOptions, Size};
pub(crate) use cbor::Decoder;
#[cfg(test)]
pub(crate) use codec::decode;
pub(crate) use codec::encode;
pub(super) use codec::{HttpCallError, http_call};
pub(crate) use ids::{ClientStreamId, ControlRequestId};
use serde::{Deserialize, Serialize};
pub(crate) use spec::spec;

pub(crate) const MAX_ACTIVE: usize = 32;
// Even a command made entirely of JSON control characters fits after escaping.
pub(crate) const MAX_FRAME: usize = 320 * 1024;
pub(crate) const EVENT_NAMES: &[&str] = &["syscall.unsupported", "network.denied", "cpu.exception"];
const _: () = assert!(EVENT_NAMES.len() <= u8::BITS as usize);
pub(super) const MAX_ID: u64 = (1 << 53) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Format {
    #[serde(rename = "ndjson")]
    Json,
    #[serde(rename = "cbor-seq")]
    Cbor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Fd {
    Stdin,
    Stdout,
    Stderr,
}

mod resources;
pub(crate) use resources::{ControlFileHandle, FLAGS, FileAction, HandleOp, Outcome, Resource};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SocketAction {
    Connect,
    Listen,
    Bind,
}
impl SocketAction {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Listen => "listen",
            Self::Bind => "bind",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Half {
    Read,
    Write,
    Both,
}

#[derive(Debug, PartialEq)]
#[cfg_attr(test, derive(Clone))]
pub(crate) enum Message {
    SocketOpen {
        id: ControlRequestId,
        action: SocketAction,
        kind: String,
        address: String,
    },
    SocketReady {
        id: ControlRequestId,
        stream: ClientStreamId,
        local: String,
    },
    SocketAccepted {
        listener: ClientStreamId,
        stream: ClientStreamId,
        peer: String,
    },
    SocketShutdown {
        stream: ClientStreamId,
        how: Half,
    },
    SocketClose {
        stream: ClientStreamId,
    },
    SocketClosed {
        stream: ClientStreamId,
        errno: i32,
    },
    SocketDatagram {
        stream: ClientStreamId,
        peer: String,
        bytes: Vec<u8>,
    },
    Hello {
        id: ControlRequestId,
        accept: Vec<String>,
    },
    Selected {
        id: ControlRequestId,
        format: Format,
    },
    Exec {
        id: ControlRequestId,
        argv: Vec<Vec<u8>>,
        options: ExecOptions,
        tty: Option<Size>,
    },
    Started {
        id: ControlRequestId,
        stream: ClientStreamId,
    },
    Error {
        id: Option<ControlRequestId>,
        code: i32,
        message: String,
    },
    Data {
        stream: ClientStreamId,
        fd: Fd,
        bytes: Vec<u8>,
    },
    Eof {
        stream: ClientStreamId,
        fd: Fd,
    },
    Resize {
        stream: ClientStreamId,
        size: Size,
    },
    Cancel {
        stream: ClientStreamId,
    },
    Exit {
        stream: ClientStreamId,
        code: u8,
        signal: Option<u8>,
    },
    Failed {
        stream: ClientStreamId,
        message: String,
    },
    File {
        id: ControlRequestId,
        path: Vec<u8>,
        action: FileAction,
    },
    Resource {
        id: ControlRequestId,
        op: Resource,
    },
    Outcome {
        id: ControlRequestId,
        value: Outcome,
    },
    FileDone {
        stream: ClientStreamId,
        errno: u8,
    },
    Shutdown {
        id: ControlRequestId,
    },
    ShuttingDown {
        id: ControlRequestId,
    },
    Inspect {
        id: ControlRequestId,
    },
    Snapshot {
        id: ControlRequestId,
        snapshot: super::bridge::Snapshot,
    },
    Subscribe {
        id: ControlRequestId,
        events: Vec<String>,
    },
    Unsubscribe {
        id: ControlRequestId,
    },
    Subscription {
        id: ControlRequestId,
        subscribed: bool,
    },
    Event {
        record: serde_json::Value,
    },
    Dropped {
        count: u64,
    },
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub(crate) struct RequestError {
    // Only a complete frame boundary lets the caller resume on this connection.
    pub(crate) consumed: Option<usize>,
    pub(crate) reply: bool,
    pub(crate) id: Option<ControlRequestId>,
    pub(crate) code: i32,
    pub(crate) message: String,
}
