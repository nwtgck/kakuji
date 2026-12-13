// Control peers negotiate one representation per connection. The protocol and
// the prepared image format can each change incompatibly and independently.
mod codec;
mod schema;
mod spec;
#[cfg(test)]
mod test;

use super::bridge::Size;
pub(super) use codec::{HttpCallError, decode_frame, http_call};
pub(crate) use codec::{decode, encode};
use serde::{Deserialize, Serialize};
pub(crate) use spec::spec;

pub(crate) const MAX_ACTIVE: usize = 32;
// Even a command made entirely of JSON control characters fits after escaping.
pub(crate) const MAX_FRAME: usize = 320 * 1024;
pub(crate) const EVENT_NAMES: &[&str] = &[
    "syscall.unsupported",
    "syscall.aborted",
    "socket.unsupported_family",
    "socket.unsupported_option",
    "network.denied",
    "cpu.unsupported_instruction",
    "cpu.memory_fault",
    "cpu.breakpoint",
];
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

#[derive(Debug, PartialEq)]
#[cfg_attr(test, derive(Clone))]
pub(crate) enum Message {
    Hello {
        id: u64,
        accept: Vec<String>,
    },
    Selected {
        id: u64,
        format: Format,
    },
    Exec {
        id: u64,
        argv: Vec<Vec<u8>>,
        tty: Option<Size>,
    },
    Started {
        id: u64,
        stream: u64,
    },
    Error {
        id: Option<u64>,
        code: i32,
        message: String,
    },
    Data {
        stream: u64,
        fd: Fd,
        bytes: Vec<u8>,
    },
    Eof {
        stream: u64,
        fd: Fd,
    },
    Resize {
        stream: u64,
        size: Size,
    },
    Cancel {
        stream: u64,
    },
    Exit {
        stream: u64,
        code: u8,
        signal: Option<u8>,
    },
    Failed {
        stream: u64,
        message: String,
    },
    Inspect {
        id: u64,
    },
    Snapshot {
        id: u64,
        snapshot: super::bridge::Snapshot,
    },
    Subscribe {
        id: u64,
        events: Vec<String>,
    },
    Unsubscribe {
        id: u64,
    },
    Subscription {
        id: u64,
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
    pub(crate) id: Option<u64>,
    pub(crate) code: i32,
    pub(crate) message: String,
}
