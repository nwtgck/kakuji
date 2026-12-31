use super::super::bridge::ProcessInfo;
use super::super::bridge::{NetworkQuery, network::NetworkReport};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileAction {
    Read,
    Write,
    Chmod(u16),
    Stat(bool),
    List,
    Mkdir(u16),
    Rename(Vec<u8>),
    Unlink,
    Rmdir,
    Chown(Option<u32>, Option<u32>),
    Link(Vec<u8>),
    Symlink(Vec<u8>),
    Readlink,
    Truncate(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HandleOp {
    Read(u32),
    Write(Vec<u8>),
    Seek { offset: i64, whence: String },
    Fsync,
    Close,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resource {
    Open {
        path: Vec<u8>,
        flags: Vec<String>,
        mode: u16,
    },
    Handle {
        handle: u64,
        op: HandleOp,
    },
    Sync,
    ProcessList,
    Network(NetworkQuery),
    ProcessInspect(u32),
    Signal {
        pid: u32,
        signal: u8,
    },
}

pub(crate) const FLAGS: [&str; 7] = [
    "read",
    "write",
    "append",
    "create",
    "exclusive",
    "truncate",
    "nonblock",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    Status(u8),
    Opened(u64),
    Read(Vec<u8>),
    Written(u32),
    Position(u64),
    Processes(Vec<ProcessInfo>),
    Network(NetworkReport),
    Process(String),
}
