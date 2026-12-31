use super::super::bridge::{NetworkQuery, network::NetworkReport};
use super::super::bridge::{ProcessInfo, WorkerToken};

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

/// A public fs.open result. Only the issuing connection can use it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ControlFileHandle(u64);

impl ControlFileHandle {
    pub(crate) const fn from_wire(handle: u64) -> Option<Self> {
        if handle == 0 || handle > super::MAX_ID {
            return None;
        }
        Some(Self(handle))
    }

    // The launcher allocates positive tokens and checks MAX_ID before
    // starting a helper. Only a successful open publishes its token.
    pub(in crate::control) fn from_worker_token(token: WorkerToken) -> Self {
        debug_assert!(Self::from_wire(token.as_raw()).is_some());
        Self(token.as_raw())
    }

    pub(in crate::control) fn worker_token(self) -> WorkerToken {
        WorkerToken::from_raw(self.as_raw())
    }

    pub(in crate::control) fn as_raw(self) -> u64 {
        let Self(raw) = self;
        raw
    }
}

/// A valid Linux PID for a guest request. The guest checks whether it exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GuestPid(u32);

impl GuestPid {
    pub(super) const fn new(pid: u32) -> Option<Self> {
        if pid == 0 || pid > i32::MAX as u32 {
            return None;
        }
        Some(Self(pid))
    }

    pub(in crate::control) fn as_raw(self) -> u32 {
        let Self(raw) = self;
        raw
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resource {
    Open {
        path: Vec<u8>,
        flags: Vec<String>,
        mode: u16,
    },
    Handle {
        handle: ControlFileHandle,
        op: HandleOp,
    },
    Sync,
    ProcessList,
    Network(NetworkQuery),
    ProcessInspect(GuestPid),
    Signal {
        pid: GuestPid,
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
    Opened(ControlFileHandle),
    Read(Vec<u8>),
    Written(u32),
    Position(u64),
    Processes(Vec<ProcessInfo>),
    Network(NetworkReport),
    Process(String),
}
