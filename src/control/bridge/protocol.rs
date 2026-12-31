//! Private messages from the launcher to the execution supervisor.
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;

// Shared by the guest supervisor, launcher admission limits and control spec.
// This counts additional commands, independently of Linux's process budget.
pub(crate) const MAX_CHILDREN: usize = 16;
pub(crate) const MAX_PROCESSES: usize = 512;
pub(crate) const MAX_COMM: usize = 64;
pub(crate) const MAX_INTERFACES: usize = 128;
pub(crate) const MAX_ADDRESSES: usize = 512;
pub(crate) const MAX_ROUTES: usize = 512;
pub(crate) const CHUNK: usize = 16 * 1024;
pub(crate) const WINDOW: usize = 128 * 1024;
pub(crate) const FILE_HELPER: &str = "control-file";

/// The supervisor sees one token space shared by all clients of this guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WorkerToken(u64);

impl WorkerToken {
    pub(crate) const PRIMARY: Self = Self(0);

    pub(crate) const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub(crate) fn as_raw(self) -> u64 {
        let Self(raw) = self;
        raw
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Size {
    pub rows: u16,
    pub cols: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ExecOptions {
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
}

impl ExecOptions {
    pub fn valid(&self, argv: &[Vec<u8>]) -> bool {
        valid_args(argv)
            && self
                .cwd
                .as_ref()
                .is_none_or(|dir| !dir.is_empty() && dir.len() <= 4095 && !dir.contains('\0'))
            && self.env.len() <= MAX_ARGS
            && self.env.iter().all(|(key, value)| {
                !key.is_empty() && !key.contains(['=', '\0']) && !value.contains('\0')
            })
            && self.cwd.as_ref().map_or(0, String::len)
                + self
                    .env
                    .iter()
                    .map(|(k, v)| k.len() + v.len() + 2)
                    .sum::<usize>()
                + argv.iter().map(|a| a.len() + 4).sum::<usize>()
                <= MAX_ARG_BYTES
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NetworkQuery {
    Interfaces,
    Route {
        destination: IpAddr,
        source: Option<IpAddr>,
        iif: Option<Vec<u8>>,
        ipproto: Option<u8>,
    },
    Routes,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    // Reserved for container lifecycle management, never a client stream.
    StopPrimary {
        force: bool,
    },
    Inspect {
        stream: WorkerToken,
    },
    Network {
        stream: WorkerToken,
        query: NetworkQuery,
    },
    Exec {
        stream: WorkerToken,
        argv: Vec<Vec<u8>>,
        options: ExecOptions,
        tty: Option<Size>,
    },
    Data {
        stream: WorkerToken,
        bytes: Vec<u8>,
    },
    Eof {
        stream: WorkerToken,
    },
    Cancel {
        stream: WorkerToken,
    },
    Resize {
        stream: WorkerToken,
        size: Size,
    },
    // Return output credit after the launcher has drained bytes to the client.
    // On stream 0, zero bytes acknowledge one output EOF.
    Credit {
        stream: WorkerToken,
        bytes: u32,
    },
}

pub(crate) const CAPACITY: usize = 50 * 1024;
pub(crate) const HEADER: usize = 9;
pub(crate) const MAX_ARGS: usize = 256;
pub(crate) const MAX_ARG_BYTES: usize = 48 * 1024;

pub(crate) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid internal execution message",
    )
}
pub(crate) fn fixed<const N: usize>(bytes: &[u8]) -> io::Result<[u8; N]> {
    bytes.try_into().map_err(|_| invalid())
}
pub(crate) fn valid_args(argv: &[Vec<u8>]) -> bool {
    !argv.is_empty()
        && !argv[0].is_empty()
        && argv.len() <= MAX_ARGS
        && argv.iter().all(|arg| !arg.contains(&0))
        && argv.iter().map(|arg| arg.len() + 4).sum::<usize>() <= MAX_ARG_BYTES
}

pub(crate) mod event {
    pub(crate) const STARTED: u8 = 1;
    pub(crate) const REJECTED: u8 = 2;
    pub(crate) const STDOUT: u8 = 3;
    pub(crate) const STDERR: u8 = 4;
    pub(crate) const OUT_END: u8 = 5;
    pub(crate) const ERR_END: u8 = 6;
    pub(crate) const EXIT: u8 = 7;
    pub(crate) const CONSUMED: u8 = 8;
    pub(crate) const SNAPSHOT: u8 = 9;
    pub(crate) const NETWORK: u8 = 10;
}
