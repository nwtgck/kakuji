//! Host permissions, independent of how the caller selects them.
//!
//! The launcher can acquire a registry image without granting the guest
//! any connections. A mount or network relay gets only its own grants.
//! These are Kakuji's own checks. We intentionally do not introduce OS
//! sandboxes to implement them. Available OS protections are additional.
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::net::SocketAddr;
use std::path::PathBuf;

mod files;
#[cfg(unix)]
pub(crate) mod images;
#[cfg(unix)]
pub(crate) mod links;
#[cfg(unix)]
pub(crate) mod mount;
#[cfg(unix)]
pub(crate) mod network;
#[cfg(unix)]
pub(crate) use network::NetworkHostPolicy;
#[cfg(unix)]
pub(crate) mod session;
#[cfg(unix)]
pub(crate) mod storage;

/// Only host acceleration belongs here. A guest's own /dev/kvm is
/// selected independently and grants no host device access.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccelerationHostPolicy {
    None,
    Kvm,
    Hvf(HvfHostPolicy),
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HvfHostPolicy {
    IfAvailable,
    Required,
}

/// Permit a single display listener on this host address. Only HTTP
/// permits the viewer to exchange clipboard text and receive guest audio.
#[cfg(unix)]
pub(crate) enum GuiListenerHostPolicy {
    Http(SocketAddr),
    Vnc {
        address: SocketAddr,
        password_file: Option<FileReadHostPolicy>,
    },
    Rdp(SocketAddr),
}

/// Read one caller-selected file. Only shared paths and directory
/// grants authorize relative lookups under an opened directory.
pub(crate) struct FileReadHostPolicy(PathBuf);

/// Stage an output alongside the target and replace it on success.
#[cfg(unix)]
pub(crate) struct FileReplaceHostPolicy(PathBuf);

/// Never replace an existing entry.
#[cfg(windows)]
pub(crate) struct FileCreateHostPolicy(PathBuf);

pub(crate) enum ArchiveReadHostPolicy {
    Stdin,
    File(FileReadHostPolicy),
}

pub(crate) enum ArchiveWriteHostPolicy {
    Stdout,
    #[cfg(unix)]
    Replace(FileReplaceHostPolicy),
    #[cfg(windows)]
    CreateNew(FileCreateHostPolicy),
}

/// Keep argument order without cloning names or exposing literal values to
/// the reporter. Only bare names grant a host environment lookup.
pub(crate) struct EnvironmentHostPolicy(pub(super) Vec<OsString>);

/// One host variable requested by name. Literal guest assignments never
/// require a host lookup. Read the value only when executing the request.
pub(crate) struct EnvironmentReadHostPolicy<'a>(pub(super) &'a OsStr);

#[cfg(unix)]
pub(crate) struct StdioHostPolicy {
    pub(crate) terminal: TerminalHostPolicy,
    pub(crate) stdin: bool,
}

#[cfg(unix)]
pub(crate) enum TerminalHostPolicy {
    DetectShared,
    Pty { require_tty_input: bool },
    Separate,
}
