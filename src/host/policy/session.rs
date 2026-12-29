//! Host resources used by the launcher and its control clients on Unix.
//! The caller chooses the host paths and sessions. A guest supplies neither.
use super::{FileReadHostPolicy, StdioHostPolicy};
use crate::control::DirectEndpoint;
use crate::host::sessions::ContainerName;
use std::path::Path;

/// Create and lock the private directory for this user and data store.
/// Scan registrations and clean up stale records and their verified sockets.
pub(crate) struct SessionDirectoryHostPolicy;

impl SessionDirectoryHostPolicy {
    // Keep socket paths local and short, independent of the data directory.
    pub(crate) const fn parent(&self) -> &'static str {
        "/tmp"
    }
}

/// The launcher can publish its own record and private control and stop
/// sockets, then remove them on exit. An unnamed registration is optional.
pub(crate) struct SessionRegistrationHostPolicy {
    pub directory: SessionDirectoryHostPolicy,
    pub name: Option<ContainerName>,
}

/// List live records without connecting to any of their sockets.
pub(crate) struct SessionListingHostPolicy {
    pub directory: SessionDirectoryHostPolicy,
}

/// Connect to one running guest's recorded control socket. The caller can
/// move a name into the policy or borrow it from a file copy operand.
pub(crate) struct SessionControlHostPolicy<Name: AsRef<str>> {
    pub directory: SessionDirectoryHostPolicy,
    pub container: Name,
}

/// Send stop requests to the named sessions without opening control streams.
pub(crate) struct SessionStopHostPolicy {
    pub directory: SessionDirectoryHostPolicy,
    pub containers: Vec<String>,
}

/// A direct control connection requires no session directory access.
pub(crate) struct DirectTerminalHostPolicy {
    pub endpoint: DirectEndpoint,
    pub streams: StdioHostPolicy,
}

pub(crate) struct SessionTerminalHostPolicy {
    pub session: SessionControlHostPolicy<String>,
    pub streams: StdioHostPolicy,
}

/// A single transfer between a control client and one selected host path.
/// It grants no persistent guest access to the source or destination.
pub(crate) struct SessionCopyHostPolicy<'a> {
    pub session: SessionControlHostPolicy<&'a str>,
    pub host: CopyPathHostPolicy<'a>,
}

pub(crate) enum CopyPathHostPolicy<'a> {
    ReadTree(&'a Path),
    PublishTree(&'a Path),
}

/// Read entries and inherit host variables named without values in these files.
pub(crate) struct EnvironmentFilesHostPolicy {
    pub paths: Vec<FileReadHostPolicy>,
}
