//! Each binding carries its own host grant, even when two guest paths
//! share a source. Selection does not open files or directories.
use crate::host::mount::GuestMountTarget;
use std::path::PathBuf;

mod authorize;
mod select;

/// The mode stays with this route after its host path has been opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShareModeHostPolicy {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SharedPathHostPolicy {
    host: PathBuf,
    mode: ShareModeHostPolicy,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ShareRouteHostPolicy {
    source: SharedPathHostPolicy,
    guest: GuestMountTarget,
}

pub(crate) struct SharesHostPolicy(Vec<ShareRouteHostPolicy>);
