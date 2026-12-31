use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use super::{Argument, temporary_name};
use crate::host::HostResult;

/// Paths rooted in the container have no implicit conversion to host paths.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct GuestCopyPathBuf(PathBuf);

impl GuestCopyPathBuf {
    pub(crate) fn rooted(path: &OsStr) -> Self {
        Self(Path::new("/").join(path))
    }

    pub(super) fn as_path(&self) -> GuestCopyPath<'_> {
        let Self(path) = self;
        GuestCopyPath(path)
    }

    pub(super) fn argument(&self) -> (GuestCopyPath<'_>, Argument<'_>) {
        let Self(path) = self;
        let (path, argument) = Argument::split(path);
        (GuestCopyPath(path), argument)
    }
}

#[derive(Clone, Copy)]
pub(super) struct GuestCopyPath<'a>(&'a Path);

impl GuestCopyPath<'_> {
    pub(super) fn child(self, name: &OsStr) -> GuestCopyPathBuf {
        let Self(path) = self;
        GuestCopyPathBuf(path.join(name))
    }

    pub(super) fn temporary(self) -> HostResult<GuestCopyPathBuf> {
        let Self(path) = self;
        Ok(GuestCopyPathBuf(path.with_file_name(temporary_name()?)))
    }

    pub(super) fn wire_bytes(self) -> Vec<u8> {
        let Self(path) = self;
        path.as_os_str().as_bytes().to_vec()
    }
}

impl std::fmt::Debug for GuestCopyPath<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self(path) = self;
        path.fmt(f)
    }
}
