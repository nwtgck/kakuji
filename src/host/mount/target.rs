use crate::diagnostic::ensure;
use crate::host::HostResult;
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

/// An absolute, normalized destination inside the guest.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct GuestMountTarget(PathBuf);

impl GuestMountTarget {
    pub(crate) fn new(guest: &Path) -> HostResult<Self> {
        let bytes = guest.as_os_str().as_bytes();
        ensure!(
            bytes.starts_with(b"/") && bytes.len() < 4096,
            "Use an absolute guest mount path shorter than 4096 bytes"
        );
        // Inspect the original components before Path can elide a dot.
        let mut target = Vec::with_capacity(bytes.len());
        for name in bytes.split(|&b| b == b'/').filter(|p| !p.is_empty()) {
            ensure!(
                name.len() <= 255 && !name.contains(&0) && !matches!(name, b"." | b".."),
                "Invalid guest mount path component"
            );
            target.push(b'/');
            target.extend_from_slice(name);
        }
        ensure!(
            !target.is_empty(),
            "Mounting over the guest root is not supported"
        );
        let guest = PathBuf::from(OsString::from_vec(target));
        ensure!(
            !["/dev", "/proc", "/sys", "/init"]
                .iter()
                .any(|root| guest.starts_with(root))
                && guest != Path::new("/tmp"),
            "Cannot mount over a reserved guest path"
        );
        Ok(Self(guest))
    }

    pub(crate) fn as_path(&self) -> &Path {
        let Self(path) = self;
        path
    }

    pub(in crate::host) fn overlaps(&self, other: &Self) -> bool {
        self.as_path().starts_with(other.as_path()) || other.as_path().starts_with(self.as_path())
    }
}
