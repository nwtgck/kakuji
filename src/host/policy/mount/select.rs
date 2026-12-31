use super::{
    GuestMountTarget, ShareModeHostPolicy, ShareRouteHostPolicy, SharedPathHostPolicy,
    SharesHostPolicy,
};
use crate::diagnostic::ensure;
use crate::host::HostResult;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

const MAX_MOUNTS: usize = 64;

impl SharedPathHostPolicy {
    pub(crate) fn new(host: &Path, mode: ShareModeHostPolicy) -> HostResult<Self> {
        ensure!(!host.as_os_str().is_empty(), "Missing mount source");
        ensure!(
            !host.as_os_str().as_bytes().contains(&0),
            "NUL in mount source"
        );
        // Keep the host spelling intact. Collapsing '..' before opening
        // the path could change its meaning in the presence of symlinks.
        Ok(Self {
            host: host.to_owned(),
            mode,
        })
    }

    pub(crate) fn host(&self) -> &Path {
        &self.host
    }

    pub(crate) fn mode(&self) -> ShareModeHostPolicy {
        self.mode
    }
}

impl ShareRouteHostPolicy {
    pub(crate) fn new(source: SharedPathHostPolicy, guest: GuestMountTarget) -> Self {
        Self { source, guest }
    }

    pub(crate) fn source(&self) -> &SharedPathHostPolicy {
        &self.source
    }

    pub(crate) fn guest(&self) -> &GuestMountTarget {
        &self.guest
    }

    pub(in crate::host) fn into_parts(self) -> (SharedPathHostPolicy, GuestMountTarget) {
        (self.source, self.guest)
    }
}

impl SharesHostPolicy {
    pub(crate) fn new(entries: Vec<ShareRouteHostPolicy>) -> HostResult<Self> {
        ensure!(entries.len() <= MAX_MOUNTS, "Too many mounts");
        for (index, entry) in entries.iter().enumerate() {
            ensure!(
                !entries[..index]
                    .iter()
                    .any(|other| entry.guest.overlaps(&other.guest)),
                "Guest mount paths must not overlap"
            );
        }
        Ok(Self(entries))
    }

    pub(crate) fn entries(&self) -> &[ShareRouteHostPolicy] {
        &self.0
    }

    pub(in crate::host) fn into_entries(self) -> Vec<ShareRouteHostPolicy> {
        self.0
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use ShareModeHostPolicy::{ReadOnly, ReadWrite};
    use std::ffi::OsStr;

    #[test]
    fn selection_preserves_host_bytes_and_normalizes_only_the_guest() -> anyhow::Result<()> {
        let host = OsStr::from_bytes(b"./missing/\xff/../source");
        let guest = OsStr::from_bytes(b"//tmp///\xfe/");
        let entry = ShareRouteHostPolicy::new(
            SharedPathHostPolicy::new(Path::new(host), ReadOnly)?,
            GuestMountTarget::new(Path::new(guest))?,
        );
        assert_eq!(entry.source().host().as_os_str(), host);
        assert_eq!(entry.guest().as_path().as_os_str().as_bytes(), b"/tmp/\xfe");
        assert_eq!(entry.source().mode(), ReadOnly);
        Ok(())
    }

    #[test]
    fn direct_selection_checks_sources_and_guest_components() {
        for host in ["", "a\0b"] {
            assert!(SharedPathHostPolicy::new(Path::new(host), ReadWrite).is_err());
        }
        for guest in [
            "",
            "relative",
            "/",
            "/a/./b",
            "/a/../b",
            "/a\0b",
            "//dev//f",
            "/proc",
            "/sys/kernel",
            "/init/f",
            "/tmp/",
            &format!("/{}", "x".repeat(256)),
            &"/x".repeat(2048),
        ] {
            assert!(GuestMountTarget::new(Path::new(guest)).is_err(), "{guest}");
        }
    }

    #[test]
    fn direct_selection_checks_the_entire_set_before_opening() -> anyhow::Result<()> {
        let entry = |path: &str| -> HostResult<_> {
            Ok(ShareRouteHostPolicy::new(
                SharedPathHostPolicy::new(Path::new("./missing"), ReadWrite)?,
                GuestMountTarget::new(Path::new(path))?,
            ))
        };
        for (first, second) in [("/x", "//x/"), ("/x", "/x/f"), ("/x/f", "/x")] {
            assert!(SharesHostPolicy::new(vec![entry(first)?, entry(second)?]).is_err());
        }
        let entries = (0..MAX_MOUNTS)
            .map(|i| entry(&format!("/tmp/x{i}")))
            .collect::<HostResult<_>>()?;
        let set = SharesHostPolicy::new(entries)?;
        assert_eq!(set.entries().len(), MAX_MOUNTS);
        let mut entries = set.into_entries();
        entries.push(entry("/device")?);
        assert!(SharesHostPolicy::new(entries).is_err());
        Ok(())
    }
}
