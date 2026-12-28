use super::{ShareModeHostPolicy, ShareRouteHostPolicy, SharedPathHostPolicy, SharesHostPolicy};
use crate::diagnostic::ensure;
use crate::host::HostResult;
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

const MAX_MOUNTS: usize = 64;

impl SharedPathHostPolicy {
    fn new(host: &Path, mode: ShareModeHostPolicy) -> HostResult<Self> {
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
    pub(crate) fn new(host: &Path, guest: &Path, mode: ShareModeHostPolicy) -> HostResult<Self> {
        let source = SharedPathHostPolicy::new(host, mode)?;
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
        Ok(Self { source, guest })
    }

    pub(crate) fn source(&self) -> &SharedPathHostPolicy {
        &self.source
    }

    pub(crate) fn guest(&self) -> &Path {
        &self.guest
    }

    pub(in crate::host) fn into_parts(self) -> (SharedPathHostPolicy, PathBuf) {
        (self.source, self.guest)
    }
}

impl SharesHostPolicy {
    pub(crate) fn new(entries: Vec<ShareRouteHostPolicy>) -> HostResult<Self> {
        ensure!(entries.len() <= MAX_MOUNTS, "Too many mounts");
        for (index, entry) in entries.iter().enumerate() {
            ensure!(
                !entries[..index].iter().any(|other| {
                    entry.guest.starts_with(&other.guest) || other.guest.starts_with(&entry.guest)
                }),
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
        let entry = ShareRouteHostPolicy::new(Path::new(host), Path::new(guest), ReadOnly)?;
        assert_eq!(entry.source().host().as_os_str(), host);
        assert_eq!(entry.guest().as_os_str().as_bytes(), b"/tmp/\xfe");
        assert_eq!(entry.source().mode(), ReadOnly);
        Ok(())
    }

    #[test]
    fn direct_selection_checks_sources_and_guest_components() {
        for host in ["", "a\0b"] {
            assert!(
                ShareRouteHostPolicy::new(Path::new(host), Path::new("/ok"), ReadWrite).is_err()
            );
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
            assert!(
                ShareRouteHostPolicy::new(Path::new("."), Path::new(guest), ReadOnly).is_err(),
                "{guest}"
            );
        }
    }

    #[test]
    fn direct_selection_checks_the_entire_set_before_opening() -> anyhow::Result<()> {
        let entry = |path: &str| {
            ShareRouteHostPolicy::new(Path::new("./missing"), Path::new(path), ReadWrite)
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
