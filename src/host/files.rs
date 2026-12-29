//! Acquire the selected host file. The caller supplies a grant for one
//! operation, never a separate path or choice of open flags.
#[cfg(windows)]
use super::policy::FileCreateHostPolicy;
use super::policy::FileReadHostPolicy;
#[cfg(unix)]
use super::policy::{
    FileReplaceHostPolicy,
    storage::{
        LogCreateHostPolicy, PersistentDiskHostPolicy, RawImageUpdateHostPolicy, disk_error,
        log_error, output_pairs,
    },
};
#[cfg(unix)]
use super::staged::{Destination, Publisher};
#[cfg(unix)]
use super::{HostError, HostResult, disk};
#[cfg(unix)]
use rustix::fs::{AtFlags, Mode, OFlags};
use std::fs::File;
use std::io;
use std::path::Path;

pub(crate) fn open(host_policy: &FileReadHostPolicy) -> io::Result<File> {
    File::open(host_policy.path())
}

#[cfg(unix)]
pub(crate) fn open_image(host_policy: FileReadHostPolicy) -> HostResult<File> {
    let path = host_policy.path();
    // Open nonblocking so that a named pipe cannot stall the launcher.
    // Check the actual handle before creating a persistent disk or logs.
    let file = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|e| HostError::Os(e).context(format!("Opening {}", path.display())))?;
    let metadata = file
        .metadata()
        .map_err(|e| HostError::Io(e).context(format!("Checking {}", path.display())))?;
    crate::diagnostic::ensure!(
        metadata.is_file(),
        "Expected a regular local image file at {}",
        path.display()
    );
    Ok(file)
}

#[cfg(unix)]
pub(super) fn open_raw_for_update(
    host_policy: RawImageUpdateHostPolicy,
) -> HostResult<(File, disk::DiskFs)> {
    let path = host_policy.path();
    let flags =
        OFlags::RDWR | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY;
    rustix::fs::open(path, flags, Mode::empty())
        .map_err(io::Error::from)
        .and_then(|fd| disk::in_place(fd.into()))
        .map_err(|e| HostError::Io(e).context(format!("Opening {}", path.display())))
}

#[cfg(unix)]
pub(crate) fn stage(host_policy: FileReplaceHostPolicy) -> io::Result<Publisher> {
    Publisher::replace(host_policy.into_path())
}

// Binding consumes the policy. Keep the directory descriptor private so
// a prepared log, disk or replacement cannot be used for another operation.
#[cfg(unix)]
pub(super) struct ReplacementTarget(Destination);

#[cfg(unix)]
pub(super) fn bind_replacement(
    host_policy: FileReplaceHostPolicy,
) -> HostResult<ReplacementTarget> {
    Destination::bind_with(host_policy.into_path(), |path, e| {
        HostError::Io(e).context(format!("Checking {}", path.display()))
    })
    .map(ReplacementTarget)
}

#[cfg(unix)]
impl ReplacementTarget {
    pub(super) fn path(&self) -> &Path {
        self.0.path()
    }

    pub(super) fn stat(&self) -> HostResult<Option<rustix::fs::Stat>> {
        self.0
            .stat(AtFlags::empty())
            .map_err(|e| HostError::Io(e).context(format!("Checking {}", self.0.path().display())))
    }

    pub(super) fn stage(self) -> io::Result<Publisher> {
        Publisher::bound(self.0)
    }
}

#[cfg(unix)]
pub(super) struct DiskTarget {
    target: Destination,
    size: Option<u64>,
    fs: Option<disk::DiskFs>,
}

#[cfg(unix)]
pub(super) fn bind_disk(host_policy: PersistentDiskHostPolicy) -> HostResult<DiskTarget> {
    let (path, size, fs) = host_policy.into_selection();
    Ok(DiskTarget {
        target: Destination::bind_with(path, disk_error)?,
        size,
        fs,
    })
}

#[cfg(unix)]
impl DiskTarget {
    pub(super) fn open(self) -> HostResult<(File, disk::DiskFs)> {
        let Self { target, size, fs } = self;
        disk::open(&target, size, fs).map_err(|e| disk_error(target.path(), e))
    }
}

#[cfg(unix)]
pub(super) struct LogTarget(Destination);

#[cfg(unix)]
pub(super) fn bind_log(host_policy: LogCreateHostPolicy, kind: &str) -> HostResult<LogTarget> {
    let target =
        Destination::bind_with(host_policy.into_path(), |path, e| log_error(path, kind, e))?;
    // Fail before pulling an image. Creation remains exclusive even if
    // someone else creates this entry after the initial check.
    match target.stat(AtFlags::SYMLINK_NOFOLLOW) {
        Ok(None) => Ok(LogTarget(target)),
        Ok(Some(_)) => Err(log_error(
            target.path(),
            kind,
            io::ErrorKind::AlreadyExists.into(),
        )),
        Err(error) => Err(log_error(target.path(), kind, error)),
    }
}

#[cfg(unix)]
impl LogTarget {
    pub(super) fn create(self, kind: &str) -> HostResult<File> {
        let Self(target) = self;
        target
            .new_log()
            .map_err(|error| log_error(target.path(), kind, error))
    }
}

#[cfg(unix)]
pub(super) fn check_outputs(
    event: Option<&LogTarget>,
    profile: Option<&LogTarget>,
    disk: Option<&DiskTarget>,
) -> HostResult<()> {
    let event = event.map(|target| &target.0);
    let profile = profile.map(|target| &target.0);
    let disk = disk.map(|target| &target.target);
    for (a, b, message) in output_pairs(event, profile, disk) {
        crate::diagnostic::ensure!(!a.same_entry(b)?, "{message}");
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn create(host_policy: FileCreateHostPolicy) -> io::Result<File> {
    File::create_new(host_policy.path())
}

#[cfg(windows)]
pub(crate) fn stage<E: From<io::Error>>(
    host_policy: FileCreateHostPolicy,
    write: impl FnOnce(&mut File) -> Result<(), E>,
) -> Result<(), E> {
    let path = host_policy.path();
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    write(temp.as_file_mut())?;
    temp.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(())
}
