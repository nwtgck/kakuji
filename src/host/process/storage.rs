//! Resolve user-selected names only in the launcher. A worker receives
//! descriptors, never permission to select a host disk or a log by name.
use crate::diagnostic::{Required as _, bail};
use crate::host::disk::{self, DiskFs};
use crate::host::policy::storage::{
    DiskHostPolicy, EventLogHostPolicy, LocalImageHostPolicy, StorageHostPolicy,
};
use crate::host::volume::{DiskMode, UpperFs};
use crate::host::{HostError, HostResult, files};
use std::fs::File;
use std::io::{self, Seek as _};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

pub(crate) enum RunImage {
    Empty,
    Local(LocalImageHostPolicy),
    // A read-only image-store descriptor or a private tar assembled for
    // a build. Neither is a candidate for opening a host file for update.
    Stored(File),
}

// Keep construction here so only an anonymous launcher-owned file can be
// handed to the inflater or truncated after a staged extraction.
pub(super) struct RootfsSpool {
    file: File,
}

impl RootfsSpool {
    pub(super) fn new() -> HostResult<Self> {
        let file =
            tempfile::tempfile().map_err(|e| HostError::Io(e).context("Creating rootfs spool"))?;
        Ok(Self { file })
    }

    // The loader's sequential writer sets the logical end. The inflater
    // and disk use positional I/O, preserving the shared file position.
    pub(super) fn discard_staging_tail(mut self) -> io::Result<()> {
        let end = self.file.stream_position()?;
        if end < self.file.metadata()?.len() {
            self.file.set_len(end)?;
        }
        Ok(())
    }
}

impl AsFd for RootfsSpool {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

// The launcher keeps the directory descriptors private. These targets
// have no public constructors or path-based methods for opening files.
pub(crate) struct ValidatedStorage {
    disk: PreparedDisk,
    events: Option<EventOutput>,
    profile: Option<files::LogTarget>,
}

enum PreparedDisk {
    Temporary { size: Option<u64>, fs: UpperFs },
    Persistent(files::DiskTarget),
    InPlace,
}

enum EventOutput {
    Stderr,
    File(files::LogTarget),
}

pub(crate) fn prepare_storage(host_policy: StorageHostPolicy) -> HostResult<ValidatedStorage> {
    let StorageHostPolicy {
        disk: disk_host_policy,
        events: event_host_policy,
        profile: profile_host_policy,
    } = host_policy;
    let events = match event_host_policy {
        Some(EventLogHostPolicy::File(host_policy)) => Some(EventOutput::File(files::bind_log(
            host_policy,
            "event log",
        )?)),
        Some(EventLogHostPolicy::Stderr) => Some(EventOutput::Stderr),
        None => None,
    };
    let profile = profile_host_policy
        .map(|host_policy| files::bind_log(host_policy, "profile"))
        .transpose()?;
    let disk = match disk_host_policy {
        DiskHostPolicy::Persistent(host_policy) => {
            PreparedDisk::Persistent(files::bind_disk(host_policy)?)
        }
        DiskHostPolicy::Temporary { size, fs } => PreparedDisk::Temporary { size, fs },
        DiskHostPolicy::InPlace => PreparedDisk::InPlace,
    };
    let event_target = match &events {
        Some(EventOutput::File(target)) => Some(target),
        Some(EventOutput::Stderr) | None => None,
    };
    let disk_target = match &disk {
        PreparedDisk::Persistent(target) => Some(target),
        PreparedDisk::Temporary { size: _, fs: _ } | PreparedDisk::InPlace => None,
    };
    files::check_outputs(event_target, profile.as_ref(), disk_target)?;
    Ok(ValidatedStorage {
        disk,
        events,
        profile,
    })
}

pub(super) struct OpenStorage {
    pub(super) image: Option<File>,
    pub(super) raw: Option<DiskFs>,
    pub(super) writable_disk: Option<File>,
    pub(super) upper: UpperFs,
    pub(super) tmpfs_size: Option<u64>,
    pub(super) mode: DiskMode,
    pub(super) event_log: Option<File>,
    pub(super) profile: Option<File>,
}

enum Input {
    Empty,
    Stored(File),
    Archive(File),
    Raw(File, DiskFs),
}

pub(super) struct BoundStorage {
    storage: ValidatedStorage,
    input: Input,
}

impl ValidatedStorage {
    // Reject non-raw in-place inputs before starting a decompressor,
    // publishing a socket, or creating any output files.
    pub(super) fn bind(self, image: RunImage) -> HostResult<BoundStorage> {
        let input = match &self.disk {
            PreparedDisk::InPlace => {
                let host_policy = match image {
                    RunImage::Local(LocalImageHostPolicy::UpdateRaw(host_policy)) => host_policy,
                    RunImage::Local(LocalImageHostPolicy::Read(_))
                    | RunImage::Empty
                    | RunImage::Stored(_) => {
                        bail!("--in-place requires write access to the selected local raw image")
                    }
                };
                let (file, fs) = files::open_raw_for_update(host_policy)?;
                Input::Raw(file, fs)
            }
            PreparedDisk::Temporary { size: _, fs: _ } | PreparedDisk::Persistent(_) => match image
            {
                RunImage::Empty => Input::Empty,
                RunImage::Stored(file) => Input::Stored(file),
                RunImage::Local(LocalImageHostPolicy::UpdateRaw(_)) => {
                    bail!("Updating the source disk requires --in-place")
                }
                RunImage::Local(LocalImageHostPolicy::Read(host_policy)) => {
                    let file = files::open_image(host_policy)?;
                    match disk::probe(&file)
                        .map_err(|e| HostError::Io(e).context("Inspecting the guest image"))?
                    {
                        None => Input::Archive(file),
                        Some(fs) => Input::Raw(file, fs),
                    }
                }
            },
        };
        Ok(BoundStorage {
            storage: self,
            input,
        })
    }
}

impl BoundStorage {
    pub(super) fn open(self, executable: &Path, build: bool) -> HostResult<OpenStorage> {
        let (image, raw) = match self.input {
            Input::Empty => (None, None),
            Input::Stored(file) => (Some(file), None),
            Input::Archive(file) => (Some(super::local_archive(executable, file)?), None),
            Input::Raw(file, fs) => (Some(file), Some(fs)),
        };
        let ValidatedStorage {
            disk,
            events,
            profile,
        } = self.storage;
        // A saved upper is independent of the lower image's name or digest.
        // Linux decides whether the caller's chosen pair can be mounted.
        let (writable_disk, upper, tmpfs_size, mode) = match disk {
            PreparedDisk::InPlace => (
                None,
                UpperFs::Disk(raw.or_invariant("Missing in-place filesystem")?),
                None,
                DiskMode::InPlace,
            ),
            PreparedDisk::Persistent(target) => {
                let (file, fs) = target.open()?;
                (Some(file), UpperFs::Disk(fs), None, DiskMode::Persistent)
            }
            PreparedDisk::Temporary { fs, size } => {
                let file = fs
                    .temporary(size)
                    .map_err(|e| HostError::Io(e).context("Creating the temporary guest disk"))?;
                let mode = if build {
                    DiskMode::Build
                } else {
                    DiskMode::Temporary
                };
                (file, fs, size.filter(|_| fs == UpperFs::Tmpfs), mode)
            }
        };
        let event_log = match events {
            Some(EventOutput::File(log)) => Some(log.create("event log")?),
            Some(EventOutput::Stderr) => {
                // Duplicate before PTY redirection. Reopening /dev/stderr as
                // a path can fail for pipes and Unix sockets.
                let fd = io::stderr().as_fd().try_clone_to_owned().map_err(|e| {
                    HostError::Io(e).context("Duplicating stderr for the guest event log")
                })?;
                Some(File::from(fd))
            }
            None => None,
        };
        let profile = profile.map(|log| log.create("profile")).transpose()?;
        Ok(OpenStorage {
            image,
            raw,
            writable_disk,
            upper,
            tmpfs_size,
            mode,
            event_log,
            profile,
        })
    }
}
