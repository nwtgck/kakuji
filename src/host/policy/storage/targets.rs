//! Select and compare output names without resolving a host path.
use super::{
    DiskFs, DiskHostPolicy, EventLogHostPolicy, FileReadHostPolicy, LocalImageHostPolicy,
    LogCreateHostPolicy, PersistentDiskHostPolicy, RawImageUpdateHostPolicy, StorageHostPolicy,
    UpperFs,
};
use crate::diagnostic::{bail, ensure};
use crate::host::{HostError, HostResult, validate_output_path};
use std::io;
use std::path::{Path, PathBuf};

impl Default for StorageHostPolicy {
    fn default() -> Self {
        Self {
            disk: DiskHostPolicy::Temporary {
                size: None,
                fs: UpperFs::Disk(DiskFs::default()),
            },
            events: None,
            profile: None,
        }
    }
}

impl StorageHostPolicy {
    pub(crate) fn new(
        size: Option<u64>,
        fs: Option<UpperFs>,
        disk_file: Option<PathBuf>,
        in_place: bool,
        event_log: Option<PathBuf>,
        profile: Option<PathBuf>,
    ) -> HostResult<Self> {
        let events = match event_log {
            Some(path) if path.as_os_str() == "/dev/stderr" => Some(EventLogHostPolicy::Stderr),
            Some(path) => Some(EventLogHostPolicy::File(LogCreateHostPolicy::new(
                path,
                "event log",
            )?)),
            None => None,
        };
        let profile = profile
            .map(|path| LogCreateHostPolicy::new(path, "profile"))
            .transpose()?;
        let disk = match (in_place, disk_file) {
            (true, None) if fs.is_none() && size.is_none() => DiskHostPolicy::InPlace,
            (true, _) => bail!("--in-place cannot be combined with other disk options"),
            (false, None) => DiskHostPolicy::Temporary {
                size,
                fs: fs.unwrap_or(UpperFs::Disk(DiskFs::default())),
            },
            (false, Some(path)) => {
                let fs = match fs {
                    None => None,
                    Some(UpperFs::Disk(fs)) => Some(fs),
                    Some(UpperFs::Tmpfs) => {
                        bail!("--disk-fs tmpfs cannot be used with --disk-file")
                    }
                };
                DiskHostPolicy::Persistent(PersistentDiskHostPolicy::new(path, size, fs)?)
            }
        };
        let host_policy = Self {
            disk,
            events,
            profile,
        };
        host_policy.check_names()?;
        Ok(host_policy)
    }

    pub(crate) fn local_image(&self, path: PathBuf) -> LocalImageHostPolicy {
        match &self.disk {
            DiskHostPolicy::InPlace => {
                LocalImageHostPolicy::UpdateRaw(RawImageUpdateHostPolicy(path))
            }
            DiskHostPolicy::Temporary { size: _, fs: _ } | DiskHostPolicy::Persistent(_) => {
                LocalImageHostPolicy::Read(FileReadHostPolicy::new(path))
            }
        }
    }

    fn check_names(&self) -> HostResult<()> {
        let Self {
            disk,
            events,
            profile,
        } = self;
        let disk = match disk {
            DiskHostPolicy::Temporary { size: _, fs: _ } | DiskHostPolicy::InPlace => None,
            DiskHostPolicy::Persistent(file) => Some(file.path.as_path()),
        };
        let event = match events {
            Some(EventLogHostPolicy::File(file)) => Some(file.path()),
            Some(EventLogHostPolicy::Stderr) | None => None,
        };
        let profile = profile.as_ref().map(LogCreateHostPolicy::path);
        for (a, b, message) in output_pairs(event, profile, disk) {
            // Resolving .. here would assume we already knew whether an
            // intermediate host directory was a link.
            ensure!(
                a.strip_prefix(".").unwrap_or(a) != b.strip_prefix(".").unwrap_or(b),
                "{message}"
            );
        }
        Ok(())
    }
}

// Apply the same exclusions to the names in the preview and to the
// actual directory entries after their parents have been pinned.
pub(in crate::host) fn output_pairs<T: Copy>(
    event: Option<T>,
    profile: Option<T>,
    disk: Option<T>,
) -> impl Iterator<Item = (T, T, &'static str)> {
    let diagnostics = event
        .zip(profile)
        .map(|(a, b)| (a, b, "Use separate paths for --event-log and --profile"));
    let changes = [event, profile]
        .into_iter()
        .flatten()
        .filter_map(move |log| {
            disk.map(|file| {
                (
                    file,
                    log,
                    "Use separate paths for --disk-file and diagnostics",
                )
            })
        });
    diagnostics.into_iter().chain(changes)
}

impl RawImageUpdateHostPolicy {
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

pub(in crate::host) fn disk_error(path: &Path, error: io::Error) -> HostError {
    HostError::Io(error).context(format!("Opening guest disk {}", path.display()))
}

impl PersistentDiskHostPolicy {
    fn new(path: PathBuf, size: Option<u64>, fs: Option<DiskFs>) -> HostResult<Self> {
        validate_output_path(&path).map_err(|e| disk_error(&path, e))?;
        Ok(Self { path, size, fs })
    }

    pub(crate) fn selection(&self) -> (&Path, Option<u64>, Option<DiskFs>) {
        let Self { path, size, fs } = self;
        (path, *size, *fs)
    }

    pub(in crate::host) fn into_selection(self) -> (PathBuf, Option<u64>, Option<DiskFs>) {
        let Self { path, size, fs } = self;
        (path, size, fs)
    }
}

pub(in crate::host) fn log_error(path: &Path, kind: &str, error: io::Error) -> HostError {
    HostError::Io(error).context(format!("Creating guest {kind} {}", path.display()))
}

impl LogCreateHostPolicy {
    fn new(path: PathBuf, kind: &str) -> HostResult<Self> {
        validate_output_path(&path).map_err(|e| log_error(&path, kind, e))?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    pub(in crate::host) fn into_path(self) -> PathBuf {
        self.0
    }
}
