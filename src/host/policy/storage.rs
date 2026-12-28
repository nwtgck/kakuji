//! Host storage selected before a Unix guest starts. The preview borrows
//! these paths. Execution consumes the same selection and pins the parents
//! of every file it may create.
use super::FileReadHostPolicy;
use crate::host::disk::DiskFs;
use crate::host::volume::UpperFs;
use std::path::PathBuf;

mod targets;
pub(in crate::host) use targets::{disk_error, log_error, output_pairs};

/// The local source is read-only unless selected for direct raw disk updates.
pub(crate) enum LocalImageHostPolicy {
    Read(FileReadHostPolicy),
    UpdateRaw(RawImageUpdateHostPolicy),
}

/// Open this existing filesystem exclusively. Never create or format it.
pub(crate) struct RawImageUpdateHostPolicy(PathBuf);

pub(crate) struct StorageHostPolicy {
    pub(crate) disk: DiskHostPolicy,
    pub(crate) events: Option<EventLogHostPolicy>,
    pub(crate) profile: Option<LogCreateHostPolicy>,
}

pub(crate) enum DiskHostPolicy {
    /// An anonymous sparse file, or guest memory for tmpfs.
    Temporary {
        size: Option<u64>,
        fs: UpperFs,
    },
    Persistent(PersistentDiskHostPolicy),
    /// Update the selected local raw image itself. No second disk is opened.
    InPlace,
}

/// Update an existing changes disk, or create it exclusively with this
/// capacity and filesystem. An existing file is never reformatted.
pub(crate) struct PersistentDiskHostPolicy {
    path: PathBuf,
    size: Option<u64>,
    fs: Option<DiskFs>,
}

/// Create a private, append-only output. Never write an existing file.
pub(crate) struct LogCreateHostPolicy(PathBuf);

pub(crate) enum EventLogHostPolicy {
    /// Duplicate the existing stderr stream without reopening a path.
    Stderr,
    /// Create a new log exclusively and append events.
    File(LogCreateHostPolicy),
}
