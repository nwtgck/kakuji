use super::disk::{self, DiskFs};
use std::fs::File;

pub(crate) enum ImageSource {
    Local {
        file: Option<File>,
        idle: bool,
    },
    #[cfg(unix)]
    Streaming(File),
}

// Only block filesystems can appear in raw images or persistent disks.
// A tmpfs upper is mounted by Linux entirely in guest RAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpperFs {
    Disk(DiskFs),
    Tmpfs,
}

impl UpperFs {
    pub(crate) fn temporary(self, size: Option<u64>) -> std::io::Result<Option<File>> {
        match self {
            Self::Disk(fs) => disk::create(size.unwrap_or(disk::DEFAULT_DISK), fs).map(Some),
            Self::Tmpfs => Ok(None),
        }
    }
}

pub(crate) struct Disks {
    pub(crate) raw: Option<DiskFs>,
    pub(crate) upper: UpperFs,
    pub(crate) tmpfs_size: Option<u64>,
    pub(crate) mode: DiskMode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum DiskMode {
    Temporary,
    Persistent,
    Build,
    InPlace,
}
