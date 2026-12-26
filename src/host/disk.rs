//! Provide a sparse volume for the guest's OverlayFS upper and work
//! directories. Linux owns all filesystem operations after boot.
#[cfg(unix)]
use rustix::fs::{Mode, OFlags};
use std::fs::File;
use std::fs::TryLockError;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt};
#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
pub(crate) const DEFAULT_DISK: u64 = 64 << 30;
pub(crate) const DISK_RANGE: std::ops::RangeInclusive<u64> = (64 << 20)..=(1 << 40);

const BLOCK: u32 = 4096;

mod btrfs;
mod ext4;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum DiskFs {
    #[default]
    Ext4,
    Btrfs,
}

impl DiskFs {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Btrfs => "btrfs",
        }
    }
}

pub(crate) fn create(bytes: u64, fs: DiskFs) -> io::Result<File> {
    check_capacity(bytes)?;
    let file = tempfile::tempfile()?;
    format(&file, bytes, fs)?;
    Ok(file)
}

fn check_capacity(bytes: u64) -> io::Result<()> {
    if !DISK_RANGE.contains(&bytes) || !bytes.is_multiple_of(u64::from(BLOCK)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Guest disk size must be a multiple of 4 KiB between 64 MiB and 1 TiB",
        ));
    }
    Ok(())
}

fn format(file: &File, bytes: u64, fs: DiskFs) -> io::Result<()> {
    set_sparse_capacity(file, bytes)?;
    match fs {
        DiskFs::Ext4 => ext4::format(file, bytes),
        DiskFs::Btrfs => btrfs::format(file, bytes),
    }
}

fn lock_error(error: TryLockError) -> io::Error {
    match error {
        TryLockError::WouldBlock => {
            io::Error::new(io::ErrorKind::WouldBlock, "Guest disk is already in use")
        }
        TryLockError::Error(error) => error,
    }
}

// Check only enough superblock fields to identify a whole filesystem.
// Linux validates and mounts it. There is no Kakuji header, purpose tag
// or base image ID. The caller chooses which image to pair with a disk.
fn identify(file: &File, bytes: u64) -> io::Result<Option<DiskFs>> {
    match (ext4::matches(file, bytes)?, btrfs::matches(file, bytes)?) {
        (false, false) => Ok(None),
        (true, false) => Ok(Some(DiskFs::Ext4)),
        (false, true) => Ok(Some(DiskFs::Btrfs)),
        (true, true) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Guest disk has conflicting filesystem signatures",
        )),
    }
}

// Take a shared lock only on raw sources. Both locks follow the open
// file description when the launcher hands the disk to the worker.
pub(crate) fn probe(file: &File) -> io::Result<Option<DiskFs>> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || !metadata.len().is_multiple_of(512) {
        return Ok(None);
    }
    let fs = identify(file, metadata.len())?;
    if fs.is_some() {
        file.try_lock_shared().map_err(lock_error)?;
    }
    Ok(fs)
}

#[cfg(unix)]
fn exclusive(path: &Path) -> io::Result<File> {
    let flags =
        OFlags::RDWR | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY;
    let file = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    file.try_lock().map_err(lock_error)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a regular guest disk file",
        ));
    }
    Ok(file)
}

// TODO: consider tar archives and prepared images once their changes
// can be written back safely. Never initialize or resize the source.
#[cfg(unix)]
pub(crate) fn in_place(path: &Path) -> io::Result<(File, DiskFs)> {
    let file = exclusive(path)?;
    let bytes = file.metadata()?.len();
    if bytes.is_multiple_of(512)
        && let Some(fs) = identify(&file, bytes)?
    {
        return Ok((file, fs));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "--in-place requires a raw ext4 or Btrfs filesystem",
    ))
}

#[cfg(unix)]
pub(crate) fn open(
    path: &Path,
    size: Option<u64>,
    fs: Option<DiskFs>,
) -> io::Result<(File, DiskFs)> {
    let file = match exclusive(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return create_persistent(path, size.unwrap_or(DEFAULT_DISK), fs.unwrap_or_default());
        }
        Err(error) => return Err(error),
    };
    let bytes = file.metadata()?.len();
    check_capacity(bytes)?;
    if size.is_some_and(|n| n != bytes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--disk does not match the existing disk size",
        ));
    }
    let Some(found) = identify(&file, bytes)? else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Expected an ext4 or Btrfs filesystem in the existing disk file",
        ));
    };
    if fs.is_some_and(|f| f != found) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--disk-fs does not match the existing filesystem",
        ));
    }
    Ok((file, found))
}

#[cfg(unix)]
fn create_persistent(path: &Path, bytes: u64, fs: DiskFs) -> io::Result<(File, DiskFs)> {
    check_capacity(bytes)?;
    // Format a private file in the same directory, then publish it
    // without replacing any file created by a racing launcher.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let new = tempfile::Builder::new()
        .prefix(".kakuji-")
        .tempfile_in(parent)?;
    new.as_file().try_lock().map_err(lock_error)?;
    format(new.as_file(), bytes, fs)?;
    new.as_file().sync_all()?;
    let file = new.persist_noclobber(path).map_err(|e| e.error)?;
    Ok((file, fs))
}

#[cfg(unix)]
fn set_sparse_capacity(file: &File, bytes: u64) -> io::Result<()> {
    // A user's disk can reside on a filesystem that fills
    // gaps with allocated zeroes. Check a small gap on the same file before
    // setting the virtual capacity or placing any distant metadata.
    const PROBE: u64 = 8 << 20;
    file.set_len(PROBE)?;
    file.write_all_at(&[1], PROBE - 1)?;
    if file.metadata()?.blocks() * 512 >= PROBE / 2 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Guest disk requires sparse files. Choose a directory that supports them for TMPDIR or --disk-file.",
        ));
    }
    file.set_len(0)?;
    file.set_len(bytes)
}

// File extension may allocate real space on Windows. Keep the temporary
// volume small instead of assuming a sparse file is available.
#[cfg(windows)]
pub(crate) const DEFAULT_DISK: u64 = 256 << 20;

#[cfg(windows)]
fn set_sparse_capacity(file: &File, bytes: u64) -> io::Result<()> {
    file.set_len(bytes)
}

fn uuid() -> io::Result<[u8; 16]> {
    let mut uuid = [0; 16];
    getrandom::fill(&mut uuid).map_err(io::Error::other)?;
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    Ok(uuid)
}

fn put16(dst: &mut [u8], offset: usize, value: u16) {
    dst[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(dst: &mut [u8], offset: usize, value: u32) {
    dst[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(all(test, unix))]
mod test;
