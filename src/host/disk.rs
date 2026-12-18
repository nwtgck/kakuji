//! Format a disposable, sparse volume for the guest's OverlayFS upper
//! and work directories. Linux owns all filesystem operations after boot.
use std::fs::File;
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};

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

pub(crate) fn create(bytes: u64, fs: DiskFs) -> io::Result<File> {
    if !DISK_RANGE.contains(&bytes) || !bytes.is_multiple_of(u64::from(BLOCK)) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let file = tempfile::tempfile()?;
    set_sparse_capacity(&file, bytes)?;
    match fs {
        DiskFs::Ext4 => ext4::format(&file, bytes)?,
        DiskFs::Btrfs => btrfs::format(&file, bytes)?,
    }
    Ok(file)
}

fn set_sparse_capacity(file: &File, bytes: u64) -> io::Result<()> {
    // A user's temporary directory can reside on a filesystem that fills
    // gaps with allocated zeroes. Check a small gap on the same file before
    // setting the virtual capacity or placing any distant metadata.
    const PROBE: u64 = 8 << 20;
    file.set_len(PROBE)?;
    file.write_all_at(&[1], PROBE - 1)?;
    if file.metadata()?.blocks() * 512 >= PROBE / 2 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Guest disk requires sparse files. Set TMPDIR to a directory on a filesystem that supports them.",
        ));
    }
    file.set_len(0)?;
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

#[cfg(test)]
mod test;
