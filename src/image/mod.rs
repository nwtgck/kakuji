mod error;
use crate::diagnostic::ensure;
pub(crate) use error::{ImageError, ImageResult};
mod archive;
#[cfg(unix)]
pub(crate) mod build;
pub(crate) mod compression;
mod headers;
mod sha256;

pub(crate) mod disk;
mod launch;
mod offset;
mod path;
#[cfg(unix)]
mod pipeline;
mod prepared;
#[cfg(unix)]
pub(crate) mod registry;
mod rootfs;
#[cfg(unix)]
pub(crate) use archive::inflate;
#[cfg(unix)]
pub(crate) use archive::transfer::build::BuildImage;
#[cfg(unix)]
pub(crate) use pipeline::{Stream, can_overlap, stream_image, stream_with_ahead};

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read as _, Seek as _, Write};

use anyhow::Context as _;

use archive::Image;

pub(crate) use launch::Launch;
use rootfs::{Content, ImageNode, ImageRootfs};

#[cfg(unix)]
fn regular_file_size(file: &File) -> ImageResult<u64> {
    let metadata = rustix::fs::fstat(file)?;
    ensure!(
        rustix::fs::FileType::from_raw_mode(metadata.st_mode) == rustix::fs::FileType::RegularFile,
        "Expected a regular local image file"
    );
    Ok(u64::try_from(metadata.st_size)?)
}

#[cfg(windows)]
fn regular_file_size(file: &File) -> ImageResult<u64> {
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "Expected a regular local image file");
    Ok(metadata.len())
}

fn has_prepared_signature(file: &mut File) -> ImageResult<bool> {
    let mut prefix = [0; prepared::MAGIC.len()];
    file.rewind()?;
    file.read_exact(&mut prefix)
        .context("Reading image signature")
        .map_err(ImageError::Anyhow)?;
    if !prefix.starts_with(&prepared::MAGIC[..7]) {
        return Ok(false);
    }
    ensure!(
        prefix == prepared::MAGIC,
        "Unsupported Kakuji image format. Prepare or pull the image again with this version of Kakuji."
    );
    Ok(true)
}

pub(crate) fn raw_launch(command: Option<Vec<OsString>>, idle: bool) -> ImageResult<Launch> {
    let command = command.or_else(|| Some(vec!["/bin/sh".into()]));
    launch::ImageConfig::default().launch(command, idle)
}

pub(crate) fn load(
    file: Option<File>,
    spool: File,
    command: Option<Vec<OsString>>,
    idle: bool,
) -> ImageResult<(Launch, ImageRootfs)> {
    let Some(mut file) = file else {
        ensure!(idle, "A guest command requires an image");
        return Ok((
            launch::ImageConfig::default().launch(None, true)?,
            rootfs::Rootfs::empty_guest(spool)?,
        ));
    };
    let size = regular_file_size(&file)?;
    let (config, rootfs) = if has_prepared_signature(&mut file)? {
        prepared::read(file, size)
            .context("Reading the prepared Kakuji image")
            .map_err(ImageError::Anyhow)?
    } else {
        Image::open(file)?
            .extract(spool)
            .context("Reading the Docker image")
            .map_err(ImageError::Anyhow)?
    };
    Ok((config.launch(command, idle)?, rootfs))
}

#[cfg(windows)]
pub(crate) fn copy_archive(input: impl io::Read, output: &mut File) -> ImageResult<()> {
    let limit = archive::MAX_ARCHIVE_BYTES;
    let count = io::copy(&mut input.take(limit + 1), output)?;
    ensure!(count <= limit, "Expected an image tar of at most 8 GiB");
    Ok(())
}

pub(crate) fn prepare(file: File, spool: File, output: impl Write) -> ImageResult<()> {
    let (config, rootfs) = Image::open(file)?.extract(spool)?;
    prepared::write(config, rootfs, output)
}

#[cfg(unix)]
pub(crate) fn copy_prepared(mut file: File, mut output: impl Write) -> ImageResult<()> {
    let size = regular_file_size(&file)?;
    ensure!(
        has_prepared_signature(&mut file)?,
        "Expected a stored Kakuji image"
    );
    // Validate the metadata and file ranges in the worker before emitting any bytes.
    let (_, rootfs) = prepared::read(file, size)?;
    let mut file = rootfs.files;
    file.rewind()?;
    let copied = io::copy(&mut file.take(size), &mut output)?;
    ensure!(copied == size, "Stored image was truncated while copying");
    output.flush()?;
    Ok(())
}
