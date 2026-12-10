mod archive;
mod data;
mod launch;
mod prepared;
pub(crate) mod registry;
mod rootfs;

use std::ffi::OsString;
use std::fs::File;
use std::io::{Read as _, Seek as _, Write};

use anyhow::{Context as _, ensure};

use archive::Image;
pub(crate) use archive::MAX_ARCHIVE_BYTES;
pub(crate) use data::{Device, FileData};
pub(crate) use launch::Launch;
pub(crate) use rootfs::{Content, ImageNode, ImageRootfs};

fn regular_file_size(file: &File) -> anyhow::Result<u64> {
    let metadata = rustix::fs::fstat(file)?;
    ensure!(
        rustix::fs::FileType::from_raw_mode(metadata.st_mode) == rustix::fs::FileType::RegularFile,
        "Expected a regular local image file"
    );
    Ok(u64::try_from(metadata.st_size)?)
}

pub(crate) fn load(
    mut file: File,
    spool: File,
    command: Option<Vec<OsString>>,
) -> anyhow::Result<(Launch, ImageRootfs)> {
    let size = regular_file_size(&file)?;
    let mut prefix = [0; prepared::MAGIC.len()];
    file.rewind()?;
    file.read_exact(&mut prefix)
        .context("Reading image signature")?;
    let (config, rootfs) = if prefix.starts_with(&prepared::MAGIC[..7]) {
        ensure!(prefix == prepared::MAGIC, "Unsupported Kakuji image format");
        prepared::read(file, size).context("Reading the prepared Kakuji image")?
    } else {
        Image::open(file)?
            .extract(spool)
            .context("Reading the Docker image")?
    };
    Ok((config.launch(command)?, rootfs))
}

pub(crate) fn prepare(file: File, spool: File, output: impl Write) -> anyhow::Result<()> {
    let (config, rootfs) = Image::open(file)?.extract(spool)?;
    prepared::write(config, rootfs, output)
}
