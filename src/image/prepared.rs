use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};

use anyhow::{Context as _, ensure};
use rustix::fs::Timespec;

use super::archive::MAX_JSON_BYTES;
use super::launch::ImageConfig;
use super::rootfs::{
    Content, DIRECTORY, ImageNode, ImageRootfs, MAX_CONTENT_BYTES, MAX_ENTRIES, MAX_PATH, REGULAR,
    SYMLINK, TYPE_MASK, guest_path, parent_and_name,
};

// Prepared images are tied to the Kakuji build that produced them. Until a
// compatibility guarantee is explicitly adopted, change the signature with
// the layout and have users regenerate images from their original sources.
pub(super) const MAGIC: [u8; 8] = *b"KAKUJI\0\x02";

// The signature is followed by the config length and entry count, then the JSON
// config, the directory entries, and the concatenated file data. Numeric fields
// are little-endian and file ranges are relative to the start of file data.
pub(super) fn write(
    config: ImageConfig,
    rootfs: ImageRootfs,
    output: impl Write,
) -> anyhow::Result<()> {
    let ImageRootfs { mut files, entries } = rootfs;
    let config = serde_json::to_vec(&config)?;
    ensure!(
        config.len() as u64 <= MAX_JSON_BYTES,
        "Image configuration is too large"
    );
    let mut output = BufWriter::with_capacity(128 * 1024, output);
    output.write_all(&MAGIC)?;
    output.write_all(&u32::try_from(config.len())?.to_le_bytes())?;
    output.write_all(&u32::try_from(entries.len())?.to_le_bytes())?;
    output.write_all(&config)?;
    for (path, node) in entries {
        output.write_all(&node.inode.to_le_bytes())?;
        output.write_all(&node.mode.to_le_bytes())?;
        output.write_all(&node.owner.0.to_le_bytes())?;
        output.write_all(&node.owner.1.to_le_bytes())?;
        output.write_all(&node.modified.tv_sec.to_le_bytes())?;
        output.write_all(&u32::try_from(node.modified.tv_nsec)?.to_le_bytes())?;
        output.write_all(&u16::try_from(path.len())?.to_le_bytes())?;
        output.write_all(&path)?;
        match node.content {
            Content::Empty => {}
            Content::File { offset, len } => {
                output.write_all(&offset.to_le_bytes())?;
                output.write_all(&len.to_le_bytes())?;
            }
            Content::Symlink(target) => {
                output.write_all(&u16::try_from(target.len())?.to_le_bytes())?;
                output.write_all(&target)?;
            }
        }
    }
    files.rewind()?;
    io::copy(&mut files, &mut output)?;
    output.flush()?;
    Ok(())
}

pub(super) fn read(file: File, size: u64) -> anyhow::Result<(ImageConfig, ImageRootfs)> {
    // The caller consumed the signature while selecting the format.
    let mut input = BufReader::with_capacity(128 * 1024, file);
    let config_len = u32::from_le_bytes(read_array(&mut input)?) as usize;
    let count = u32::from_le_bytes(read_array(&mut input)?) as usize;
    ensure!(count <= MAX_ENTRIES, "Prepared rootfs has too many entries");
    let config = read_bytes(&mut input, config_len, MAX_JSON_BYTES as usize)?;
    let config = serde_json::from_slice(&config).context("Invalid prepared image configuration")?;
    let mut entries = BTreeMap::new();
    for _ in 0..count {
        let inode = u32::from_le_bytes(read_array(&mut input)?);
        let mode = u16::from_le_bytes(read_array(&mut input)?);
        let uid = u32::from_le_bytes(read_array(&mut input)?);
        let gid = u32::from_le_bytes(read_array(&mut input)?);
        let seconds = i64::from_le_bytes(read_array(&mut input)?);
        let nanos = u32::from_le_bytes(read_array(&mut input)?);
        ensure!(nanos < 1_000_000_000, "Invalid prepared image mtime");
        let path = read_path(&mut input)?;
        ensure!(
            path != b"init" && guest_path(&path)? == path,
            "Invalid prepared rootfs path"
        );
        let content = match mode & TYPE_MASK {
            DIRECTORY => Content::Empty,
            REGULAR => Content::File {
                offset: u64::from_le_bytes(read_array(&mut input)?),
                len: u64::from_le_bytes(read_array(&mut input)?),
            },
            SYMLINK => {
                let target = read_path(&mut input)?;
                ensure!(!target.contains(&0), "Invalid prepared symbolic link");
                Content::Symlink(target)
            }
            _ => anyhow::bail!("Unsupported prepared rootfs entry type"),
        };
        let node = ImageNode {
            inode,
            mode,
            owner: (uid, gid),
            modified: Timespec {
                tv_sec: seconds,
                tv_nsec: nanos as _,
            },
            content,
        };
        ensure!(
            entries.insert(path, node).is_none(),
            "Duplicate prepared rootfs path"
        );
    }
    let data = input.stream_position()?;
    let capacity = size
        .checked_sub(data)
        .context("Truncated prepared image metadata")?;
    ensure!(
        capacity <= MAX_CONTENT_BYTES,
        "Prepared image file data is too large"
    );
    for node in entries.values_mut() {
        if let Content::File { offset, len } = &mut node.content {
            ensure!(
                offset.checked_add(*len).is_some_and(|end| end <= capacity),
                "Prepared file range is outside the image"
            );
            *offset += data;
        }
    }
    validate_tree(&entries)?;
    Ok((
        config,
        ImageRootfs {
            files: input.into_inner(),
            entries,
        },
    ))
}

fn validate_tree(entries: &BTreeMap<Vec<u8>, ImageNode>) -> anyhow::Result<()> {
    let directory = |path: &[u8]| {
        entries
            .get(path)
            .is_some_and(|node| node.mode & TYPE_MASK == DIRECTORY)
    };
    ensure!(directory(b"."), "Missing prepared root directory");
    let mut inodes = BTreeMap::new();
    for (path, node) in entries {
        ensure!(
            directory(parent_and_name(path).0),
            "Missing prepared parent directory"
        );
        if let Some(previous) = inodes.insert(node.inode, node) {
            ensure!(
                node.mode & TYPE_MASK == REGULAR && node == previous,
                "Invalid prepared hard link"
            );
        }
    }
    Ok(())
}

fn read_array<const N: usize>(input: &mut impl Read) -> anyhow::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_bytes(input: &mut impl Read, len: usize, max: usize) -> anyhow::Result<Vec<u8>> {
    ensure!(len <= max, "Prepared image field is too large");
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_path(input: &mut impl Read) -> anyhow::Result<Vec<u8>> {
    let len = u16::from_le_bytes(read_array(input)?) as usize;
    read_bytes(input, len, MAX_PATH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_ranges_must_fit_in_the_file_data() -> anyhow::Result<()> {
        let mut files = tempfile::tempfile()?;
        files.write_all(b"file data")?;
        let entries = BTreeMap::from([
            (
                b".".to_vec(),
                ImageNode {
                    inode: 1,
                    mode: DIRECTORY | 0o755,
                    owner: (0, 0),
                    modified: Timespec::default(),
                    content: Content::Empty,
                },
            ),
            (
                b"file".to_vec(),
                ImageNode {
                    inode: 2,
                    mode: REGULAR | 0o755,
                    owner: (0, 0),
                    modified: Timespec::default(),
                    content: Content::File { offset: 0, len: 9 },
                },
            ),
        ]);
        let config = serde_json::from_str(r#"{"Cmd":["/file"]}"#)?;
        let mut image = tempfile::tempfile()?;
        write(config, ImageRootfs { files, entries }, &mut image)?;
        let size = image.stream_position()?;
        image.set_len(size - 1)?;
        let failure = match super::super::load(image, tempfile::tempfile()?, None) {
            Ok(_) => anyhow::bail!("Opened a prepared image with truncated file data"),
            Err(error) => error,
        };
        assert!(
            failure
                .chain()
                .any(|cause| cause.to_string() == "Prepared file range is outside the image")
        );
        Ok(())
    }
}
