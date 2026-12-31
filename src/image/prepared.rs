use crate::diagnostic::ensure;
use crate::image::{ImageError, ImageResult};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::ops::Range;

use super::rootfs::Timespec;
use anyhow::Context as _;

use super::archive::MAX_JSON_BYTES;
use super::launch::ImageConfig;
use super::rootfs::{
    Content, DIRECTORY, ImageNode, ImageRootfs, MAX_CONTENT_BYTES, MAX_ENTRIES, MAX_PATH,
    NameBytes, REGULAR, SYMLINK, TYPE_MASK, guest_path, parent_and_name,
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
) -> ImageResult<()> {
    let ImageRootfs {
        mut files,
        mut entries,
    } = rootfs;
    let ranges = pack_files(&mut entries)?;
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
    write_entries(&mut output, entries)?;
    for range in ranges {
        files.seek(SeekFrom::Start(range.start))?;
        let len = range.end - range.start;
        let copied = io::copy(&mut Read::by_ref(&mut files).take(len), &mut output)?;
        ensure!(copied == len, "Truncated rootfs file data");
    }
    output.flush()?;
    Ok(())
}

pub(super) fn write_entries(
    output: &mut impl Write,
    entries: BTreeMap<Vec<u8>, ImageNode>,
) -> ImageResult<()> {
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
    Ok(())
}

// The extraction spool includes earlier layers. Only copy the final tree's
// live file ranges, in spool order. Hard links refer to the same bytes.
fn pack_files(entries: &mut BTreeMap<Vec<u8>, ImageNode>) -> ImageResult<Vec<Range<u64>>> {
    let mut files = Vec::new();
    for node in entries.values_mut() {
        if let Content::File { offset, len } = &mut node.content {
            if *len == 0 {
                *offset = 0;
            } else {
                files.push((offset, *len));
            }
        }
    }
    files.sort_unstable_by_key(|(offset, _)| **offset);
    let mut ranges: Vec<Range<u64>> = Vec::new();
    let mut packed = 0;
    for (offset, len) in files {
        let start = *offset;
        let end = start
            .checked_add(len)
            .context("Rootfs size overflow")
            .map_err(ImageError::Anyhow)?;
        if let Some(last) = ranges.last_mut()
            && start <= last.end
        {
            *offset = packed - (last.end - start);
            packed += end.saturating_sub(last.end);
            last.end = last.end.max(end);
        } else {
            ranges.push(start..end);
            *offset = packed;
            packed += len;
        }
    }
    Ok(ranges)
}

pub(super) fn read(file: File, size: u64) -> ImageResult<(ImageConfig, ImageRootfs)> {
    // The caller consumed the signature while selecting the format.
    let mut input = BufReader::with_capacity(128 * 1024, file);
    let config_len = u32::from_le_bytes(read_array(&mut input)?) as usize;
    let count = u32::from_le_bytes(read_array(&mut input)?) as usize;
    let config = read_bytes(&mut input, config_len, MAX_JSON_BYTES as usize)?;
    let config = serde_json::from_slice(&config)
        .context("Invalid prepared image configuration")
        .map_err(ImageError::Anyhow)?;
    let mut entries = read_entries(&mut input, count)?;
    validate_entries(&mut entries, input.stream_position()?, size)?;
    Ok((
        config,
        ImageRootfs {
            files: input.into_inner(),
            entries,
        },
    ))
}

pub(super) fn read_entries(
    input: &mut impl Read,
    count: usize,
) -> ImageResult<BTreeMap<Vec<u8>, ImageNode>> {
    ensure!(count <= MAX_ENTRIES, "Prepared rootfs has too many entries");
    let mut entries = BTreeMap::new();
    let mut names = NameBytes::default();
    for _ in 0..count {
        let inode = u32::from_le_bytes(read_array(input)?);
        let mode = u16::from_le_bytes(read_array(input)?);
        let uid = u32::from_le_bytes(read_array(input)?);
        let gid = u32::from_le_bytes(read_array(input)?);
        let seconds = i64::from_le_bytes(read_array(input)?);
        let nanos = u32::from_le_bytes(read_array(input)?);
        ensure!(nanos < 1_000_000_000, "Invalid prepared image mtime");
        let path = read_path(input)?;
        ensure!(guest_path(&path)? == path, "Invalid prepared rootfs path");
        let content = match mode & TYPE_MASK {
            DIRECTORY => Content::Empty,
            REGULAR => Content::File {
                offset: u64::from_le_bytes(read_array(input)?),
                len: u64::from_le_bytes(read_array(input)?),
            },
            SYMLINK => {
                let target = read_path(input)?;
                ensure!(!target.contains(&0), "Invalid prepared symbolic link");
                Content::Symlink(target)
            }
            _ => crate::diagnostic::bail!("Unsupported prepared rootfs entry type"),
        };
        names.add(path.len() + content.link_bytes())?;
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
    Ok(entries)
}

pub(super) fn validate_entries(
    entries: &mut BTreeMap<Vec<u8>, ImageNode>,
    data: u64,
    size: u64,
) -> ImageResult<()> {
    let capacity = size
        .checked_sub(data)
        .context("Truncated prepared image metadata")
        .map_err(ImageError::Anyhow)?;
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
    validate_tree(entries)
}

fn validate_tree(entries: &BTreeMap<Vec<u8>, ImageNode>) -> ImageResult<()> {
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

fn read_array<const N: usize>(input: &mut impl Read) -> ImageResult<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_bytes(input: &mut impl Read, len: usize, max: usize) -> ImageResult<Vec<u8>> {
    ensure!(len <= max, "Prepared image field is too large");
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_path(input: &mut impl Read) -> ImageResult<Vec<u8>> {
    let len = u16::from_le_bytes(read_array(input)?) as usize;
    read_bytes(input, len, MAX_PATH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_preserves_explicit_and_implicit_trailer_directories() -> anyhow::Result<()> {
        // TRAILER!!! terminates the boot initramfs. The image is a separate disk.
        for explicit_parent in [false, true] {
            let mut layer = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_ustar();
            header.set_uid(0);
            header.set_gid(0);
            header.set_mode(0o755);
            if explicit_parent {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                layer.append_data(&mut header, "TRAILER!!!", io::empty())?;
            }
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(2);
            layer.append_data(&mut header, "TRAILER!!!/file", &b"ok"[..])?;
            let mut root = crate::image::rootfs::Rootfs::new(tempfile::tempfile()?);
            root.apply_layer(&layer.into_inner()?[..])?;
            let tree = root.finish()?;
            let mut image = tempfile::tempfile()?;
            write(ImageConfig::default(), tree, &mut image)?;
            let size = image.stream_position()?;
            image.seek(SeekFrom::Start(MAGIC.len() as u64))?;
            let (_, mut loaded) = read(image, size)?;
            assert_eq!(
                loaded.entries[b"TRAILER!!!".as_slice()].mode & TYPE_MASK,
                DIRECTORY
            );
            assert!(matches!(
                loaded.entries[b"TRAILER!!!/file".as_slice()].content,
                Content::File { offset: _, len: 2 }
            ));
            loaded.files.seek(SeekFrom::End(-2))?;
            assert_eq!(read_array::<2>(&mut loaded.files)?, *b"ok");
        }
        Ok(())
    }

    #[test]
    fn prepare_omits_superseded_contents_and_keeps_hard_links() -> anyhow::Result<()> {
        let mut files = tempfile::tempfile()?;
        files.write_all(b"oldABdeletedCobsolete")?;
        let node = |inode, offset, len| ImageNode {
            inode,
            mode: REGULAR | 0o644,
            owner: (0, 0),
            modified: Timespec::default(),
            content: Content::File { offset, len },
        };
        let entries = BTreeMap::from([
            (
                b".".to_vec(),
                ImageNode {
                    mode: DIRECTORY | 0o755,
                    content: Content::Empty,
                    ..node(1, 0, 0)
                },
            ),
            (b"a".to_vec(), node(2, 12, 1)),
            (b"b".to_vec(), node(3, 3, 1)),
            (b"c".to_vec(), node(4, 4, 1)),
            (b"link".to_vec(), node(2, 12, 1)),
            (b"empty".to_vec(), node(5, 21, 0)),
        ]);
        let config = serde_json::from_str(r#"{"Cmd":["/a"]}"#)?;
        let mut image = tempfile::tempfile()?;
        write(config, ImageRootfs { files, entries }, &mut image)?;
        let size = image.stream_position()?;
        image.seek(SeekFrom::Start(MAGIC.len() as u64))?;
        let (_, mut tree) = read(image, size)?;
        for (name, offset, len) in [
            ("a", 2, 1),
            ("link", 2, 1),
            ("b", 0, 1),
            ("c", 1, 1),
            ("empty", 0, 0),
        ] {
            let expected = Content::File {
                offset: size - 3 + offset,
                len,
            };
            assert!(tree.entries[name.as_bytes()].content == expected);
        }
        tree.files.seek(SeekFrom::Start(size - 3))?;
        assert_eq!(read_array::<3>(&mut tree.files)?, *b"ABC");
        Ok(())
    }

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
        let failure = match super::super::load(Some(image), tempfile::tempfile()?, None, false) {
            Ok(_) => anyhow::bail!("Opened a prepared image with truncated file data"),
            Err(error) => error,
        };
        assert!(
            anyhow::Error::new(failure)
                .chain()
                .any(|cause| cause.to_string() == "Prepared file range is outside the image")
        );
        Ok(())
    }
}
