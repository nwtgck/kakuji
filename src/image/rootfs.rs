use super::offset::{ImageDataOffset, ImageFileOffset};
use super::path::ImageEntryPath;
use crate::diagnostic::ensure;
use crate::image::{ImageError, ImageResult};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufRead as _, BufReader, BufWriter, Read, Seek as _, SeekFrom};
use std::ops::Bound::{Included, Unbounded};

use anyhow::Context as _;
use flate2::bufread::MultiGzDecoder;
#[cfg(unix)]
pub(super) use rustix::fs::Timespec;
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

pub(super) const REGULAR: u16 = 0o100000;
pub(super) const DIRECTORY: u16 = 0o040000;
pub(super) const SYMLINK: u16 = 0o120000;
pub(super) const TYPE_MASK: u16 = 0o170000;
pub(super) const MAX_PATH: usize = 4096;
pub(super) const MAX_ENTRIES: usize = 250_000;
// Path and link bytes live in RAM, unlike regular file contents. Bound the
// temporary layer map and the merged tree separately, including implicit dirs.
const MAX_NAME_BYTES: usize = 128 << 20;

#[derive(Default)]
pub(super) struct NameBytes(usize);

impl NameBytes {
    pub(super) fn add(&mut self, count: usize) -> ImageResult<()> {
        ensure!(
            count <= MAX_NAME_BYTES - self.0,
            "Image paths and links exceed 128 MiB"
        );
        self.0 += count;
        Ok(())
    }
}

// Keep speculative storage within the existing content limit.
pub(super) const AHEAD_BYTES: u64 = 160 << 20;
const MAX_STAGED_PADDING: u64 = 8 << 20;
const MAX_LAYER_BYTES: u64 = 8 << 30;
pub(super) const MAX_CONTENT_BYTES: u64 = 2 * MAX_LAYER_BYTES;
const IO_BUFFER_SIZE: usize = 128 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Content {
    Empty,
    File { offset: ImageDataOffset, len: u64 },
    Symlink(Vec<u8>),
}

impl Content {
    pub(super) fn link_bytes(&self) -> usize {
        match self {
            Self::Symlink(target) => target.len(),
            Self::File { .. } | Self::Empty => 0,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct ImageNode {
    pub(super) inode: u32,
    pub(super) mode: u16,
    pub(super) owner: (u32, u32),
    pub(super) modified: Timespec,
    pub(super) content: Content,
}

pub(super) type ImageEntries = BTreeMap<ImageEntryPath, ImageNode>;

pub(crate) struct ImageRootfs {
    pub(super) files: File,
    // Spools start at zero. A prepared image has a metadata prefix. Keep
    // this origin once per image so entries never change coordinate systems.
    pub(super) data_start: ImageFileOffset,
    pub(super) entries: ImageEntries,
}

enum Update {
    Node(ImageNode),
    Link(ImageEntryPath),
}

pub(super) struct Rootfs {
    names: NameBytes,
    entries: ImageEntries,
    spool: BufWriter<File>,
    written: u64,
    retry_unstaged: bool,
    next_inode: u32,
}

impl Rootfs {
    pub(super) fn new(spool: File) -> Self {
        Self {
            names: NameBytes::default(),
            entries: BTreeMap::new(),
            spool: BufWriter::with_capacity(IO_BUFFER_SIZE, spool),
            written: 0,
            retry_unstaged: false,
            next_inode: 1,
        }
    }

    pub(super) fn empty_guest(spool: File) -> ImageResult<ImageRootfs> {
        // Use the same read-only base and private writable disk as an image.
        let mut base = Self::new(spool);
        for (path, permissions) in [("tmp", 0o1777), ("root", 0o700), ("etc", 0o755)] {
            let inode = base.inode()?;
            base.names.add(path.len())?;
            base.entries.insert(
                ImageEntryPath::from_tar(path.as_bytes())?,
                ImageNode {
                    inode,
                    mode: DIRECTORY | permissions,
                    owner: (0, 0),
                    modified: Timespec::default(),
                    content: Content::Empty,
                },
            );
        }
        base.finish()
    }

    pub(super) fn apply_layer(&mut self, source: impl Read) -> ImageResult<()> {
        let mut input = BufReader::with_capacity(IO_BUFFER_SIZE, source);
        if input.fill_buf()?.starts_with(&[0x1f, 0x8b]) {
            self.apply_tar(MultiGzDecoder::new(input), None)
        } else {
            self.apply_tar(input, None)
        }
    }

    pub(super) fn needs_retry(&self) -> bool {
        self.retry_unstaged
    }

    pub(super) fn reserve_prefix(&mut self, bytes: u64) -> ImageResult<()> {
        ensure!(bytes <= AHEAD_BYTES, "Invalid staged layer reservation");
        self.spool.seek(SeekFrom::Start(bytes))?;
        self.written = bytes;
        Ok(())
    }

    pub(super) fn restart(self) -> ImageResult<Self> {
        // The inflater must have finished before discarding this layout.
        // Do not flush buffers from the abandoned attempt over the retry.
        let (mut file, _) = self.spool.into_parts();
        file.rewind()?;
        Ok(Self::new(file))
    }

    pub(super) fn apply_tar(&mut self, source: impl Read, staged: Option<u64>) -> ImageResult<()> {
        let headers = super::headers::Headers::default();
        let mut archive = tar::Archive::new(headers.reader(source.take(MAX_LAYER_BYTES + 1)));
        let mut updates = BTreeMap::new();
        let mut names = NameBytes::default();
        let mut payload = 0_u64;
        for (index, entry) in headers.entries(archive.entries()?).enumerate() {
            ensure!(index < MAX_ENTRIES, "Layer has too many entries");
            let mut entry = entry?;
            let path = ImageEntryPath::from_tar(&entry.path_bytes())?;
            let (parent, name) = path.parent_and_name();
            if name == b".wh..wh..opq" {
                self.remove_tree(parent, true);
                continue;
            }
            if let Some(removed) = name.strip_prefix(b".wh.") {
                ensure!(
                    !matches!(removed, b"" | b"." | b".."),
                    "Invalid layer whiteout"
                );
                let removed = joined(parent, removed);
                self.remove_tree(&removed, false);
                continue;
            }
            names.add(path.as_bytes().len())?;
            let header = entry.header();
            let kind = header.entry_type();
            if kind.is_hard_link() {
                let target = entry
                    .link_name_bytes()
                    .context("Hard link has no target")
                    .map_err(ImageError::Anyhow)?;
                names.add(target.len())?;
                updates.insert(path, Update::Link(ImageEntryPath::from_tar(&target)?));
                continue;
            }
            let mode = (header.mode()? & 0o7777) as u16;
            let owner = (header.uid()?.try_into()?, header.gid()?.try_into()?);
            let (kind, content) = if kind.is_dir() {
                (DIRECTORY, Content::Empty)
            } else if kind.is_symlink() {
                let target = entry
                    .link_name_bytes()
                    .context("Symbolic link has no target")
                    .map_err(ImageError::Anyhow)?;
                ensure!(
                    target.len() <= MAX_PATH && !target.contains(&0),
                    "Invalid symbolic link"
                );
                names.add(target.len())?;
                (SYMLINK, Content::Symlink(target.into_owned()))
            } else if kind.is_file() {
                let len = entry.size();
                let content = if let Some(bytes) = staged {
                    let offset = ImageDataOffset::from_raw(entry.raw_file_position());
                    ensure!(
                        offset.checked_end(len).is_some_and(|n| n.as_raw() <= bytes),
                        "Truncated layer file"
                    );
                    // Only regular, contiguous tar entries reach this branch.
                    payload = payload
                        .checked_add(len)
                        .context("Layer size overflow")
                        .map_err(ImageError::Anyhow)?;
                    // Consume the body here so advancing to the next header
                    // never charges the previous file against its budget.
                    io::copy(&mut entry, &mut io::sink())?;
                    Content::File { offset, len }
                } else {
                    self.spool_file(&mut entry, len)?
                };
                (REGULAR, content)
            } else {
                crate::diagnostic::bail!(
                    "Unsupported tar entry type at {}",
                    String::from_utf8_lossy(path.as_bytes())
                );
            };
            updates.insert(
                path,
                Update::Node(ImageNode {
                    inode: self.inode()?,
                    mode: kind | mode,
                    owner,
                    modified: modification_time(&mut entry)?,
                    content,
                }),
            );
        }
        let mut source = archive.into_inner().source;
        io::copy(&mut source, &mut io::sink())?;
        ensure!(source.limit() > 0, "Inflated layer exceeds its size limit");

        // Don't keep a layer of mostly headers, ignored bodies or trailing
        // padding alive for the lifetime of the guest.
        if staged.is_some_and(|n| n.saturating_sub(payload) > MAX_STAGED_PADDING) {
            self.retry_unstaged = true;
        }
        let mut links = Vec::new();
        for (path, update) in &updates {
            if let Update::Link(target) = update {
                links.push((
                    path.clone(),
                    resolve_hard_link(&updates, &self.entries, target)?.clone(),
                ));
            }
        }
        for (path, node) in links {
            updates.insert(path, Update::Node(node));
        }
        for (path, update) in updates {
            let Update::Node(node) = update else {
                crate::diagnostic::bail!("Unresolved layer hard link");
            };
            if node.mode & TYPE_MASK != DIRECTORY {
                self.remove_tree(path.as_bytes(), true);
            }
            let name_bytes = path.as_bytes().len();
            let link_bytes = node.content.link_bytes();
            if let Some(old) = self.entries.insert(path, node) {
                self.names.0 -= old.content.link_bytes();
            } else {
                self.names.add(name_bytes)?;
            }
            self.names.add(link_bytes)?;
            ensure!(
                self.entries.len() <= MAX_ENTRIES,
                "Rootfs has too many entries"
            );
        }
        Ok(())
    }

    fn remove_entry(&mut self, key: &[u8]) {
        if let Some(node) = self.entries.remove(key) {
            self.names.0 -= key.len() + node.content.link_bytes();
        }
    }

    fn remove_tree(&mut self, path: &[u8], children_only: bool) {
        let prefix = if path == b"." {
            Vec::new()
        } else {
            [path, b"/"].concat()
        };
        let mut descendants = Vec::new();
        for (key, _) in self
            .entries
            .range::<[u8], _>((Included(prefix.as_slice()), Unbounded))
        {
            if !key.as_bytes().starts_with(&prefix) {
                break;
            }
            if key.as_bytes() != path {
                descendants.push(key.clone());
            }
        }
        for key in descendants {
            self.remove_entry(key.as_bytes());
        }
        if !children_only {
            self.remove_entry(path);
        }
    }

    fn spool_file(&mut self, input: impl Read, len: u64) -> ImageResult<Content> {
        let offset = self.written;
        let end = offset
            .checked_add(len)
            .context("Rootfs size overflow")
            .map_err(ImageError::Anyhow)?;
        if end > MAX_CONTENT_BYTES {
            self.retry_unstaged = true;
            crate::diagnostic::bail!("Rootfs file data exceeds its size limit");
        }
        ensure!(
            io::copy(&mut input.take(len), &mut self.spool)? == len,
            "Truncated layer file"
        );
        self.written = end;
        Ok(Content::File {
            offset: ImageDataOffset::from_raw(offset),
            len,
        })
    }

    fn inode(&mut self) -> ImageResult<u32> {
        let inode = self.next_inode;
        self.next_inode = inode
            .checked_add(1)
            .context("Too many guest inodes")
            .map_err(ImageError::Anyhow)?;
        Ok(inode)
    }

    pub(super) fn finish(mut self) -> ImageResult<ImageRootfs> {
        let mut missing = BTreeSet::new();
        if let Some(root) = self.entries.get(b".".as_slice()) {
            ensure!(
                root.mode & TYPE_MASK == DIRECTORY,
                "Expected a root directory"
            );
        } else {
            ensure!(
                self.entries.len() < MAX_ENTRIES,
                "Rootfs has too many entries"
            );
            self.names.add(1)?;
            missing.insert(ImageEntryPath::root());
        }
        for path in self.entries.keys() {
            for parent in path.non_root_parents() {
                if let Some(node) = self.entries.get(parent.as_bytes()) {
                    ensure!(
                        node.mode & TYPE_MASK == DIRECTORY,
                        "Rootfs entry has a parent that is not a directory"
                    );
                } else if missing.insert(parent.to_entry()) {
                    self.names.add(parent.as_bytes().len())?;
                    ensure!(
                        self.entries.len() + missing.len() <= MAX_ENTRIES,
                        "Rootfs has too many entries"
                    );
                }
            }
        }

        for path in missing {
            let inode = self.inode()?;
            self.entries.insert(
                path,
                ImageNode {
                    inode,
                    mode: DIRECTORY | 0o755,
                    owner: (0, 0),
                    modified: Timespec::default(),
                    content: Content::Empty,
                },
            );
        }
        Ok(ImageRootfs {
            data_start: ImageFileOffset::START,
            files: self
                .spool
                .into_inner()
                .map_err(std::io::IntoInnerError::into_error)?,
            entries: self.entries,
        })
    }
}

fn modification_time(entry: &mut tar::Entry<'_, impl Read>) -> ImageResult<Timespec> {
    if let Some(extensions) = entry.pax_extensions()? {
        let mut modified = None;
        for extension in extensions {
            let extension = extension?;
            if extension.key_bytes() == b"mtime" {
                modified = Some(
                    pax_time(extension.value()?)
                        .context("Invalid PAX mtime")
                        .map_err(ImageError::Anyhow)?,
                );
            }
        }
        if let Some(modified) = modified {
            return Ok(modified);
        }
    }
    let header = entry.header();
    if header
        .as_old()
        .mtime
        .iter()
        .all(|&byte| matches!(byte, 0 | b' '))
    {
        return Ok(Timespec::default());
    }
    Ok(Timespec {
        // tar exposes GNU binary timestamps as unsigned bits, even before 1970.
        tv_sec: header.mtime()? as i64,
        tv_nsec: 0,
    })
}

fn pax_time(value: &str) -> ImageResult<Timespec> {
    // PAX uses decimal seconds. Floating point would lose low nanosecond bits.
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    let mut tv_sec = whole.parse::<i64>()?;
    ensure!(
        fraction.bytes().all(|byte| byte.is_ascii_digit()),
        "Invalid fraction"
    );
    let mut tv_nsec = 0;
    for digit in fraction.bytes().chain(std::iter::repeat(b'0')).take(9) {
        tv_nsec = tv_nsec * 10 + i64::from(digit - b'0');
    }
    if whole.starts_with('-') && tv_nsec != 0 {
        tv_sec = tv_sec
            .checked_sub(1)
            .context("Timestamp out of range")
            .map_err(ImageError::Anyhow)?;
        tv_nsec = 1_000_000_000 - tv_nsec;
    }
    Ok(Timespec { tv_sec, tv_nsec })
}

#[test]
fn pax_times_are_normalized_to_linux_timespecs() -> anyhow::Result<()> {
    for (value, tv_sec, tv_nsec) in [
        ("123", 123, 0),
        ("-0.1", -1, 900_000_000),
        ("-107.000000001", -108, 999_999_999),
        ("1700000000.98765432199", 1_700_000_000, 987_654_321),
    ] {
        assert_eq!(pax_time(value)?, Timespec { tv_sec, tv_nsec });
    }
    for invalid in ["", "1.123456789x", "-9223372036854775808.1"] {
        assert!(pax_time(invalid).is_err());
    }
    Ok(())
}

fn resolve_hard_link<'a>(
    updates: &'a BTreeMap<ImageEntryPath, Update>,
    entries: &'a ImageEntries,
    mut target: &'a ImageEntryPath,
) -> ImageResult<&'a ImageNode> {
    let mut seen = BTreeSet::new();
    let node = loop {
        match updates.get(target) {
            Some(Update::Node(node)) => break node,
            Some(Update::Link(next)) => {
                ensure!(seen.insert(target), "Layer hard link cycle");
                target = next;
            }
            None => {
                break entries
                    .get(target)
                    .context("Missing hard link target")
                    .map_err(ImageError::Anyhow)?;
            }
        }
    };
    ensure!(
        node.mode & TYPE_MASK == REGULAR,
        "Expected a regular file hard link target"
    );
    Ok(node)
}

fn joined(parent: &[u8], name: &[u8]) -> Vec<u8> {
    if parent == b"." {
        name.to_vec()
    } else {
        [parent, b"/", name].concat()
    }
}

#[cfg(test)]
mod staging_tests {
    use super::*;

    #[test]
    fn hard_links_use_entry_names_and_symlinks_preserve_their_targets() -> anyhow::Result<()> {
        let mut root = Rootfs::new(tempfile::tempfile()?);
        let mut layer = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mode(0o644);
        header.set_size(2);
        layer.append_data(&mut header, "a/b/c", &b"ok"[..])?;
        header.set_size(0);
        header.set_entry_type(tar::EntryType::Link);
        layer.append_link(&mut header, "alias", "./a//b/c")?;
        header.set_entry_type(tar::EntryType::Symlink);
        layer.append_link(&mut header, "a/bc", "../alias")?;
        root.apply_layer(&layer.into_inner()?[..])?;
        assert_eq!(
            root.entries[b"alias".as_slice()].inode,
            root.entries[b"a/b/c".as_slice()].inode
        );
        root.remove_tree(b"a/b", false);
        let tree = root.finish()?;
        assert!(!tree.entries.contains_key(b"a/b/c".as_slice()));
        assert!(tree.entries.contains_key(b"a".as_slice()));
        assert!(tree.entries.contains_key(b"alias".as_slice()));
        assert!(matches!(&tree.entries[b"a/bc".as_slice()].content,
            Content::Symlink(target) if target == b"../alias"));
        Ok(())
    }

    #[test]
    fn an_implicit_root_counts_toward_the_entry_limit() -> anyhow::Result<()> {
        let mut root = Rootfs::new(tempfile::tempfile()?);
        // There are no other missing parents to trigger the limit check.
        for i in 0..MAX_ENTRIES {
            let name = i.to_string().into_bytes();
            root.names.add(name.len())?;
            let node = ImageNode {
                inode: root.inode()?,
                mode: REGULAR | 0o644,
                owner: (0, 0),
                modified: Timespec::default(),
                content: Content::File {
                    offset: ImageDataOffset::from_raw(0),
                    len: 0,
                },
            };
            root.entries
                .insert(ImageEntryPath::from_prepared(name)?, node);
        }
        let Err(error) = root.finish() else {
            panic!("Published a rootfs with one extra entry");
        };
        assert!(error.to_string().contains("too many entries"));
        Ok(())
    }

    #[test]
    fn names_include_link_targets_and_merged_layers_release_replaced_entries() -> anyhow::Result<()>
    {
        let mut root = Rootfs::new(tempfile::tempfile()?);
        root.names.add(MAX_NAME_BYTES - 6)?;
        let mut layer = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        header.set_uid(0);
        header.set_gid(0);
        layer.append_link(&mut header, "abc", "def")?;
        let bytes = layer.into_inner()?;
        root.apply_layer(&bytes[..])?;
        root.apply_layer(&bytes[..])?;
        assert_eq!(root.names.0, MAX_NAME_BYTES);
        assert!(root.names.add(1).is_err());
        root.remove_tree(b"abc", false);
        assert_eq!(root.names.0, MAX_NAME_BYTES - 6);
        root.names.add(6)?;
        assert!(root.finish().is_err()); // No room for the implicit root path.
        Ok(())
    }

    #[test]
    fn layer_and_spool_offsets_can_cross_the_old_limits() -> anyhow::Result<()> {
        let mut root = Rootfs::new(tempfile::tempfile()?);
        root.apply_tar(io::repeat(0).take((1 << 30) + 1), None)?;
        root.written = (1 << 32) + 1;
        root.spool.seek(SeekFrom::Start(root.written))?;
        let item = root.spool_file(&b"ok"[..], 2)?;
        assert!(
            matches!(item, Content::File { offset, len: 2 } if offset.as_raw() == (1 << 32) + 1)
        );
        let files = root.finish()?.files;
        assert_eq!(files.metadata()?.len(), (1 << 32) + 3);
        Ok(())
    }

    #[test]
    fn retry_discards_pending_bytes_and_keeps_the_full_content_budget() -> anyhow::Result<()> {
        let mut root = Rootfs::new(tempfile::tempfile()?);
        root.reserve_prefix(32)?;
        root.spool_file(&b"old"[..], 3)?;
        assert!(root.spool_file(io::empty(), MAX_CONTENT_BYTES).is_err());
        assert!(root.needs_retry());
        let mut root = root.restart()?;
        assert!(!root.needs_retry());
        root.spool_file(&b"new"[..], 3)?;
        let mut file = root.finish()?.files;
        assert_eq!(file.stream_position()?, 3);
        assert_eq!(file.metadata()?.len(), 3);
        file.rewind()?;
        let mut value = [0; 3];
        file.read_exact(&mut value)?;
        assert_eq!(&value, b"new");
        Ok(())
    }
}
