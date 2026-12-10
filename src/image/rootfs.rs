use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufRead as _, BufReader, BufWriter, Read, Seek, Write};

use anyhow::{Context as _, ensure};
use flate2::{Compression, bufread::MultiGzDecoder, write::GzEncoder};

const REGULAR: u32 = 0o100000;
const DIRECTORY: u32 = 0o040000;
const SYMLINK: u32 = 0o120000;
const TYPE_MASK: u32 = 0o170000;
const MAX_PATH: usize = 4096;
const MAX_ENTRIES: usize = 100_000;
const MAX_CONTENT_BYTES: u64 = 512 * 1024 * 1024;
const IO_BUFFER_SIZE: usize = 128 * 1024;

struct SpoolReader {
    input: BufReader<File>,
    offset: u64,
}

impl SpoolReader {
    fn copy_at(&mut self, offset: u64, len: u64, output: &mut impl Write) -> anyhow::Result<()> {
        let distance = i64::try_from(offset)? - i64::try_from(self.offset)?;
        self.input.seek_relative(distance)?;
        ensure!(
            io::copy(&mut self.input.by_ref().take(len), output)? == len,
            "Truncated rootfs spool"
        );
        self.offset = offset + len;
        Ok(())
    }
}

#[derive(Clone)]
enum Content {
    Empty,
    Spool { offset: u64, len: u64 },
    Inline(Vec<u8>),
}

impl Content {
    fn len(&self) -> u64 {
        match self {
            Self::Empty => 0,
            Self::Spool { len, .. } => *len,
            Self::Inline(bytes) => bytes.len() as u64,
        }
    }

    fn write(&self, mut output: impl Write, spool: &mut SpoolReader) -> anyhow::Result<()> {
        match self {
            Self::Empty => {}
            Self::Inline(bytes) => output.write_all(bytes)?,
            Self::Spool { offset, len } => spool.copy_at(*offset, *len, &mut output)?,
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Node {
    inode: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u32,
    content: Content,
}

enum Update {
    Node(Node),
    Link(Vec<u8>),
}

pub(super) struct Rootfs {
    entries: BTreeMap<Vec<u8>, Node>,
    spool: BufWriter<File>,
    written: u64,
    next_inode: u32,
}

impl Rootfs {
    pub(super) fn new(spool: File) -> Self {
        Self {
            entries: BTreeMap::new(),
            spool: BufWriter::with_capacity(IO_BUFFER_SIZE, spool),
            written: 0,
            next_inode: 1,
        }
    }

    pub(super) fn apply_layer(&mut self, source: impl Read) -> anyhow::Result<()> {
        let mut input = BufReader::with_capacity(IO_BUFFER_SIZE, source);
        if input.fill_buf()?.starts_with(&[0x1f, 0x8b]) {
            self.apply_tar(MultiGzDecoder::new(input))
        } else {
            self.apply_tar(input)
        }
    }

    fn apply_tar(&mut self, source: impl Read) -> anyhow::Result<()> {
        let mut archive = tar::Archive::new(source.take(MAX_CONTENT_BYTES + 1));
        let mut updates = BTreeMap::new();
        for (index, entry) in archive.entries()?.enumerate() {
            ensure!(index < MAX_ENTRIES, "Layer has too many entries");
            let mut entry = entry?;
            let path = guest_path(&entry.path_bytes())?;
            let (parent, name) = parent_and_name(&path);
            if name == b".wh..wh..opq" {
                remove_tree(&mut self.entries, parent, true);
                continue;
            }
            if let Some(removed) = name.strip_prefix(b".wh.") {
                ensure!(
                    !matches!(removed, b"" | b"." | b".."),
                    "Invalid layer whiteout"
                );
                let removed = joined(parent, removed);
                remove_tree(&mut self.entries, &removed, false);
                continue;
            }
            let header = entry.header();
            let kind = header.entry_type();
            if kind.is_hard_link() {
                let target = entry.link_name_bytes().context("Hard link has no target")?;
                updates.insert(path, Update::Link(guest_path(&target)?));
                continue;
            }
            let (mode, uid, gid, mtime) = (
                header.mode()?,
                header.uid()?,
                header.gid()?,
                header.mtime()?,
            );
            let (kind, content) = if kind.is_dir() {
                (DIRECTORY, Content::Empty)
            } else if kind.is_symlink() {
                let target = entry
                    .link_name_bytes()
                    .context("Symbolic link has no target")?;
                ensure!(
                    target.len() <= MAX_PATH && !target.contains(&0),
                    "Invalid symbolic link"
                );
                (SYMLINK, Content::Inline(target.into_owned()))
            } else if kind.is_file() {
                let len = entry.size();
                let content = self.spool_file(&mut entry, len)?;
                (REGULAR, content)
            } else {
                anyhow::bail!(
                    "Unsupported tar entry type at {}",
                    String::from_utf8_lossy(&path)
                );
            };
            updates.insert(
                path,
                Update::Node(Node {
                    inode: self.inode()?,
                    mode: kind | (mode & 0o7777),
                    uid: uid.try_into()?,
                    gid: gid.try_into()?,
                    mtime: mtime.try_into()?,
                    content,
                }),
            );
        }
        let mut source = archive.into_inner();
        io::copy(&mut source, &mut io::sink())?;
        ensure!(source.limit() > 0, "Inflated layer exceeds its size limit");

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
                anyhow::bail!("Unresolved layer hard link");
            };
            if node.mode & TYPE_MASK != DIRECTORY {
                remove_tree(&mut self.entries, &path, true);
            }
            self.entries.insert(path, node);
            ensure!(
                self.entries.len() <= MAX_ENTRIES,
                "Rootfs has too many entries"
            );
        }
        Ok(())
    }

    fn spool_file(&mut self, input: impl Read, len: u64) -> anyhow::Result<Content> {
        let offset = self.written;
        let end = offset.checked_add(len).context("Rootfs size overflow")?;
        ensure!(
            end <= MAX_CONTENT_BYTES,
            "Rootfs file data exceeds its size limit"
        );
        ensure!(
            io::copy(&mut input.take(len), &mut self.spool)? == len,
            "Truncated layer file"
        );
        self.written = end;
        Ok(Content::Spool { offset, len })
    }

    fn inode(&mut self) -> anyhow::Result<u32> {
        let inode = self.next_inode;
        self.next_inode = inode.checked_add(1).context("Too many guest inodes")?;
        Ok(inode)
    }

    pub(super) fn finish(mut self, init: &[u8], output: File) -> anyhow::Result<File> {
        ensure!(
            !self.entries.contains_key(b"init".as_slice()),
            "Image already contains /init"
        );
        let content = self.spool_file(init, init.len() as u64)?;
        let inode = self.inode()?;
        self.entries.insert(
            b"init".to_vec(),
            Node {
                inode,
                mode: REGULAR | 0o755,
                uid: 0,
                gid: 0,
                mtime: 0,
                content,
            },
        );

        let mut missing = BTreeSet::new();
        for path in self.entries.keys().filter(|path| path.as_slice() != b".") {
            let mut parent = parent_and_name(path).0;
            loop {
                if let Some(node) = self.entries.get(parent) {
                    ensure!(
                        node.mode & TYPE_MASK == DIRECTORY,
                        "Rootfs entry has a parent that is not a directory"
                    );
                } else {
                    missing.insert(parent.to_vec());
                    ensure!(
                        self.entries.len() + missing.len() <= MAX_ENTRIES,
                        "Rootfs has too many entries"
                    );
                }
                if parent == b"." {
                    break;
                }
                parent = parent_and_name(parent).0;
            }
        }
        for path in missing {
            let inode = self.inode()?;
            self.entries.insert(
                path,
                Node {
                    inode,
                    mode: DIRECTORY | 0o755,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                    content: Content::Empty,
                },
            );
        }
        let mut counts = BTreeMap::<u32, u32>::new();
        for node in self.entries.values() {
            *counts.entry(node.inode).or_default() += 1;
        }
        let mut remaining = counts.clone();
        let mut spool = SpoolReader {
            input: BufReader::with_capacity(IO_BUFFER_SIZE, self.spool.into_inner()?),
            offset: self.written,
        };
        let mut output = GzEncoder::new(
            BufWriter::with_capacity(IO_BUFFER_SIZE, output),
            Compression::fast(),
        );
        for (path, node) in self.entries {
            let left = remaining
                .get_mut(&node.inode)
                .context("Missing guest inode")?;
            *left -= 1;
            write_member(
                &mut output,
                &mut spool,
                &path,
                &node,
                counts[&node.inode],
                *left == 0,
            )?;
        }
        let trailer = Node {
            inode: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            mtime: 0,
            content: Content::Empty,
        };
        write_member(&mut output, &mut spool, b"TRAILER!!!", &trailer, 1, false)?;
        let mut output = output.finish()?.into_inner()?;
        output.rewind()?;
        Ok(output)
    }
}

fn resolve_hard_link<'a>(
    updates: &'a BTreeMap<Vec<u8>, Update>,
    entries: &'a BTreeMap<Vec<u8>, Node>,
    mut target: &'a [u8],
) -> anyhow::Result<&'a Node> {
    let mut seen = BTreeSet::new();
    let node = loop {
        match updates.get(target) {
            Some(Update::Node(node)) => break node,
            Some(Update::Link(next)) => {
                ensure!(seen.insert(target), "Layer hard link cycle");
                target = next;
            }
            None => break entries.get(target).context("Missing hard link target")?,
        }
    };
    ensure!(
        node.mode & TYPE_MASK == REGULAR,
        "Expected a regular file hard link target"
    );
    Ok(node)
}

fn remove_tree(entries: &mut BTreeMap<Vec<u8>, Node>, path: &[u8], children_only: bool) {
    let prefix = if path == b"." {
        Vec::new()
    } else {
        [path, b"/"].concat()
    };
    let mut descendants = Vec::new();
    for (key, _) in entries.range(prefix.clone()..) {
        if !key.starts_with(&prefix) {
            break;
        }
        if key != path {
            descendants.push(key.clone());
        }
    }
    for key in descendants {
        entries.remove(&key);
    }
    if !children_only {
        entries.remove(path);
    }
}

pub(super) fn guest_path(path: &[u8]) -> anyhow::Result<Vec<u8>> {
    ensure!(
        path.len() <= MAX_PATH && !path.starts_with(b"/") && !path.contains(&0),
        "Invalid archive path"
    );
    let mut normalized = Vec::with_capacity(path.len());
    for component in path.split(|&byte| byte == b'/') {
        match component {
            b"." | b"" => {}
            b".." => anyhow::bail!("Parent directory in archive path"),
            part => {
                if !normalized.is_empty() {
                    normalized.push(b'/');
                }
                normalized.extend_from_slice(part);
            }
        }
    }
    ensure!(normalized != b"TRAILER!!!", "Reserved archive path");
    if normalized.is_empty() {
        normalized.push(b'.');
    }
    Ok(normalized)
}

fn parent_and_name(path: &[u8]) -> (&[u8], &[u8]) {
    path.iter()
        .rposition(|&byte| byte == b'/')
        .map_or((b".".as_slice(), path), |index| {
            (&path[..index], &path[index + 1..])
        })
}

fn joined(parent: &[u8], name: &[u8]) -> Vec<u8> {
    if parent == b"." {
        name.to_vec()
    } else {
        [parent, b"/", name].concat()
    }
}

fn write_member(
    mut output: impl Write,
    spool: &mut SpoolReader,
    path: &[u8],
    node: &Node,
    links: u32,
    include_content: bool,
) -> anyhow::Result<()> {
    const PADDING: &[u8; 3] = &[0; 3];
    let length = if include_content {
        u32::try_from(node.content.len())?
    } else {
        0
    };
    let path_bytes = u32::try_from(path.len() + 1)?;
    let fields = [
        node.inode, node.mode, node.uid, node.gid, links, node.mtime, length, 0, 0, 0, 0,
        path_bytes, 0,
    ];
    output.write_all(b"070701")?;
    for field in fields {
        write!(output, "{field:08x}")?;
    }
    output.write_all(path)?;
    output.write_all(&[0])?;
    output.write_all(&PADDING[..((110 + path_bytes).wrapping_neg() % 4) as usize])?;
    if include_content {
        node.content.write(&mut output, spool)?;
    }
    output.write_all(&PADDING[..(length.wrapping_neg() % 4) as usize])?;
    Ok(())
}
