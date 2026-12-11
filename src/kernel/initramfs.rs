#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
#[cfg(test)]
use std::io::{Cursor, Read};
use std::ops::Range;
use std::rc::Rc;

#[cfg(test)]
use crate::guest::memory::{read_c_string, read_u16, read_u32, read_u64, write_u64};
use crate::guest::shared_memory::SharedMemory;
use crate::image::{Content, Device, FileData, ImageNode, ImageRootfs};
use anyhow::{Context as _, bail, ensure};

use super::FileSource;
use super::credentials::{EXECUTE, FileIdentity};
use super::tmpfs::{TempNode, TempPath, TmpFs};

#[derive(Clone)]
pub(super) enum WorkingDirectory {
    Image(Vec<u8>),
    Temporary(Rc<TempNode>),
}

impl Default for WorkingDirectory {
    fn default() -> Self {
        Self::Image(b"/".to_vec())
    }
}

impl WorkingDirectory {
    pub(super) fn path(&self, rootfs: &Rootfs) -> Option<Cow<'_, [u8]>> {
        match self {
            Self::Image(path) => Some(Cow::Borrowed(path)),
            Self::Temporary(node) => rootfs
                .temporary
                .borrow()
                .path_of(node)
                .map(|path| Cow::Owned([b"/", path].concat())),
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
mod translated {
    crate::artifacts::source!("initramfs.rs");
}

#[path = "boot.rs"]
mod boot;
pub(super) use boot::linked_uts_name;

const TYPE_MASK: u16 = 0o170000;
const REGULAR: u16 = 0o100000;
const DIRECTORY: u16 = 0o040000;

pub(super) fn path_errno(error: anyhow::Error) -> i32 {
    error
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::raw_os_error)
        .unwrap_or(2)
}
#[cfg(test)]
const SYMLINK: u16 = 0o120000;
#[cfg(test)]
const TRUNCATE: u64 = 0x200;
#[cfg(test)]
const PATH_MAX: usize = 4096;
#[cfg(test)]
const PARSER_WORKSPACE: usize = 128 * 1024;

#[cfg(test)]
struct Symbols(BTreeMap<&'static str, u64>);

#[cfg(test)]
impl Symbols {
    fn address(&self, name: &str) -> anyhow::Result<u64> {
        self.0
            .get(name)
            .copied()
            .with_context(|| format!("Unresolved initramfs symbol: {name}"))
    }
}

enum Payload {
    Bundled(&'static [u8]),
    Device(Device),
    #[cfg(test)]
    File {
        bytes: Vec<u8>,
        size: u64,
    },
    ImageFile {
        offset: u64,
        size: u64,
    },
    Symlink(Vec<u8>),
    Directory,
    #[cfg(test)]
    Special(u32),
}

struct Node {
    mode: u16,
    owner: (u32, u32),
    links: u32,
    payload: Payload,
}

#[derive(Clone, Copy)]
pub(crate) struct FileMetadata {
    pub inode: u64,
    pub mode: u16,
    pub owner: (u32, u32),
    pub links: u32,
    pub size: u64,
    pub device: u32,
}

#[derive(Clone)]
pub(crate) struct DirectoryEntry<'a> {
    pub name: Cow<'a, [u8]>,
    pub inode: u64,
    pub kind: u64,
}

#[derive(Default)]
pub(crate) struct Rootfs {
    paths: BTreeMap<Vec<u8>, usize>,
    nodes: Vec<Node>,
    image: Option<RefCell<File>>,
    pub(super) temporary: RefCell<TmpFs>,
    pub(super) shared_memory: Option<Rc<SharedMemory>>,
    pub(super) shared_futexes: Rc<super::futex_wait::SharedFutexes>,
    pub(super) sysv_shm: RefCell<super::sysv_shm::Segments>,
    pub(super) jobs: RefCell<super::job_control::JobControl>,
    #[cfg(test)]
    hardlinks: BTreeMap<(u64, u64, u64, u16), Vec<u8>>,
    #[cfg(test)]
    open: Option<usize>,
    #[cfg(test)]
    file_slot: u64,
}

#[cfg(test)]
fn slice(memory: &[u8], address: u64, size: u64) -> anyhow::Result<&[u8]> {
    memory
        .get(usize::try_from(address)?..)
        .and_then(|tail| tail.get(..usize::try_from(size).ok()?))
        .context("Initramfs read outside guest memory")
}

#[cfg(test)]
fn path(memory: &[u8], address: u64) -> anyhow::Result<&[u8]> {
    let path = read_c_string(memory, address)?;
    Ok(path.strip_prefix(b"./").unwrap_or(path))
}

#[cfg(test)]
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl Rootfs {
    fn from_image(image: ImageRootfs) -> Self {
        let mut root = Self {
            image: Some(RefCell::new(image.files)),
            ..Self::default()
        };
        let mut inodes = BTreeMap::new();
        for (
            path,
            ImageNode {
                inode,
                mode,
                owner,
                content,
            },
        ) in image.entries
        {
            let id = *inodes.entry(inode).or_insert_with(|| {
                let payload = match content {
                    Content::Empty => Payload::Directory,
                    Content::File { offset, len } => Payload::ImageFile { offset, size: len },
                    Content::Symlink(target) => Payload::Symlink(target),
                };
                let id = root.nodes.len();
                root.nodes.push(Node {
                    mode,
                    owner,
                    links: 0,
                    payload,
                });
                id
            });
            root.paths.insert(path, id);
        }
        root.insert(
            b"init",
            0o100755,
            Payload::Bundled(crate::artifacts::bytes!("guest-init")),
        );
        if !root
            .paths
            .get(b"dev".as_slice())
            .is_some_and(|&id| matches!(root.nodes[id].payload, Payload::Directory))
        {
            root.insert(b"dev", 0o040755, Payload::Directory);
        }
        root.insert(b"dev/null", 0o020666, Payload::Device(Device::Null));
        root.insert(b"dev/urandom", 0o020666, Payload::Device(Device::Urandom));
        root.insert(b"proc", 0o040555, Payload::Directory);
        root.count_links();
        root
    }

    fn count_links(&mut self) {
        for &id in self.paths.values() {
            self.nodes[id].links += 1;
        }
    }

    fn insert(&mut self, name: &[u8], mode: u16, payload: Payload) -> usize {
        let id = self.nodes.len();
        self.nodes.push(Node {
            mode,
            owner: (0, 0),
            links: 0,
            payload,
        });
        self.paths.insert(name.to_vec(), id);
        id
    }

    fn id(&self, path: &[u8]) -> anyhow::Result<usize> {
        self.paths.get(path).copied().with_context(|| {
            format!(
                "Missing guest rootfs path: {}",
                String::from_utf8_lossy(path)
            )
        })
    }

    pub(super) fn path_for_inode(&self, inode: u64) -> Option<Vec<u8>> {
        let id = usize::try_from(inode.checked_sub(1)?).ok()?;
        let (path, _) = self.paths.iter().find(|(_, candidate)| **candidate == id)?;
        if path == b"." {
            return Some(b"/".to_vec());
        }
        Some([b"/".as_slice(), path.as_slice()].concat())
    }

    fn resolve(
        &self,
        path: &[u8],
        follow_final: bool,
        identity: FileIdentity<'_>,
    ) -> anyhow::Result<(&Node, Vec<u8>)> {
        let check_search = |node: &Node| -> anyhow::Result<()> {
            if !identity.permits(node.mode, node.owner, EXECUTE) {
                return Err(std::io::Error::from_raw_os_error(13).into());
            }
            Ok(())
        };
        if identity.uid != 0 {
            check_search(&self.nodes[self.id(b".")?])?;
        }
        let mut pending: VecDeque<_> = path.split(|&byte| byte == b'/').collect();
        let mut current = Vec::<&[u8]>::new();
        let mut followed = 0;
        while let Some(component) = pending.pop_front() {
            match component {
                b"" | b"." => continue,
                b".." => {
                    current.pop();
                    continue;
                }
                _ => {}
            }
            current.push(component);
            let name = current.join(&b'/');
            let node = &self.nodes[self.id(&name)?];
            if let Payload::Symlink(target) = &node.payload {
                if !follow_final && pending.is_empty() {
                    return Ok((node, name));
                }
                followed += 1;
                ensure!(followed <= 40, "Too many guest rootfs symlinks");
                current.pop();
                if target.starts_with(b"/") {
                    current.clear();
                }
                for part in target.rsplit(|&byte| byte == b'/') {
                    pending.push_front(part);
                }
            } else if pending.is_empty() {
                return Ok((node, name));
            } else {
                ensure!(
                    matches!(node.payload, Payload::Directory),
                    "Non-directory in guest rootfs path"
                );
                check_search(node)?;
            }
        }
        let name = if current.is_empty() {
            b".".to_vec()
        } else {
            current.join(&b'/')
        };
        Ok((&self.nodes[self.id(&name)?], name))
    }

    pub(crate) fn file_data(&self, name: &[u8]) -> anyhow::Result<FileData<'_>> {
        self.node_data(self.resolve(name, true, FileIdentity::ROOT)?.0)
    }

    fn node_data<'a>(&'a self, node: &'a Node) -> anyhow::Result<FileData<'a>> {
        match &node.payload {
            Payload::Bundled(bytes) => Ok(FileData::Bytes(bytes)),
            Payload::Device(device) => Ok(FileData::Device(*device)),
            Payload::ImageFile { offset, size } => Ok(FileData::File {
                source: self.image.as_ref().context("Missing image file data")?,
                offset: *offset,
                len: *size,
            }),
            #[cfg(test)]
            Payload::File { bytes, size } => {
                ensure!(
                    bytes.len() as u64 == *size,
                    "Guest file contains an unimplemented sparse extent"
                );
                Ok(FileData::Bytes(bytes))
            }
            #[cfg(test)]
            Payload::Special(device) => {
                bail!("Guest device {device:#x} has no regular file contents")
            }
            _ => bail!("Expected a guest rootfs regular file"),
        }
    }

    #[cfg(test)]
    pub(crate) fn file(&self, name: &[u8]) -> anyhow::Result<&[u8]> {
        match self.file_data(name)? {
            FileData::Bytes(bytes) => Ok(bytes),
            _ => bail!("Expected an in-memory initramfs fixture"),
        }
    }

    pub(super) fn executable(
        &self,
        name: &[u8],
        identity: FileIdentity<'_>,
    ) -> Result<(Vec<u8>, FileSource<'_>), i32> {
        const ENOENT: i32 = 2;
        const EACCES: i32 = 13;
        let (mut path, source) = if let Some(path) = self.temporary.borrow().resolve(name, identity)
        {
            let path = path?;
            let node = path.node.ok_or(ENOENT)?;
            if !node.is_file() || !node.allows(identity, EXECUTE) {
                return Err(EACCES);
            }
            (path.path, FileSource::Temporary(node))
        } else {
            let (node, path) = self.resolve(name, true, identity).map_err(path_errno)?;
            if node.mode & TYPE_MASK != REGULAR || !identity.permits(node.mode, node.owner, EXECUTE)
            {
                return Err(EACCES);
            }
            let data = self.node_data(node).map_err(|_| EACCES)?;
            (path, FileSource::Image(data))
        };
        path.insert(0, b'/');
        Ok((path, source))
    }

    pub(super) fn working_directory(
        &self,
        name: &[u8],
        identity: FileIdentity<'_>,
    ) -> Result<WorkingDirectory, i32> {
        const ENOENT: i32 = 2;
        const ENOTDIR: i32 = 20;
        if name.is_empty() {
            return Err(ENOENT);
        }
        if let Some(path) = self.temporary.borrow().resolve(name, identity) {
            let node = path?.node.ok_or(ENOENT)?;
            if !node.is_directory() {
                return Err(ENOTDIR);
            }
            if !node.allows(identity, EXECUTE) {
                return Err(13);
            }
            return Ok(WorkingDirectory::Temporary(node));
        }
        let (node, mut path) = self.resolve(name, true, identity).map_err(path_errno)?;
        if node.mode & TYPE_MASK != DIRECTORY {
            return Err(ENOTDIR);
        }
        if !identity.permits(node.mode, node.owner, EXECUTE) {
            return Err(13);
        }
        if path == b"." {
            return Ok(WorkingDirectory::default());
        }
        path.insert(0, b'/');
        Ok(WorkingDirectory::Image(path))
    }

    pub(crate) fn directory(
        &self,
        name: &[u8],
    ) -> anyhow::Result<(Vec<u8>, Vec<DirectoryEntry<'_>>)> {
        let (node, path) = self.resolve(name, true, FileIdentity::ROOT)?;
        ensure!(
            matches!(node.payload, Payload::Directory),
            "Expected a guest rootfs directory"
        );
        let parent = path
            .iter()
            .rposition(|&byte| byte == b'/')
            .map_or(b".".as_slice(), |index| &path[..index]);
        let directory_kind = u64::from(DIRECTORY >> 12);
        let mut entries = vec![
            DirectoryEntry {
                name: Cow::Borrowed(b"."),
                inode: self.id(&path)? as u64 + 1,
                kind: directory_kind,
            },
            DirectoryEntry {
                name: Cow::Borrowed(b".."),
                inode: self.id(parent)? as u64 + 1,
                kind: directory_kind,
            },
        ];
        let mut absolute = vec![b'/'];
        if path != b"." {
            absolute.extend_from_slice(&path);
        }
        let mut prefix = path;
        if prefix == b"." {
            prefix.clear();
        } else {
            prefix.push(b'/');
        }
        let mount = match prefix.as_slice() {
            b"" => Some((b"tmp".as_slice(), b"/tmp".as_slice())),
            b"dev/" => Some((b"shm".as_slice(), b"/dev/shm".as_slice())),
            _ => None,
        };
        for (name, &id) in self.paths.range(prefix.clone()..) {
            let Some(name) = name.strip_prefix(prefix.as_slice()) else {
                break;
            };
            if name == b"." || name.contains(&b'/') || mount.is_some_and(|(mount, _)| name == mount)
            {
                continue;
            }
            entries.push(DirectoryEntry {
                name: Cow::Borrowed(name),
                inode: id as u64 + 1,
                kind: u64::from(self.nodes[id].mode >> 12),
            });
        }
        if let Some((name, path)) = mount {
            let temporary = self.temporary.borrow();
            let root = temporary
                .resolve(path, FileIdentity::ROOT)
                .and_then(Result::ok)
                .and_then(|path| path.node)
                .context("Missing temporary guest filesystem mount")?;
            entries.push(DirectoryEntry {
                name: Cow::Borrowed(name),
                inode: root.metadata().inode,
                kind: directory_kind,
            });
            entries[2..].sort_unstable_by(|left, right| left.name.cmp(&right.name));
        }
        Ok((absolute, entries))
    }

    pub(super) fn temporary_directory(
        &self,
        path: &TempPath,
    ) -> anyhow::Result<Result<Vec<DirectoryEntry<'static>>, i32>> {
        let root_inode = self.id(path.mount_parent())? as u64 + 1;
        Ok(self.temporary.borrow().directory(path, root_inode))
    }

    #[cfg(test)]
    pub(crate) fn file_metadata(&self, name: &[u8]) -> anyhow::Result<FileMetadata> {
        Ok(self.lookup_metadata(name, true)?.0)
    }

    #[cfg(test)]
    pub(crate) fn lookup_metadata(
        &self,
        name: &[u8],
        follow_final: bool,
    ) -> anyhow::Result<(FileMetadata, Option<&[u8]>)> {
        self.lookup_metadata_as(name, follow_final, FileIdentity::ROOT)
    }

    pub(super) fn lookup_metadata_as(
        &self,
        name: &[u8],
        follow_final: bool,
        identity: FileIdentity<'_>,
    ) -> anyhow::Result<(FileMetadata, Option<&[u8]>)> {
        let (node, path) = self.resolve(name, follow_final, identity)?;
        let id = self.id(&path)?;
        let (size, link) = match &node.payload {
            Payload::Bundled(bytes) => (bytes.len() as u64, None),
            Payload::ImageFile { size, .. } => (*size, None),
            #[cfg(test)]
            Payload::File { size, .. } => (*size, None),
            Payload::Symlink(target) => (target.len() as u64, Some(target.as_slice())),
            _ => (0, None),
        };
        let metadata = FileMetadata {
            inode: u64::try_from(id)? + 1,
            mode: node.mode,
            owner: node.owner,
            links: node.links,
            size,
            device: match node.payload {
                Payload::Device(device) => device.number(),
                _ => 0,
            },
        };
        Ok((metadata, link))
    }

    #[cfg(test)]
    fn handle(&self, file: u64) -> anyhow::Result<usize> {
        ensure!(file == self.file_slot, "Unexpected guest file handle");
        self.open.context("File handle is closed")
    }

    #[cfg(test)]
    fn clean(&mut self, name: &[u8], mode: u16) {
        if let Some(&id) = self.paths.get(name) {
            if (self.nodes[id].mode ^ mode) & TYPE_MASK != 0 {
                self.paths.remove(name);
            }
        }
    }

    #[cfg(test)]
    fn link(&mut self, memory: &[u8], symbols: &Symbols) -> anyhow::Result<u64> {
        if read_u64(memory, symbols.address("nlink")?)? < 2 {
            return Ok(0);
        }
        let key = (
            read_u64(memory, symbols.address("major")?)?,
            read_u64(memory, symbols.address("minor")?)?,
            read_u64(memory, symbols.address("ino")?)?,
            read_u16(memory, symbols.address("mode")?)? as u16 & TYPE_MASK,
        );
        let name = path(memory, read_u64(memory, symbols.address("collected")?)?)?;
        if let Some(old) = self.hardlinks.get(&key) {
            let id = self.id(old)?;
            self.clean(name, 0);
            self.paths.insert(name.to_vec(), id);
            Ok(1)
        } else {
            self.hardlinks.insert(key, name.to_vec());
            Ok(0)
        }
    }

    #[cfg(test)]
    fn file_payload(&mut self, id: usize) -> anyhow::Result<(&mut Vec<u8>, &mut u64)> {
        let Payload::File { bytes, size } = &mut self.nodes[id].payload else {
            bail!("Guest handle is not a regular file")
        };
        Ok((bytes, size))
    }

    #[cfg(test)]
    fn call(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        function: &str,
        args: &[u64],
    ) -> anyhow::Result<u64> {
        match (function, args) {
            ("clean_path", &[name, mode]) => self.clean(path(memory, name)?, mode as u16),
            ("free_hash", []) => self.hardlinks.clear(),
            ("maybe_link", []) => return self.link(memory, symbols),
            ("filp_open", &[name, flags, mode]) => {
                ensure!(
                    self.open.is_none(),
                    "The initramfs extractor already has an open file"
                );
                let name = path(memory, name)?;
                let id = if let Some(&id) = self.paths.get(name) {
                    id
                } else {
                    self.insert(
                        name,
                        REGULAR | mode as u16,
                        Payload::File {
                            bytes: Vec::new(),
                            size: 0,
                        },
                    )
                };
                if flags & TRUNCATE != 0 {
                    let (file, size) = self.file_payload(id)?;
                    file.clear();
                    *size = 0;
                }
                self.open = Some(id);
                return Ok(self.file_slot);
            }
            ("fput", &[file]) => {
                self.handle(file)?;
                self.open = None;
            }
            ("vfs_truncate", &[path_slot, size]) => {
                let file = path_slot
                    .checked_sub(translated::FILE_FIELD_10 as u64)
                    .context("Bad file path pointer")?;
                let id = self.handle(file)?;
                let (bytes, length) = self.file_payload(id)?;
                if size < *length {
                    bytes.truncate(usize::try_from(size)?);
                }
                *length = size;
            }
            ("kernel_write", &[file, source, length, position]) => {
                let id = self.handle(file)?;
                let bytes = slice(memory, source, length)?;
                let offset = usize::try_from(read_u64(memory, position)?)?;
                let end = offset
                    .checked_add(bytes.len())
                    .context("Guest file offset overflow")?;
                let (file, size) = self.file_payload(id)?;
                if end > file.len() {
                    file.try_reserve(end - file.len())?;
                    file.resize(end, 0);
                }
                file[offset..end].copy_from_slice(bytes);
                *size = (*size).max(end as u64);
                write_u64(memory, position, end as u64)?;
                return Ok(length);
            }
            ("vfs_fchown", &[file, uid, gid]) => {
                let id = self.handle(file)?;
                self.nodes[id].owner = (uid as u32, gid as u32);
            }
            ("vfs_fchmod", &[file, mode]) => {
                let id = self.handle(file)?;
                self.nodes[id].mode =
                    (self.nodes[id].mode & TYPE_MASK) | (mode as u16 & !TYPE_MASK);
            }
            ("init_mkdir", &[name, mode]) => {
                let name = path(memory, name)?;
                if !self.paths.contains_key(name) {
                    self.insert(name, DIRECTORY | mode as u16, Payload::Directory);
                }
            }
            ("init_mknod", &[name, mode, device]) => {
                self.insert(
                    path(memory, name)?,
                    mode as u16,
                    Payload::Special(device as u32),
                );
            }
            ("init_symlink", &[target, name]) => {
                self.insert(
                    path(memory, name)?,
                    SYMLINK | 0o777,
                    Payload::Symlink(read_c_string(memory, target)?.to_vec()),
                );
            }
            ("init_chown", &[name, uid, gid, _flags]) => {
                let id = self.id(path(memory, name)?)?;
                self.nodes[id].owner = (uid as u32, gid as u32);
            }
            ("init_chmod", &[name, mode]) => {
                let id = self.id(path(memory, name)?)?;
                self.nodes[id].mode =
                    (self.nodes[id].mode & TYPE_MASK) | (mode as u16 & !TYPE_MASK);
            }
            ("hex2bin", &[destination, source, length]) => {
                let length = usize::try_from(length)?;
                let source_len = length
                    .checked_mul(2)
                    .context("Hexadecimal source size overflow")?;
                let encoded = slice(memory, source, source_len as u64)?;
                let mut header = [0; translated::PARSE_HEADER_FRAME_BYTES];
                let decoded = header
                    .get_mut(..length)
                    .context("Hexadecimal input exceeds the CPIO header size")?;
                for (byte, pair) in decoded.iter_mut().zip(encoded.chunks_exact(2)) {
                    let (Some(a), Some(b)) = (hex_value(pair[0]), hex_value(pair[1])) else {
                        return Ok((-22i32) as u32 as u64);
                    };
                    *byte = a << 4 | b;
                }
                memory
                    .get_mut(usize::try_from(destination)?..)
                    .and_then(|tail| tail.get_mut(..length))
                    .context("Hexadecimal destination outside guest memory")?
                    .copy_from_slice(decoded);
            }
            ("_printk", &[format, ..]) => {
                eprintln!(
                    "Initramfs printk format: {}",
                    String::from_utf8_lossy(read_c_string(memory, format)?)
                );
            }
            _ => bail!(
                "Unsupported initramfs platform call {function} with {} arguments",
                args.len()
            ),
        }
        Ok(0)
    }
}

#[cfg(test)]
fn reserve(workspace: &mut Range<usize>, size: usize, alignment: usize) -> anyhow::Result<u64> {
    let start = workspace
        .start
        .checked_next_multiple_of(alignment)
        .context("Guest layout overflow")?;
    let end = start
        .checked_add(size)
        .context("Guest allocation overflow")?;
    ensure!(
        end <= workspace.end,
        "Linux initramfs parser exhausted its boot workspace"
    );
    workspace.start = end;
    Ok(start as u64)
}

#[cfg(test)]
fn unpack(input: impl Read, chunk_size: usize) -> anyhow::Result<Rootfs> {
    let mut memory = vec![0; PARSER_WORKSPACE];
    unpack_in(input, chunk_size, &mut memory, 8..PARSER_WORKSPACE)
}

#[cfg(test)]
fn unpack_in(
    mut input: impl Read,
    chunk_size: usize,
    memory: &mut [u8],
    mut workspace: Range<usize>,
) -> anyhow::Result<Rootfs> {
    memory
        .get_mut(workspace.clone())
        .context("Initramfs parser workspace lies outside guest RAM")?
        .fill(0);
    let mut symbols = BTreeMap::new();
    for &(name, size, value) in translated::INITRAMFS_SCALARS {
        let address = reserve(&mut workspace, size, size)?;
        memory[address as usize..address as usize + size]
            .copy_from_slice(&value.to_le_bytes()[..size]);
        symbols.insert(name, address);
    }
    for &(name, bytes) in translated::INITRAMFS_LITERALS {
        let address = reserve(&mut workspace, bytes.len(), 1)?;
        memory[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
        symbols.insert(name, address);
    }
    let actions = reserve(&mut workspace, translated::ACTIONS * 8, 8)?;
    for slot in 0..translated::ACTIONS {
        write_u64(memory, actions + slot as u64 * 8, slot as u64 + 1)?;
    }
    symbols.insert("actions", actions);
    symbols.insert(
        "parse_header.frame",
        reserve(&mut workspace, translated::PARSE_HEADER_FRAME_BYTES, 4)?,
    );
    let symbols = Symbols(symbols);
    let aligned_name = ((PATH_MAX + 1) & !3) + 2;
    for (name, size) in [
        ("header_buf", 110),
        ("name_buf", aligned_name),
        ("symlink_buf", PATH_MAX + aligned_name + 1),
    ] {
        let buffer = reserve(&mut workspace, size, 8)?;
        write_u64(memory, symbols.address(name)?, buffer)?;
    }
    let file_slot = reserve(&mut workspace, translated::FILE_SIZE, 8)?;
    let mut rootfs = Rootfs {
        file_slot,
        ..Rootfs::default()
    };
    let chunk = reserve(&mut workspace, chunk_size, 8)?;
    let chunk_range = chunk as usize..workspace.start;
    loop {
        let length = input.read(&mut memory[chunk_range.clone()])?;
        if length == 0 {
            break;
        }
        ensure!(
            translated::flush_buffer(memory, &symbols, &mut rootfs, chunk, length as u64)?
                == length as u64,
            "The converted initramfs parser stopped before accepting the chunk"
        );
        let message = read_u64(&memory, symbols.address("message")?)?;
        if message != 0 {
            bail!(
                "Initramfs parser: {}",
                String::from_utf8_lossy(read_c_string(&memory, message)?)
            );
        }
    }
    ensure!(
        read_u32(&memory, symbols.address("state")?)? == translated::ACTIONS as u64 - 1,
        "Truncated CPIO archive at end of initramfs"
    );
    ensure!(rootfs.open.is_none(), "Initramfs left a file open");
    rootfs.hardlinks.clear();
    rootfs.count_links();
    Ok(rootfs)
}

#[cfg(test)]
fn newc_member(output: &mut Vec<u8>, name: &[u8], data: &[u8], ino: u32, mode: u16, links: u32) {
    output.extend_from_slice(b"070702");
    for word in [
        ino,
        u32::from(mode),
        0,
        0,
        links,
        0,
        data.len() as u32,
        0,
        0,
        0,
        0,
        name.len() as u32 + 1,
        data.iter().map(|&byte| u32::from(byte)).sum(),
    ] {
        output.extend_from_slice(format!("{word:08x}").as_bytes());
    }
    output.extend_from_slice(name);
    output.push(0);
    output.resize(output.len().next_multiple_of(4), 0);
    output.extend_from_slice(data);
    output.resize(output.len().next_multiple_of(4), 0);
}

#[test]
fn converted_parser_copies_regular_files_and_links_across_chunks() -> anyhow::Result<()> {
    let mut data = Vec::new();
    newc_member(&mut data, b"file", b"first line\n", 1, REGULAR | 0o644, 1);
    newc_member(&mut data, b"link1", b"", 2, REGULAR | 0o644, 2);
    newc_member(&mut data, b"link2", b"same inode\n", 2, REGULAR | 0o644, 2);
    newc_member(&mut data, b"symbolic", b"file", 3, SYMLINK | 0o777, 1);
    newc_member(&mut data, b"TRAILER!!!", b"", 0, 0, 1);
    let rootfs = unpack(Cursor::new(&data), 13)?;
    let first = rootfs.id(b"link1")?;
    assert_eq!(first, rootfs.id(b"link2")?);
    assert!(
        matches!(&rootfs.nodes[first].payload, Payload::File { bytes, .. } if bytes == b"same inode\n")
    );
    assert!(
        matches!(&rootfs.nodes[rootfs.id(b"symbolic")?].payload, Payload::Symlink(target) if target == b"file")
    );

    let file_offset = data
        .windows(b"first line\n".len())
        .position(|bytes| bytes == b"first line\n")
        .context("Missing checksum test payload")?;
    data[file_offset] = b'F';
    let result = unpack(Cursor::new(data), 13);
    let error = result
        .err()
        .context("Expected the checksum mismatch to fail extraction")?;
    assert!(error.to_string().contains("bad data checksum"));
    Ok(())
}

pub(crate) struct BootedRootfs {
    pub rootfs: Rootfs,
    pub memory: Vec<u8>,
    pub exec_workspace: Range<usize>,
    pub init_task: u64,
}

pub(crate) fn boot_rootfs(image: ImageRootfs, exec_bytes: usize) -> anyhow::Result<BootedRootfs> {
    let boot::BootMemory {
        memory,
        workspace,
        init_task,
    } = boot::boot_with_workspace(exec_bytes)?;
    Ok(BootedRootfs {
        rootfs: Rootfs::from_image(image),
        memory,
        exec_workspace: workspace,
        init_task,
    })
}

#[cfg(test)]
pub(crate) fn python_rootfs() -> anyhow::Result<Rootfs> {
    let path = crate::host::environment::test_image()
        .context("Set KAKUJI_TEST_IMAGE to a linux/arm64 Python image tar")?;
    let (_, image) = crate::image::load(File::open(path)?, tempfile::tempfile()?, None)?;
    let mut rootfs = Rootfs::from_image(image);

    // The instruction-level tests compare file slices with the bytes in guest memory.
    let files = rootfs
        .image
        .take()
        .context("Missing Python image file data")?;
    for node in &mut rootfs.nodes {
        if let Payload::ImageFile { offset, size } = node.payload {
            let mut bytes = vec![0; usize::try_from(size)?];
            FileData::File {
                source: &files,
                offset,
                len: size,
            }
            .read_at(0, &mut bytes)?;
            node.payload = Payload::File { bytes, size };
        }
    }
    Ok(rootfs)
}

#[test]
fn translated_script_exec_preserves_interpreter_arguments_and_errors() -> anyhow::Result<()> {
    use super::exec::ExecEntry;
    use super::{ElfLoader, KERNEL_MEMORY, PT_REGS_SP, check_initial_stack};

    let mut rootfs = Rootfs::default();
    for (name, contents) in [
        (
            b"interpreter".as_slice(),
            crate::artifacts::bytes!("guest-init").as_slice(),
        ),
        (b"middle".as_slice(), b"#!/interpreter  opt\targ \t\n"),
        (b"outer".as_slice(), b"#!\t/middle    -x \n"),
        (b"missing".as_slice(), b"#!/absent\n"),
        (b"cycle".as_slice(), b"#!/cycle\n"),
    ] {
        rootfs.insert(name, REGULAR | 0o755, Payload::Bundled(contents));
    }

    for (path, expected) in [
        (b"/outer".as_slice(), 0),
        (b"/missing", -2),
        (b"/cycle", -40),
    ] {
        let mut memory = vec![0; KERNEL_MEMORY];
        let mut symbols = super::Symbols::default();
        let mut loader = ElfLoader::new(&mut memory, &mut symbols, &rootfs, true)?;
        let result = loader.exec_command(
            &mut memory,
            &mut symbols,
            loader.current_task,
            path,
            &[b"discarded", b"kept"],
            &[b"LANG=C"],
            ExecEntry::Child,
        )?;
        assert_eq!(result as i32, expected);
        if expected == 0 {
            let sp = read_u64(&memory, loader.stack + PT_REGS_SP)?;
            check_initial_stack(
                &loader.user,
                sp,
                &[
                    b"/interpreter",
                    b"opt\targ",
                    b"/middle",
                    b"-x",
                    b"/outer",
                    b"kept",
                ],
                &[b"LANG=C"],
                path,
            )?;
            assert_eq!(loader.executable_path, b"/interpreter");
        }
    }
    Ok(())
}

#[test]
fn converted_parser_unpacks_bundled_init() -> anyhow::Result<()> {
    use object::read::elf::ElfFile64;
    use object::{LittleEndian, Object as _};

    let init = crate::artifacts::bytes!("guest-init");
    let mut archive = Vec::new();
    newc_member(&mut archive, b".", b"", 1, DIRECTORY | 0o755, 1);
    newc_member(&mut archive, b"init", init, 2, REGULAR | 0o755, 1);
    newc_member(&mut archive, b"TRAILER!!!", b"", 0, 0, 1);
    let rootfs = unpack(Cursor::new(archive), 617)?;
    let loaded = rootfs.file(b"/init")?;
    assert_eq!(loaded, init);
    assert_eq!(rootfs.file_metadata(b"/init")?.mode, REGULAR | 0o755);
    assert_eq!(
        ElfFile64::<LittleEndian>::parse(loaded)?.architecture(),
        object::Architecture::Aarch64
    );
    Ok(())
}
