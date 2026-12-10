use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ops::Range;
use std::rc::Rc;

use crate::guest::shared_memory::{PAGE_SIZE, SharedMemory, SharedPage};

use super::initramfs::{DirectoryEntry, FileMetadata};

const DIRECTORY: u16 = 0o040000;
const REGULAR: u16 = 0o100000;
const FIRST_INODE: u64 = 1 << 61;
const MAX_NODES: usize = 8192;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const TEMPORARY_MOUNT: &[u8] = b"tmp";
const SHARED_MOUNT: &[u8] = b"dev/shm";

const ENOENT: i32 = 2;
const EIO: i32 = 5;
const EINVAL: i32 = 22;
const EEXIST: i32 = 17;
const ENOTDIR: i32 = 20;
const EISDIR: i32 = 21;
const ENOSPC: i32 = 28;
const ENAMETOOLONG: i32 = 36;
const ENOTEMPTY: i32 = 39;
const EFAULT: i32 = 14;

#[derive(Default)]
struct Allocation {
    bytes: Cell<usize>,
    nodes: Cell<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LockKind {
    Read,
    Write,
}

#[derive(Clone)]
pub(super) struct FileLock {
    pub(super) owner: u64,
    pub(super) range: Range<u64>,
    pub(super) kind: LockKind,
}

pub(super) struct TempNode {
    inode: u64,
    mode: u16,
    links: Cell<u32>,
    bytes: Option<RefCell<FileContents>>,
    allocation: Rc<Allocation>,
    locks: RefCell<Vec<FileLock>>,
}

enum FileContents {
    Inline(Vec<u8>),
    Shared(SharedFile),
}

impl FileContents {
    fn len(&self) -> usize {
        match self {
            Self::Inline(data) => data.len(),
            Self::Shared(data) => data.len,
        }
    }
}

struct SharedFile {
    memory: Rc<SharedMemory>,
    pages: BTreeMap<usize, Rc<SharedPage>>,
    len: usize,
}

impl SharedFile {
    fn from_bytes(memory: &Rc<SharedMemory>, bytes: &[u8]) -> Result<Self, i32> {
        let mut file = Self {
            memory: memory.clone(),
            pages: BTreeMap::new(),
            len: bytes.len(),
        };
        for (index, chunk) in bytes.chunks(PAGE_SIZE).enumerate() {
            if chunk.iter().any(|&byte| byte != 0) {
                file.allocate_page(index)?
                    .write(0, chunk)
                    .map_err(|_| EIO)?;
            }
        }
        Ok(file)
    }

    fn allocate_page(&mut self, index: usize) -> Result<&Rc<SharedPage>, i32> {
        use std::collections::btree_map::Entry;
        match self.pages.entry(index) {
            Entry::Occupied(page) => Ok(page.into_mut()),
            Entry::Vacant(slot) => {
                let page = self
                    .memory
                    .allocate()
                    .map_err(|error| error.raw_os_error())?;
                Ok(slot.insert(page))
            }
        }
    }

    fn read_at(&self, mut offset: usize, mut output: &mut [u8]) -> Result<(), i32> {
        while !output.is_empty() {
            let page_offset = offset % PAGE_SIZE;
            let count = output.len().min(PAGE_SIZE - page_offset);
            let chunk = &mut output[..count];
            if let Some(page) = self.pages.get(&(offset / PAGE_SIZE)) {
                page.read(page_offset, chunk).map_err(|_| EIO)?;
            } else {
                chunk.fill(0);
            }
            offset += count;
            output = &mut output[count..];
        }
        Ok(())
    }

    fn write_at(&mut self, mut offset: usize, mut input: &[u8]) -> Result<(), i32> {
        let end = offset + input.len();
        let mut missing = BTreeMap::new();
        for index in offset / PAGE_SIZE..end.div_ceil(PAGE_SIZE) {
            if !self.pages.contains_key(&index) {
                let page = self
                    .memory
                    .allocate()
                    .map_err(|error| error.raw_os_error())?;
                missing.insert(index, page);
            }
        }
        self.pages.append(&mut missing);
        while !input.is_empty() {
            let page_offset = offset % PAGE_SIZE;
            let count = input.len().min(PAGE_SIZE - page_offset);
            self.pages[&(offset / PAGE_SIZE)]
                .write(page_offset, &input[..count])
                .map_err(|_| EIO)?;
            offset += count;
            input = &input[count..];
        }
        self.len = self.len.max(end);
        Ok(())
    }

    fn truncate(&mut self, len: usize) -> Result<(), i32> {
        if len < self.len {
            let tail = len % PAGE_SIZE;
            if tail != 0
                && let Some(page) = self.pages.get(&(len / PAGE_SIZE))
            {
                page.write(tail, &[0; PAGE_SIZE][tail..]).map_err(|_| EIO)?;
            }
            let removed = self.pages.split_off(&len.div_ceil(PAGE_SIZE));
            if !removed.is_empty() {
                self.memory.revise_mappings();
            }
        }
        self.len = len;
        Ok(())
    }
}

impl TempNode {
    fn new(inode: u64, mode: u16, directory: bool, allocation: Rc<Allocation>) -> Self {
        allocation.nodes.set(allocation.nodes.get() + 1);
        Self {
            inode,
            mode: if directory { DIRECTORY } else { REGULAR } | mode,
            links: Cell::new(if directory { 2 } else { 1 }),
            bytes: (!directory).then(|| RefCell::new(FileContents::Inline(Vec::new()))),
            allocation,
            locks: RefCell::default(),
        }
    }

    pub(super) fn is_directory(&self) -> bool {
        self.bytes.is_none()
    }

    pub(super) fn metadata(&self) -> FileMetadata {
        FileMetadata {
            inode: self.inode,
            mode: self.mode,
            owner: (0, 0),
            links: self.links.get(),
            device: 0,
            size: self
                .bytes
                .as_ref()
                .map_or(0, |data| data.borrow().len() as u64),
        }
    }

    pub(super) fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<usize, i32> {
        let data = self.bytes.as_ref().ok_or(EISDIR)?.borrow();
        let start = offset.min(data.len() as u64) as usize;
        let count = (data.len() - start).min(output.len());
        match &*data {
            FileContents::Inline(data) => {
                output[..count].copy_from_slice(&data[start..start + count]);
            }
            FileContents::Shared(data) => data.read_at(start, &mut output[..count])?,
        }
        Ok(count)
    }

    pub(super) fn write_room(&self, offset: u64) -> u64 {
        let size = self.metadata().size;
        (size + (MAX_BYTES - self.allocation.bytes.get()) as u64).saturating_sub(offset)
    }

    pub(super) fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<(), i32> {
        let offset = usize::try_from(offset).map_err(|_| ENOSPC)?;
        let end = offset.checked_add(bytes.len()).ok_or(ENOSPC)?;
        let mut data = self.bytes.as_ref().ok_or(EISDIR)?.borrow_mut();
        let old = data.len();
        let size = end.max(old);
        self.check_growth(old, size)?;
        match &mut *data {
            FileContents::Inline(data) => {
                Self::resize_inline(data, size)?;
                data[offset..end].copy_from_slice(bytes);
            }
            FileContents::Shared(data) => data.write_at(offset, bytes)?,
        }
        self.account_resize(old, size);
        Ok(())
    }

    pub(super) fn truncate(&self, size: u64) -> Result<(), i32> {
        let mut data = self.bytes.as_ref().ok_or(EISDIR)?.borrow_mut();
        let old = data.len();
        let size = usize::try_from(size).map_err(|_| ENOSPC)?;
        self.check_growth(old, size)?;
        match &mut *data {
            FileContents::Inline(data) => Self::resize_inline(data, size)?,
            FileContents::Shared(data) => data.truncate(size)?,
        }
        self.account_resize(old, size);
        Ok(())
    }

    fn check_growth(&self, old: usize, size: usize) -> Result<(), i32> {
        if size.saturating_sub(old) > MAX_BYTES - self.allocation.bytes.get() {
            return Err(ENOSPC);
        }
        Ok(())
    }

    fn resize_inline(data: &mut Vec<u8>, size: usize) -> Result<(), i32> {
        let old = data.len();
        if size > old {
            data.try_reserve_exact(size - old).map_err(|_| ENOSPC)?;
        }
        data.resize(size, 0);
        if size < old {
            data.shrink_to_fit();
        }
        Ok(())
    }

    fn account_resize(&self, old: usize, size: usize) {
        self.allocation
            .bytes
            .set(self.allocation.bytes.get() - old + size);
    }

    pub(super) fn share(&self, memory: &Rc<SharedMemory>) -> Result<(), i32> {
        let mut data = self.bytes.as_ref().ok_or(EISDIR)?.borrow_mut();
        if let FileContents::Inline(bytes) = &*data {
            *data = FileContents::Shared(SharedFile::from_bytes(memory, bytes)?);
        }
        Ok(())
    }

    pub(super) fn shared_page(&self, offset: u64) -> Result<Rc<SharedPage>, i32> {
        let mut contents = self.bytes.as_ref().ok_or(EFAULT)?.borrow_mut();
        let FileContents::Shared(data) = &mut *contents else {
            return Err(EFAULT);
        };
        if offset >= data.len as u64 {
            return Err(EFAULT);
        }
        Ok(data.allocate_page(offset as usize / PAGE_SIZE)?.clone())
    }

    pub(super) fn read_mapped_page(
        &self,
        offset: u64,
        output: &mut [u8; PAGE_SIZE],
    ) -> Result<(), i32> {
        let contents = self.bytes.as_ref().ok_or(EFAULT)?.borrow();
        let FileContents::Shared(data) = &*contents else {
            return Err(EFAULT);
        };
        if offset >= data.len as u64 {
            return Err(EFAULT);
        }
        data.read_at(offset as usize, output)
    }

    pub(super) fn has_shared_page(&self, offset: u64, page: &Rc<SharedPage>) -> bool {
        self.bytes
            .as_ref()
            .is_some_and(|contents| match &*contents.borrow() {
                FileContents::Shared(data) => data
                    .pages
                    .get(&(offset as usize / PAGE_SIZE))
                    .is_some_and(|current| Rc::ptr_eq(current, page)),
                FileContents::Inline(_) => false,
            })
    }

    pub(super) fn conflict(
        &self,
        owner: u64,
        range: &Range<u64>,
        kind: LockKind,
    ) -> Option<FileLock> {
        self.locks
            .borrow()
            .iter()
            .find(|lock| {
                lock.owner != owner
                    && (lock.kind == LockKind::Write || kind == LockKind::Write)
                    && lock.range.start < range.end
                    && range.start < lock.range.end
            })
            .cloned()
    }

    pub(super) fn replace_lock(&self, owner: u64, range: Range<u64>, kind: Option<LockKind>) {
        let mut locks = self.locks.borrow_mut();
        let mut retained = Vec::new();
        for lock in locks.drain(..) {
            if lock.owner != owner || lock.range.start >= range.end || range.start >= lock.range.end
            {
                retained.push(lock);
                continue;
            }
            if lock.range.start < range.start {
                retained.push(FileLock {
                    range: lock.range.start..range.start,
                    ..lock.clone()
                });
            }
            if range.end < lock.range.end {
                retained.push(FileLock {
                    range: range.end..lock.range.end,
                    ..lock
                });
            }
        }
        if let Some(kind) = kind {
            retained.push(FileLock { owner, range, kind });
        }
        *locks = retained;
    }

    pub(super) fn release_locks(&self, owner: u64) {
        self.locks.borrow_mut().retain(|lock| lock.owner != owner);
    }
}

impl Drop for TempNode {
    fn drop(&mut self) {
        self.allocation.nodes.set(self.allocation.nodes.get() - 1);
        if let Some(data) = &mut self.bytes {
            self.allocation
                .bytes
                .set(self.allocation.bytes.get() - data.get_mut().len());
        }
    }
}

pub(super) struct TempPath {
    path: Vec<u8>,
    mount: &'static [u8],
    pub(super) trailing_slash: bool,
    pub(super) node: Option<Rc<TempNode>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RenameMode {
    Replace,
    NoReplace,
    Exchange,
}

impl TempPath {
    pub(super) fn mount_parent(&self) -> &[u8] {
        if self.mount == SHARED_MOUNT {
            b"dev"
        } else {
            b"."
        }
    }
}

pub(super) struct TmpFs {
    entries: BTreeMap<Vec<u8>, Rc<TempNode>>,
    allocation: Rc<Allocation>,
    next_inode: u64,
}

impl Default for TmpFs {
    fn default() -> Self {
        let allocation = Rc::<Allocation>::default();
        let entries = [TEMPORARY_MOUNT, SHARED_MOUNT]
            .into_iter()
            .enumerate()
            .map(|(index, mount)| {
                let root = Rc::new(TempNode::new(
                    FIRST_INODE + index as u64,
                    0o1777,
                    true,
                    allocation.clone(),
                ));
                (mount.to_vec(), root)
            })
            .collect();
        Self {
            entries,
            allocation,
            next_inode: FIRST_INODE + 2,
        }
    }
}

impl TmpFs {
    pub(super) fn path_of(&self, node: &TempNode) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|(_, entry)| entry.inode == node.inode)
            .map(|(path, _)| path.as_slice())
    }

    pub(super) fn resolve(&self, name: &[u8]) -> Option<Result<TempPath, i32>> {
        let mut components = name
            .split(|&byte| byte == b'/')
            .filter(|part| !part.is_empty());
        let first = components.find(|&part| !matches!(part, b"." | b".."))?;
        let mount = match first {
            b"tmp" => TEMPORARY_MOUNT,
            b"dev" if components.find(|&part| part != b".") == Some(b"shm") => SHARED_MOUNT,
            _ => return None,
        };
        let mut path = mount.to_vec();
        let mut node = Some(self.entries[mount].clone());
        for part in components {
            let Some(directory) = &node else {
                return Some(Err(ENOENT));
            };
            if !directory.is_directory() {
                return Some(Err(ENOTDIR));
            }
            match part {
                b"." => continue,
                b".." if path == mount => return None,
                b".." => path.truncate(parent(&path).len()),
                part => {
                    if part.len() > 255 {
                        return Some(Err(ENAMETOOLONG));
                    }
                    path.push(b'/');
                    path.extend_from_slice(part);
                }
            }
            node = self.entries.get(&path).cloned();
        }
        let trailing_slash = name.ends_with(b"/");
        if trailing_slash && node.as_ref().is_some_and(|node| !node.is_directory()) {
            return Some(Err(ENOTDIR));
        }
        Some(Ok(TempPath {
            path,
            mount,
            trailing_slash,
            node,
        }))
    }

    pub(super) fn create(
        &mut self,
        path: &TempPath,
        mode: u16,
        directory: bool,
    ) -> Result<Rc<TempNode>, i32> {
        if self.entries.contains_key(&path.path) {
            return Err(EEXIST);
        }
        if self.allocation.nodes.get() >= MAX_NODES {
            return Err(ENOSPC);
        }
        let node = Rc::new(TempNode::new(
            self.next_inode,
            mode,
            directory,
            self.allocation.clone(),
        ));
        self.next_inode += 1;
        self.entries.insert(path.path.clone(), node.clone());
        if directory {
            let parent = &self.entries[parent(&path.path)];
            parent.links.set(parent.links.get() + 1);
        }
        Ok(node)
    }

    pub(super) fn remove(&mut self, path: &TempPath, directory: bool) -> Result<(), i32> {
        let node = path.node.as_ref().ok_or(ENOENT)?;
        if path.path == path.mount {
            return Err(16); // EBUSY
        }
        match (directory, node.is_directory()) {
            (true, false) => return Err(ENOTDIR),
            (false, true) => return Err(EISDIR),
            _ => {}
        }
        if directory && self.children(&path.path).next().is_some() {
            return Err(ENOTEMPTY);
        }
        self.entries.remove(&path.path);
        node.links.set(0);
        if directory {
            let parent = &self.entries[parent(&path.path)];
            parent.links.set(parent.links.get() - 1);
        }
        Ok(())
    }

    pub(super) fn rename(
        &mut self,
        from: &TempPath,
        to: &TempPath,
        mode: RenameMode,
    ) -> Result<(), i32> {
        let source = from.node.as_ref().ok_or(ENOENT)?;
        if from.mount != to.mount {
            return Err(18); // EXDEV
        }
        if from.path == from.mount || to.path == to.mount {
            return Err(16); // EBUSY
        }
        if mode == RenameMode::NoReplace && to.node.is_some() {
            return Err(EEXIST);
        }
        if from.path == to.path {
            return Ok(());
        }
        if descendant(&from.path, &to.path) || descendant(&to.path, &from.path) {
            return Err(EINVAL);
        }
        let exchange = mode == RenameMode::Exchange;
        let source_dir = source.is_directory();
        let target_dir = to.node.as_ref().is_some_and(|node| node.is_directory());
        if exchange && to.node.is_none() {
            return Err(ENOENT);
        }
        if !exchange {
            if !source_dir && (to.trailing_slash || target_dir) {
                return Err(if target_dir { EISDIR } else { ENOTDIR });
            }
            if to.node.is_some() && source_dir && !target_dir {
                return Err(ENOTDIR);
            }
            if target_dir && self.children(&to.path).next().is_some() {
                return Err(ENOTEMPTY);
            }
        }

        let old_parent = self.entries[parent(&from.path)].clone();
        let new_parent = self.entries[parent(&to.path)].clone();
        let moved = self.detach_subtree(&from.path);
        if exchange {
            let replaced = self.detach_subtree(&to.path);
            self.attach_subtree(&from.path, replaced);
        } else if let Some(replaced) = self.entries.remove(&to.path) {
            replaced.links.set(0);
        }
        self.attach_subtree(&to.path, moved);
        old_parent.links.set(
            old_parent.links.get() - u32::from(source_dir) + u32::from(exchange && target_dir),
        );
        new_parent
            .links
            .set(new_parent.links.get() - u32::from(target_dir) + u32::from(source_dir));
        Ok(())
    }

    fn detach_subtree(&mut self, path: &[u8]) -> Vec<(Vec<u8>, Rc<TempNode>)> {
        let root = self.entries.remove(path).expect("validated temporary path");
        let mut nodes = vec![(Vec::new(), root)];
        if nodes[0].1.is_directory() {
            let prefix = [path, b"/"].concat();
            let descendants: Vec<_> = self
                .entries
                .range(prefix.clone()..)
                .map(|(path, _)| path)
                .take_while(|path| path.starts_with(&prefix))
                .cloned()
                .collect();
            for child in descendants {
                let node = self
                    .entries
                    .remove(&child)
                    .expect("enumerated temporary child");
                nodes.push((child[path.len()..].to_vec(), node));
            }
        }
        nodes
    }

    fn attach_subtree(&mut self, path: &[u8], nodes: Vec<(Vec<u8>, Rc<TempNode>)>) {
        for (suffix, node) in nodes {
            self.entries
                .insert([path, suffix.as_slice()].concat(), node);
        }
    }

    fn children<'a>(&'a self, path: &[u8]) -> impl Iterator<Item = (&'a [u8], &'a TempNode)> + 'a {
        let prefix = [path, b"/"].concat();
        self.entries
            .range(prefix.clone()..)
            .map_while(move |(path, node)| {
                path.strip_prefix(prefix.as_slice())
                    .map(|name| (name, node.as_ref()))
            })
            .filter(|(name, _)| !name.contains(&b'/'))
    }

    pub(super) fn directory(
        &self,
        path: &TempPath,
        root_inode: u64,
    ) -> Result<Vec<DirectoryEntry<'static>>, i32> {
        let node = path.node.as_ref().ok_or(ENOENT)?;
        if !node.is_directory() {
            return Err(ENOTDIR);
        }
        let parent_inode = self
            .entries
            .get(parent(&path.path))
            .map_or(root_inode, |node| node.inode);
        let mut entries = vec![
            DirectoryEntry {
                name: Cow::Borrowed(b"."),
                inode: node.inode,
                kind: u64::from(DIRECTORY >> 12),
            },
            DirectoryEntry {
                name: Cow::Borrowed(b".."),
                inode: parent_inode,
                kind: u64::from(DIRECTORY >> 12),
            },
        ];
        entries.extend(
            self.children(&path.path)
                .map(|(name, child)| DirectoryEntry {
                    name: Cow::Owned(name.to_vec()),
                    inode: child.inode,
                    kind: u64::from(child.mode >> 12),
                }),
        );
        Ok(entries)
    }
}

fn parent(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|&byte| byte == b'/')
        .map_or(b"".as_slice(), |index| &path[..index])
}

fn descendant(path: &[u8], ancestor: &[u8]) -> bool {
    path.strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with(b"/"))
}
