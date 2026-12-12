use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ops::Range;
use std::rc::{Rc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::Timespec;

use crate::guest::shared_memory::{PAGE_SIZE, SharedMemory, SharedPage};

use super::credentials::{EXECUTE, FileIdentity, WRITE};
use super::initramfs::{DirectoryEntry, FileMetadata};
use super::inotify;
use super::run::{FileState, Pipe};

const DIRECTORY: u16 = 0o040000;
const REGULAR: u16 = 0o100000;
const FIFO: u16 = 0o010000;
const SOCKET: u16 = 0o140000;
const SYMLINK: u16 = 0o120000;
const TYPE_MASK: u16 = 0o170000;
const FIRST_INODE: u64 = 1 << 61;
const MAX_NODES: usize = 8192;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const TEMPORARY_MOUNT: &[u8] = b"tmp";
const SHARED_MOUNT: &[u8] = b"dev/shm";

const ENOENT: i32 = 2;
const EIO: i32 = 5;
const EACCES: i32 = 13;
const EPERM: i32 = 1;
const EINVAL: i32 = 22;
const EEXIST: i32 = 17;
const ENOTDIR: i32 = 20;
const EISDIR: i32 = 21;
const ENOSPC: i32 = 28;
const ENOTEMPTY: i32 = 39;
const EFAULT: i32 = 14;

struct Allocation {
    notifications: inotify::Notifications,
    bytes: Cell<usize>,
    nodes: Cell<usize>,
    limit: Cell<usize>,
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

// Only the direct parent and basename change on rename. A watch on an
// ancestor does not receive events for its grandchildren.
struct Location {
    parent: u64,
    name: Box<[u8]>,
}

pub(super) struct TempNode {
    location: RefCell<Option<Location>>,
    inode: u64,
    mode: Cell<u16>,
    owner: Cell<(u32, u32)>,
    links: Cell<u32>,
    modified: Cell<Timespec>,
    bytes: Option<RefCell<FileContents>>,
    link: Option<Vec<u8>>,
    pipe: RefCell<Weak<RefCell<Pipe>>>,
    allocation: Rc<Allocation>,
    locks: RefCell<Vec<FileLock>>,
    flocks: RefCell<Vec<(Weak<FileState>, LockKind)>>,
    memfd: Option<Memfd>,
}

const SEAL_SEAL: u32 = 1;
const SEAL_SHRINK: u32 = 2;
const SEAL_GROW: u32 = 4;
const SEAL_WRITE: u32 = 8;
const SEAL_FUTURE_WRITE: u32 = 16;

struct Memfd {
    name: Vec<u8>,
    seals: Cell<u32>,
    writable_mappings: Cell<usize>,
}

pub(super) struct WritableMapping(Rc<TempNode>);

impl Drop for WritableMapping {
    fn drop(&mut self) {
        if let Some(memfd) = &self.0.memfd {
            memfd
                .writable_mappings
                .set(memfd.writable_mappings.get() - 1);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub(super) enum NodeKind {
    File = REGULAR,
    Directory = DIRECTORY,
    Fifo = FIFO,
    Socket = SOCKET,
    Symlink = SYMLINK,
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
    fn new(
        inode: u64,
        mode: u16,
        owner: (u32, u32),
        kind: NodeKind,
        allocation: Rc<Allocation>,
    ) -> Self {
        allocation.nodes.set(allocation.nodes.get() + 1);
        Self {
            inode,
            location: RefCell::default(),
            mode: Cell::new(kind as u16 | mode),
            owner: Cell::new(owner),
            links: Cell::new(if kind == NodeKind::Directory { 2 } else { 1 }),
            modified: Cell::new(wall_time()),
            bytes: (kind == NodeKind::File).then(|| RefCell::new(FileContents::Inline(Vec::new()))),
            link: None,
            pipe: RefCell::default(),
            allocation,
            locks: RefCell::default(),
            flocks: RefCell::default(),
            memfd: None,
        }
    }

    fn set_location(&self, parent: u64, path: &[u8]) {
        let name = path.rsplit(|&ch| ch == b'/').next().unwrap_or_default();
        self.location.replace(Some(Location {
            parent,
            name: name.into(),
        }));
    }

    fn event_mask(&self, event: u32) -> u32 {
        if self.is_directory() {
            event | inotify::ISDIR
        } else {
            event
        }
    }

    fn notify_parent(&self, event: u32, cookie: u32) {
        if let Some(location) = self.location.borrow().as_ref() {
            self.allocation.notifications.send(
                location.parent,
                self.event_mask(event),
                cookie,
                &location.name,
                self.links.get() == 0,
            );
        }
    }

    pub(super) fn notify(&self, event: u32) {
        let notifications = &self.allocation.notifications;
        if !notifications.active() {
            return;
        }
        self.notify_parent(event, 0);
        notifications.send(self.inode, self.event_mask(event), 0, &[], false);
    }

    fn unlink(&self) {
        self.links.set(0);
        self.allocation
            .notifications
            .send(self.inode, inotify::ATTRIB, 0, &[], false);
    }

    fn moved(&self, parent: u64, path: &[u8]) {
        let notifications = &self.allocation.notifications;
        let cookie = notifications.cookie();
        self.notify_parent(inotify::MOVED_FROM, cookie);
        self.set_location(parent, path);
        self.notify_parent(inotify::MOVED_TO, cookie);
        notifications.send(
            self.inode,
            self.event_mask(inotify::MOVE_SELF),
            0,
            &[],
            false,
        );
    }

    pub(super) fn is_directory(&self) -> bool {
        self.mode.get() & TYPE_MASK == DIRECTORY
    }

    pub(super) fn is_file(&self) -> bool {
        self.bytes.is_some()
    }

    pub(super) fn link(&self) -> Option<&[u8]> {
        self.link.as_deref()
    }

    pub(super) fn is_fifo(&self) -> bool {
        self.mode.get() & TYPE_MASK == FIFO
    }

    pub(super) fn memfd_name(&self) -> Option<&[u8]> {
        self.memfd.as_ref().map(|memfd| memfd.name.as_slice())
    }

    pub(super) fn seals(&self) -> Option<u32> {
        self.memfd.as_ref().map(|memfd| memfd.seals.get())
    }

    pub(super) fn add_seals(&self, seals: u32) -> Result<(), i32> {
        const SUPPORTED: u32 = SEAL_SEAL | SEAL_SHRINK | SEAL_GROW | SEAL_WRITE | SEAL_FUTURE_WRITE;
        let memfd = self.memfd.as_ref().ok_or(EINVAL)?;
        let old = memfd.seals.get();
        if seals & !SUPPORTED != 0 {
            return Err(EINVAL);
        }
        if old & SEAL_SEAL != 0 {
            return Err(EPERM);
        }
        if seals & SEAL_WRITE != 0 && memfd.writable_mappings.get() != 0 {
            return Err(16);
        }
        memfd.seals.set(old | seals);
        Ok(())
    }

    pub(super) fn write_sealed(&self) -> bool {
        self.seals().unwrap_or_default() & (SEAL_WRITE | SEAL_FUTURE_WRITE) != 0
    }

    pub(super) fn writable_mapping(self: &Rc<Self>) -> Option<Rc<WritableMapping>> {
        let memfd = self.memfd.as_ref()?;
        memfd
            .writable_mappings
            .set(memfd.writable_mappings.get() + 1);
        Some(Rc::new(WritableMapping(self.clone())))
    }

    pub(super) fn pipe(&self) -> Rc<RefCell<Pipe>> {
        let mut slot = self.pipe.borrow_mut();
        if let Some(pipe) = slot.upgrade() {
            return pipe;
        }
        let pipe = Rc::default();
        *slot = Rc::downgrade(&pipe);
        pipe
    }

    pub(super) fn flock(&self, owner: &Rc<FileState>, kind: Option<LockKind>) -> Result<(), i32> {
        let mut locks = self.flocks.borrow_mut();
        let owner = Rc::downgrade(owner);
        if locks
            .iter()
            .any(|(entry, held)| entry.ptr_eq(&owner) && Some(*held) == kind)
        {
            return Ok(());
        }
        locks.retain(|(entry, _)| entry.strong_count() != 0 && !entry.ptr_eq(&owner));
        if let Some(kind) = kind {
            if locks
                .iter()
                .any(|(_, held)| *held == LockKind::Write || kind == LockKind::Write)
            {
                return Err(11);
            }
            locks.push((owner, kind));
        }
        Ok(())
    }

    pub(super) fn metadata(&self) -> FileMetadata {
        let data = self.bytes.as_ref().map(RefCell::borrow);
        FileMetadata {
            inode: self.inode,
            mode: self.mode.get(),
            owner: self.owner.get(),
            links: self.links.get(),
            device: 0,
            modified: self.modified.get(),
            size: data.as_deref().map_or_else(
                || self.link.as_ref().map_or(0, |link| link.len() as u64),
                |data| data.len() as u64,
            ),
            allocated_blocks: match data.as_deref() {
                Some(FileContents::Shared(file)) => {
                    Some(file.pages.len() as u64 * (PAGE_SIZE / 512) as u64)
                }
                _ => None,
            },
        }
    }

    pub(super) fn seek_extent(&self, offset: u64, seek_data: bool) -> Option<u64> {
        let data = self.bytes.as_ref()?.borrow();
        let size = data.len() as u64;
        if offset >= size {
            return None;
        }
        let FileContents::Shared(file) = &*data else {
            return Some(if seek_data { offset } else { size });
        };
        // Written zeros are data. A hole has no page, so skip it via the index.
        let page = offset as usize / PAGE_SIZE;
        let mut allocated = file.pages.range(page..).map(|(&index, _)| index);
        if seek_data {
            return Some(offset.max((allocated.next()? * PAGE_SIZE) as u64));
        }
        let mut hole = page;
        for index in allocated {
            if index != hole {
                break;
            }
            hole += 1;
        }
        Some((hole.saturating_mul(PAGE_SIZE) as u64).clamp(offset, size))
    }

    pub(super) fn allows(&self, identity: FileIdentity<'_>, access: u16) -> bool {
        identity.permits(self.mode.get(), self.owner.get(), access)
    }

    pub(super) fn change_mode(&self, identity: FileIdentity<'_>, mode: u16) -> Result<(), i32> {
        if identity.uid != 0 && identity.uid != self.owner.get().0 {
            return Err(EPERM);
        }
        let mode = if identity.uid != 0 && !identity.in_group(self.owner.get().1) {
            mode & !0o2000
        } else {
            mode
        };
        self.mode.set((self.mode.get() & !0o7777) | (mode & 0o7777));
        self.notify(inotify::ATTRIB);
        Ok(())
    }

    pub(super) fn change_owner(
        &self,
        identity: FileIdentity<'_>,
        uid: u32,
        gid: u32,
    ) -> Result<(), i32> {
        let old = self.owner.get();
        let uid = if uid == u32::MAX { old.0 } else { uid };
        let gid = if gid == u32::MAX { old.1 } else { gid };
        if identity.uid != 0
            && (identity.uid != old.0 || uid != old.0 || gid != old.1 && !identity.in_group(gid))
        {
            return Err(EPERM);
        }
        if (uid, gid) != old && !self.is_directory() {
            self.mode.set(self.mode.get() & !0o6000);
        }
        self.owner.set((uid, gid));
        self.notify(inotify::ATTRIB);
        Ok(())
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

    pub(super) fn write_room(&self, offset: u64) -> Result<u64, i32> {
        let size = self.metadata().size;
        if self.write_sealed() {
            return Err(EPERM);
        }
        if self.seals().unwrap_or_default() & SEAL_GROW != 0 {
            return size
                .checked_sub(offset)
                .filter(|&room| room != 0)
                .ok_or(EPERM);
        }
        let room = self.allocation.limit.get() - self.allocation.bytes.get();
        Ok(size.saturating_add(room as u64).saturating_sub(offset))
    }

    pub(super) fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<(), i32> {
        let offset = usize::try_from(offset).map_err(|_| ENOSPC)?;
        let end = offset.checked_add(bytes.len()).ok_or(ENOSPC)?;
        let mut data = self.bytes.as_ref().ok_or(EISDIR)?.borrow_mut();
        let old = data.len();
        let size = end.max(old);
        if self.write_sealed() || end > old && self.seals().unwrap_or_default() & SEAL_GROW != 0 {
            return Err(EPERM);
        }
        self.check_growth(old, size)?;
        match &mut *data {
            FileContents::Inline(data) => {
                Self::resize_inline(data, size)?;
                data[offset..end].copy_from_slice(bytes);
            }
            FileContents::Shared(data) => data.write_at(offset, bytes)?,
        }
        self.account_resize(old, size);
        if !bytes.is_empty() {
            self.modified.set(wall_time());
            self.notify(inotify::MODIFY);
        }
        Ok(())
    }

    pub(super) fn truncate(&self, size: u64) -> Result<(), i32> {
        let size = usize::try_from(size).map_err(|_| ENOSPC)?;
        let mut data = self.bytes.as_ref().ok_or(EISDIR)?.borrow_mut();
        let old = data.len();
        let seals = self.seals().unwrap_or_default();
        if size < old && seals & SEAL_SHRINK != 0 || size > old && seals & SEAL_GROW != 0 {
            return Err(EPERM);
        }
        self.check_growth(old, size)?;
        match &mut *data {
            FileContents::Inline(data) => Self::resize_inline(data, size)?,
            FileContents::Shared(data) => data.truncate(size)?,
        }
        self.account_resize(old, size);
        self.modified.set(wall_time());
        self.notify(inotify::MODIFY);
        Ok(())
    }

    fn check_growth(&self, old: usize, size: usize) -> Result<(), i32> {
        if size.saturating_sub(old) > self.allocation.limit.get() - self.allocation.bytes.get() {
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

fn wall_time() -> Timespec {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| Timespec::try_from(elapsed).ok())
        .unwrap_or_default()
}

impl Drop for TempNode {
    fn drop(&mut self) {
        if self.links.get() == 0 && self.location.get_mut().is_some() {
            self.allocation
                .notifications
                .send(self.inode, inotify::DELETE_SELF, 0, &[], false);
        }
        self.allocation.nodes.set(self.allocation.nodes.get() - 1);
        if let Some(data) = &mut self.bytes {
            self.allocation
                .bytes
                .set(self.allocation.bytes.get() - data.get_mut().len());
        }
        if let Some(link) = &self.link {
            self.allocation
                .bytes
                .set(self.allocation.bytes.get() - link.len());
        }
    }
}

pub(super) struct TempPath {
    pub(super) path: Vec<u8>,
    pub(super) mount: &'static [u8],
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
    memory: Option<Rc<SharedMemory>>,
}

impl Default for TmpFs {
    fn default() -> Self {
        let allocation = Rc::new(Allocation {
            notifications: inotify::Notifications::default(),
            bytes: Cell::new(0),
            nodes: Cell::new(0),
            limit: Cell::new(MAX_BYTES),
        });
        let entries = [TEMPORARY_MOUNT, SHARED_MOUNT]
            .into_iter()
            .enumerate()
            .map(|(index, mount)| {
                let root = Rc::new(TempNode::new(
                    FIRST_INODE + index as u64,
                    0o1777,
                    (0, 0),
                    NodeKind::Directory,
                    allocation.clone(),
                ));
                (mount.to_vec(), root)
            })
            .collect();
        Self {
            entries,
            allocation,
            next_inode: FIRST_INODE + 2,
            memory: None,
        }
    }
}

impl TmpFs {
    pub(super) fn notifications(&self) -> &inotify::Notifications {
        &self.allocation.notifications
    }

    pub(super) fn use_budget(&mut self, memory: Rc<SharedMemory>, bytes: u64) {
        self.allocation
            .limit
            .set(usize::try_from(bytes).unwrap_or(usize::MAX));
        self.memory = Some(memory);
    }

    pub(super) fn memfd(
        &mut self,
        name: Vec<u8>,
        owner: (u32, u32),
        sealing: bool,
    ) -> Result<Rc<TempNode>, i32> {
        let mut node = self.anonymous_file(owner)?;
        node.memfd = Some(Memfd {
            name,
            seals: Cell::new(if sealing { 0 } else { SEAL_SEAL }),
            writable_mappings: Cell::default(),
        });
        Ok(Rc::new(node))
    }

    pub(super) fn shared_anonymous(
        &mut self,
        memory: &Rc<SharedMemory>,
        owner: (u32, u32),
        size: u64,
    ) -> Result<Rc<TempNode>, i32> {
        let node = self.anonymous_file(owner)?;
        node.share(memory)?;
        node.truncate(size)?;
        Ok(Rc::new(node))
    }

    fn anonymous_file(&mut self, owner: (u32, u32)) -> Result<TempNode, i32> {
        if self.allocation.nodes.get() >= MAX_NODES {
            return Err(ENOSPC);
        }
        let node = TempNode::new(
            self.next_inode,
            0o777,
            owner,
            NodeKind::File,
            self.allocation.clone(),
        );
        self.next_inode += 1;
        node.links.set(0);
        if let Some(memory) = &self.memory {
            node.share(memory)?;
        }
        Ok(node)
    }

    pub(super) fn path_of(&self, node: &TempNode) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|(_, entry)| entry.inode == node.inode)
            .map(|(path, _)| path.as_slice())
    }

    pub(super) fn at(&self, path: &[u8]) -> Option<(&'static [u8], Option<&Rc<TempNode>>)> {
        let mount = [TEMPORARY_MOUNT, SHARED_MOUNT]
            .into_iter()
            .find(|mount| path == *mount || descendant(path, mount))?;
        Some((mount, self.entries.get(path)))
    }

    pub(super) fn symlink(
        &mut self,
        path: &TempPath,
        target: Vec<u8>,
        identity: FileIdentity<'_>,
    ) -> Result<(), i32> {
        if path.trailing_slash && path.node.is_none() {
            return Err(ENOENT);
        }
        let Some(bytes) = self.allocation.bytes.get().checked_add(target.len()) else {
            return Err(ENOSPC);
        };
        if bytes > self.allocation.limit.get() {
            return Err(ENOSPC);
        }
        self.create_node(path, 0o777, NodeKind::Symlink, Some(target), identity)?;
        self.allocation.bytes.set(bytes);
        Ok(())
    }

    pub(super) fn create(
        &mut self,
        path: &TempPath,
        mode: u16,
        kind: NodeKind,
        identity: FileIdentity<'_>,
    ) -> Result<Rc<TempNode>, i32> {
        self.create_node(path, mode, kind, None, identity)
    }

    fn create_node(
        &mut self,
        path: &TempPath,
        mut mode: u16,
        kind: NodeKind,
        target: Option<Vec<u8>>,
        identity: FileIdentity<'_>,
    ) -> Result<Rc<TempNode>, i32> {
        if self.entries.contains_key(&path.path) {
            return Err(EEXIST);
        }
        if self.allocation.nodes.get() >= MAX_NODES {
            return Err(ENOSPC);
        }
        let directory_parent = self.writable_parent(path, identity, false)?;
        let gid = if directory_parent.mode.get() & 0o2000 != 0 {
            if kind == NodeKind::Directory {
                mode |= 0o2000;
            }
            directory_parent.owner.get().1
        } else {
            identity.gid
        };
        let mut node = TempNode::new(
            self.next_inode,
            mode,
            (identity.uid, gid),
            kind,
            self.allocation.clone(),
        );
        if let Some(memory) = &self.memory
            && kind == NodeKind::File
        {
            node.share(memory)?;
        }
        node.link = target;
        node.set_location(directory_parent.inode, &path.path);
        let node = Rc::new(node);
        self.next_inode += 1;
        self.entries.insert(path.path.clone(), node.clone());
        node.notify_parent(inotify::CREATE, 0);
        if kind == NodeKind::Directory {
            let parent = &self.entries[parent(&path.path)];
            parent.links.set(parent.links.get() + 1);
        }
        Ok(node)
    }

    pub(super) fn remove(
        &mut self,
        path: &TempPath,
        directory: bool,
        identity: FileIdentity<'_>,
    ) -> Result<(), i32> {
        let node = path.node.as_ref().ok_or(ENOENT)?;
        if path.path == path.mount {
            return Err(16); // EBUSY
        }
        self.writable_parent(path, identity, true)?;
        match (directory, node.is_directory()) {
            (true, false) => return Err(ENOTDIR),
            (false, true) => return Err(EISDIR),
            _ => {}
        }
        if directory && self.children(&path.path).next().is_some() {
            return Err(ENOTEMPTY);
        }
        self.entries.remove(&path.path);
        node.notify_parent(inotify::DELETE, 0);
        node.unlink();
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
        identity: FileIdentity<'_>,
    ) -> Result<(), i32> {
        let source = from.node.as_ref().ok_or(ENOENT)?;
        if from.mount != to.mount {
            return Err(18); // EXDEV
        }
        if from.path == from.mount || to.path == to.mount {
            return Err(16); // EBUSY
        }
        self.writable_parent(from, identity, true)?;
        self.writable_parent(to, identity, true)?;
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
            replaced.unlink();
        }
        self.attach_subtree(&to.path, moved);
        source.moved(new_parent.inode, &to.path);
        if exchange && let Some(target) = &to.node {
            target.moved(old_parent.inode, &from.path);
        }
        old_parent.links.set(
            old_parent.links.get() - u32::from(source_dir) + u32::from(exchange && target_dir),
        );
        new_parent
            .links
            .set(new_parent.links.get() - u32::from(target_dir) + u32::from(source_dir));
        Ok(())
    }

    fn writable_parent(
        &self,
        path: &TempPath,
        identity: FileIdentity<'_>,
        replace: bool,
    ) -> Result<&TempNode, i32> {
        let parent = &self.entries[parent(&path.path)];
        if !parent.allows(identity, WRITE | EXECUTE) {
            return Err(EACCES);
        }
        if replace
            && parent.mode.get() & 0o1000 != 0
            && identity.uid != 0
            && identity.uid != parent.owner.get().0
            && path
                .node
                .as_ref()
                .is_some_and(|node| node.owner.get().0 != identity.uid)
        {
            return Err(EPERM);
        }
        Ok(parent)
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
                    kind: u64::from(child.mode.get() >> 12),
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

#[test]
fn sparse_extents_follow_allocations_and_truncation() -> Result<(), i32> {
    use crate::guest::memory_budget::MemoryBudget;

    let page = PAGE_SIZE as u64;
    let size = 64 * 1024 * 1024 - 3;
    let budget = MemoryBudget::new(size + 3);
    let memory = SharedMemory::with_budget(budget.clone());
    let mut fs = TmpFs::default();
    fs.use_budget(memory.clone(), size + 3);
    let file = fs.shared_anonymous(&memory, (0, 0), size)?;
    assert_eq!(file.metadata().allocated_blocks, Some(0));
    assert_eq!(file.seek_extent(13, true), None);
    assert_eq!(file.seek_extent(13, false), Some(13));
    assert_eq!(budget.used(), 0);

    file.write_at(3 * page - 1, &[0, 0])?;
    file.write_at(size - 1, b"x")?;
    assert_eq!(file.metadata().allocated_blocks, Some(3 * page / 512));
    assert_eq!(file.seek_extent(0, true), Some(2 * page));
    assert_eq!(file.seek_extent(2 * page + 1, true), Some(2 * page + 1));
    assert_eq!(file.seek_extent(2 * page + 1, false), Some(4 * page));
    assert_eq!(file.seek_extent(4 * page, true), Some(size + 3 - page));
    assert_eq!(file.seek_extent(size - 1, false), Some(size));
    assert_eq!(file.seek_extent(size, true), None);
    assert_eq!(file.seek_extent(size, false), None);
    assert_eq!(budget.used(), 3 * page);

    file.truncate(2 * page + 5)?;
    assert_eq!(file.metadata().allocated_blocks, Some(page / 512));
    assert_eq!(file.seek_extent(2 * page, false), Some(2 * page + 5));
    file.truncate(0)?;
    assert_eq!(file.metadata().allocated_blocks, Some(0));
    assert_eq!(budget.used(), 0);
    Ok(())
}
