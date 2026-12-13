mod access;
mod allocation;
pub(super) use access::{OpenNode, TextFile};
pub(super) use allocation::AllocationMode;
mod image;
mod mounted;
pub(super) use image::ImageFile;
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::{Rc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::Timespec;

use crate::guest::shared_memory::{PAGE_SIZE, SharedMemory, SharedPage};

use super::credentials::{EXECUTE, FileIdentity, WRITE};
use super::initramfs::{DirectoryEntry, FileMetadata, Filesystem};
use super::inotify;
use super::run::Pipe;

const DIRECTORY: u16 = 0o040000;
const REGULAR: u16 = 0o100000;
const FIFO: u16 = 0o010000;
const SOCKET: u16 = 0o140000;
const SYMLINK: u16 = 0o120000;
const TYPE_MASK: u16 = 0o170000;
const FIRST_INODE: u64 = 1 << 61;
// Metadata also consumes memory for empty files. Bound the number of
// names independently even when the guest has a very large page budget.
const MAX_NODES: usize = 256 * 1024;
const MAX_BYTES: usize = 64 * 1024 * 1024;
// Keep metadata bounded even when the guest's sparse file budget is large.
const MAX_XATTR_BYTES: usize = 4 * 1024 * 1024;
const XATTR_ENTRY_COST: usize = 128;
const MAX_INODE_XATTRS: usize = 128;
const MAX_INODE_XATTR_VALUES: usize = 128 * 1024;
pub(super) const XATTR_CREATE: u64 = 1;
pub(super) const XATTR_REPLACE: u64 = 2;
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
const ENODATA: i32 = 61;

struct Allocation {
    notifications: inotify::Notifications,
    shrinks: RefCell<Vec<FileShrink>>,
    bytes: Cell<usize>,
    xattr_bytes: Cell<usize>,
    nodes: Cell<usize>,
    names: Cell<usize>,
    limit: Cell<usize>,
}

// Consume these before resuming any guest task. Even an immediate extension
// of the same file must not resurrect discarded private pages.
#[derive(Clone, Copy)]
pub(super) struct FileShrink {
    pub(super) key: (u32, u64),
    pub(super) size: u64,
}

// Only the direct parent and basename change on rename. A watch on an
// ancestor does not receive events for its grandchildren.
struct Location {
    parent: Weak<TempNode>,
    parent_inode: u64,
    name: Box<[u8]>,
    deleted: bool,
}

// A descriptor keeps the particular name it opened, even after unlink.
// Hard links have separate locations and share all inode state.
pub(super) struct TempNode {
    location: RefCell<Option<Location>>,
    shared: Rc<TempInode>,
}

impl std::ops::Deref for TempNode {
    type Target = TempInode;

    fn deref(&self) -> &Self::Target {
        &self.shared
    }
}

pub(super) struct TempInode {
    mounted: Option<Box<mounted::Mounted>>,
    // As in Linux i_writecount, writers are positive and executors negative.
    write_count: Cell<isize>,
    mapped_private: Cell<bool>,
    filesystem: Filesystem,
    ever_named: Cell<bool>,
    linkable: Cell<bool>,
    inode: u64,
    mode: Cell<u16>,
    owner: Cell<(u32, u32)>,
    links: Cell<u32>,
    accessed: Cell<Timespec>,
    modified: Cell<Timespec>,
    changed: Cell<Timespec>,
    xattrs: RefCell<BTreeMap<Box<[u8]>, Box<[u8]>>>,
    bytes: Option<RefCell<FileContents>>,
    link: Option<Vec<u8>>,
    pipe: RefCell<Weak<RefCell<Pipe>>>,
    allocation: Rc<Allocation>,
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
    // The image already accounts for its immutable extent. Additional logical
    // size uses the writable quota. SharedMemory charges each resident page.
    fn writable_len(&self) -> usize {
        match self {
            Self::Inline(data) => data.len(),
            Self::Shared(file) => file.len - file.lower_len(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Inline(data) => data.len(),
            Self::Shared(data) => data.len,
        }
    }
}

// A newly preallocated shmem page counts towards st_blocks but is a
// hole to SEEK_DATA and mincore until initialized.
struct FilePage {
    page: Rc<SharedPage>,
    reserved: bool,
}

struct SharedFile {
    lower: Option<Box<ImageFile>>,
    holes: Vec<std::ops::Range<usize>>,
    memory: Rc<SharedMemory>,
    pages: BTreeMap<usize, FilePage>,
    len: usize,
}

impl SharedFile {
    fn from_bytes(memory: &Rc<SharedMemory>, bytes: &[u8]) -> Result<Self, i32> {
        let mut file = Self {
            lower: None,
            holes: Vec::new(),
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

    fn lower_len(&self) -> usize {
        self.lower.as_ref().map_or(0, |source| source.len)
    }

    fn new_page(&self, index: usize) -> Result<FilePage, i32> {
        let mut page = self
            .memory
            .allocate()
            .map_err(|error| error.raw_os_error())?;
        let offset = index * PAGE_SIZE;
        if let Some(lower) = &self.lower
            && self.image_page(index)
        {
            let mut data = [0; PAGE_SIZE];
            lower.read(offset, &mut data)?;
            Rc::get_mut(&mut page)
                .ok_or(EIO)?
                .load_image(&data)
                .map_err(|_| EIO)?;
        }
        Ok(FilePage {
            page,
            reserved: false,
        })
    }

    fn allocate_page(&mut self, index: usize) -> Result<&Rc<SharedPage>, i32> {
        if !self.pages.contains_key(&index) {
            let page = self.new_page(index)?;
            self.pages.insert(index, page);
        }
        let entry = self.pages.get_mut(&index).ok_or(EIO)?;
        entry.reserved = false;
        Ok(&entry.page)
    }

    fn read_at(&self, mut offset: usize, mut output: &mut [u8]) -> Result<usize, i32> {
        if self.pages.is_empty()
            && self.holes.is_empty()
            && let Some(lower) = &self.lower
        {
            match lower.read(offset, output) {
                Ok(()) => return Ok(output.len()),
                // Keep a single read on the fast path. On a late error,
                // retry page by page to identify the readable prefix.
                Err(EIO) if output.len() > PAGE_SIZE - offset % PAGE_SIZE => {}
                Err(error) => return Err(error),
            }
        }
        let mut copied = 0;
        while !output.is_empty() {
            let page_offset = offset % PAGE_SIZE;
            let count = output.len().min(PAGE_SIZE - page_offset);
            let chunk = &mut output[..count];
            let result = if let Some(entry) = self.pages.get(&(offset / PAGE_SIZE)) {
                entry.page.read(page_offset, chunk).map_err(|_| EIO)
            } else if let Some(lower) = &self.lower
                && self.image_page(offset / PAGE_SIZE)
            {
                lower.read(offset, chunk)
            } else {
                chunk.fill(0);
                Ok(())
            };
            if let Err(error) = result {
                return if copied == 0 { Err(error) } else { Ok(copied) };
            }
            copied += count;
            offset += count;
            output = &mut output[count..];
        }
        Ok(copied)
    }

    fn missing_pages(&self, pages: std::ops::Range<usize>) -> Result<Vec<(usize, FilePage)>, i32> {
        let mut missing = Vec::new();
        for index in pages {
            if !self.pages.contains_key(&index) {
                missing.push((index, self.new_page(index)?));
            }
        }
        Ok(missing)
    }

    fn write_at(&mut self, mut offset: usize, mut input: &[u8]) -> Result<(), i32> {
        let end = offset + input.len();
        let missing = self.missing_pages(offset / PAGE_SIZE..end.div_ceil(PAGE_SIZE))?;
        self.pages.extend(missing);
        while !input.is_empty() {
            let page_offset = offset % PAGE_SIZE;
            let count = input.len().min(PAGE_SIZE - page_offset);
            let entry = self.pages.get_mut(&(offset / PAGE_SIZE)).ok_or(EIO)?;
            entry
                .page
                .write(page_offset, &input[..count])
                .map_err(|_| EIO)?;
            entry.reserved = false;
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
                && let Some(entry) = self.pages.get(&(len / PAGE_SIZE))
            {
                entry
                    .page
                    .write(tail, &[0; PAGE_SIZE][tail..])
                    .map_err(|_| EIO)?;
            }
            // A later extension must expose zeros, not discarded lower bytes.
            if let Some(lower) = &mut self.lower {
                lower.len = lower.len.min(len);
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
        filesystem: Filesystem,
        inode: u64,
        mode: u16,
        owner: (u32, u32),
        kind: NodeKind,
        allocation: Rc<Allocation>,
    ) -> Self {
        allocation.nodes.set(allocation.nodes.get() + 1);
        let now = wall_time();
        let shared = Rc::new(TempInode {
            mounted: None,
            write_count: Cell::new(0),
            mapped_private: Cell::new(false),
            filesystem,
            inode,
            ever_named: Cell::new(false),
            linkable: Cell::new(false),
            mode: Cell::new(kind as u16 | mode),
            owner: Cell::new(owner),
            links: Cell::new(if kind == NodeKind::Directory { 2 } else { 1 }),
            accessed: Cell::new(now),
            modified: Cell::new(now),
            changed: Cell::new(now),
            xattrs: RefCell::default(),
            bytes: (kind == NodeKind::File).then(|| RefCell::new(FileContents::Inline(Vec::new()))),
            link: None,
            pipe: RefCell::default(),
            allocation,
            memfd: None,
        });
        Self::entry(shared)
    }

    fn entry(shared: Rc<TempInode>) -> Self {
        let names = &shared.allocation.names;
        names.set(names.get() + 1);
        Self {
            location: RefCell::default(),
            shared,
        }
    }

    fn set_location(&self, parent: &Rc<TempNode>, path: &[u8]) {
        self.ever_named.set(true);
        self.location.replace(Some(Location {
            parent: Rc::downgrade(parent),
            parent_inode: parent.inode,
            name: basename(path).into(),
            deleted: false,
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
                location.parent_inode,
                self.event_mask(event),
                cookie,
                &location.name,
                location.deleted,
            );
        }
    }

    pub(super) fn notify(&self, event: u32) {
        let notifications = &self.allocation.notifications;
        if !notifications.active() {
            return;
        }
        self.notify_parent(event, 0);
        self.notify_inode(event);
    }

    pub(super) fn notify_inode(&self, event: u32) {
        self.allocation
            .notifications
            .send(self.inode, self.event_mask(event), 0, &[], false);
    }

    fn unlink(&self, now: Timespec) {
        if let Some(location) = self.location.borrow_mut().as_mut() {
            location.deleted = true;
        }
        self.links.set(if self.is_directory() {
            0
        } else {
            self.links.get() - 1
        });
        self.changed.set(now);
        self.allocation
            .notifications
            .send(self.inode, inotify::ATTRIB, 0, &[], false);
    }

    fn moved(&self, parent: &Rc<TempNode>, path: &[u8], now: Timespec) {
        self.changed.set(now);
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

    pub(super) fn unlinked_directory(&self) -> bool {
        self.is_directory() && self.links.get() == 0
    }

    pub(super) fn former_parent(&self) -> Option<Rc<TempNode>> {
        self.location.borrow().as_ref()?.parent.upgrade()
    }

    pub(super) fn is_directory(&self) -> bool {
        self.mode.get() & TYPE_MASK == DIRECTORY
    }

    pub(super) fn can_read_nowait(&self) -> bool {
        self.mounted.is_none()
            && self
                .bytes
                .as_ref()
                .is_some_and(|bytes| match &*bytes.borrow() {
                    FileContents::Inline(_) => true,
                    FileContents::Shared(file) => {
                        file.lower.is_none() && file.memory.is_memory_backed()
                    }
                })
    }

    pub(super) fn is_file(&self) -> bool {
        self.mode.get() & TYPE_MASK == REGULAR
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

    pub(super) fn pipe(self: &Rc<Self>) -> Rc<RefCell<Pipe>> {
        let mut slot = self.pipe.borrow_mut();
        if let Some(pipe) = slot.upgrade() {
            return pipe;
        }
        let pipe = Rc::new(RefCell::new(Pipe::fifo(self.clone())));
        *slot = Rc::downgrade(&pipe);
        pipe
    }

    // For a host mount this is the pathname lookup snapshot. Operations on
    // open descriptors that depend on the size must call content_size().
    pub(super) fn metadata(&self) -> FileMetadata {
        let data = self.bytes.as_ref().map(RefCell::borrow);
        FileMetadata {
            filesystem: self.filesystem,
            inode: self.inode,
            mode: self.mode.get(),
            owner: self.owner.get(),
            links: self.links.get(),
            device: 0,
            accessed: self.accessed.get(),
            modified: self.modified.get(),
            changed: self.changed.get(),
            size: if let Some(mount) = &self.mounted {
                mount.size
            } else {
                data.as_deref().map_or_else(
                    || self.link.as_ref().map_or(0, |link| link.len() as u64),
                    |data| data.len() as u64,
                )
            },
            allocated_blocks: match data.as_deref() {
                Some(FileContents::Shared(file)) => {
                    Some(file.allocated_pages() as u64 * (PAGE_SIZE / 512) as u64)
                }
                _ => None,
            },
        }
    }

    pub(super) fn content_size(&self) -> Result<u64, i32> {
        if let Some(mount) = &self.mounted {
            return mount.size();
        }
        Ok(self.metadata().size)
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
        file.seek(offset as usize, seek_data)
            .map(|position| position as u64)
    }

    pub(super) fn allows(&self, identity: FileIdentity<'_>, access: u16) -> bool {
        identity.permits(self.mode.get(), self.owner.get(), access)
    }

    fn record_modification(&self, now: Timespec) {
        self.modified.set(now);
        self.changed.set(now);
    }

    pub(super) fn mapped_write(&self) {
        // Stores through mmap change timestamps without an IN_MODIFY event.
        self.record_modification(wall_time());
    }

    pub(super) fn set_times(&self, access: Option<Timespec>, modification: Option<Timespec>) {
        // Linux fsnotify_change selects the event from the requested attributes,
        // even when the explicit timestamps already match the inode.
        let event = match (access, modification) {
            (None, None) => return,
            (Some(_), None) => inotify::ACCESS,
            (None, Some(_)) => inotify::MODIFY,
            (Some(_), Some(_)) => inotify::ATTRIB,
        };
        if let Some(time) = access {
            self.accessed.set(time);
        }
        if let Some(time) = modification {
            self.modified.set(time);
        }
        self.changed.set(wall_time());
        self.notify(event);
    }

    pub(super) fn list_xattrs(&self) -> Vec<u8> {
        let mut list = Vec::new();
        for name in self.xattrs.borrow().keys() {
            list.extend_from_slice(name);
            list.push(0);
        }
        list
    }

    pub(super) fn get_xattr(&self, name: &[u8]) -> Result<Vec<u8>, i32> {
        self.xattrs
            .borrow()
            .get(name)
            .map(|value| value.to_vec())
            .ok_or(ENODATA)
    }

    pub(super) fn change_xattr(
        &self,
        name: Vec<u8>,
        value: Option<Vec<u8>>,
        flags: u64,
    ) -> Result<(), i32> {
        self.check_metadata_change()?;
        let mut attrs = self.xattrs.borrow_mut();
        let existing = attrs.get(name.as_slice());
        if existing.is_some() && flags & XATTR_CREATE != 0 {
            return Err(EEXIST);
        }
        if existing.is_none() && (value.is_none() || flags & XATTR_REPLACE != 0) {
            return Err(ENODATA);
        }
        let overhead = XATTR_ENTRY_COST + name.len();
        let old = existing.map_or(0, |bytes| overhead + bytes.len());
        let new = value.as_ref().map_or(0, |bytes| overhead + bytes.len());
        let total = self.allocation.xattr_bytes.get() - old + new;
        if total > MAX_XATTR_BYTES {
            return Err(ENOSPC);
        }
        self.check_growth(old, new)?;
        if let Some(bytes) = value {
            // Bound per-inode count and value bytes as in Linux simple_xattr_limits.
            // With 255-byte names the entire name list also fits in 64 KiB.
            let used = attrs.values().map(|v| v.len()).sum::<usize>();
            let retained = used - existing.map_or(0, |v| v.len());
            if (existing.is_none() && attrs.len() >= MAX_INODE_XATTRS)
                || retained + bytes.len() > MAX_INODE_XATTR_VALUES
            {
                return Err(ENOSPC);
            }
            attrs.insert(name.into_boxed_slice(), bytes.into_boxed_slice());
        } else {
            attrs.remove(name.as_slice());
        }
        self.allocation.xattr_bytes.set(total);
        self.account_resize(old, new);
        self.changed.set(wall_time());
        self.notify(inotify::ATTRIB);
        Ok(())
    }

    pub(super) fn change_mode(&self, identity: FileIdentity<'_>, mode: u16) -> Result<(), i32> {
        if identity.uid != 0 && identity.uid != self.owner.get().0 {
            return Err(EPERM);
        }
        let mode = if let Some(mount) = &self.mounted {
            mount.entry.chmod(mount.opened.get(), mode)?;
            mode & 0o777
        } else if identity.uid != 0 && !identity.in_group(self.owner.get().1) {
            mode & !0o2000
        } else {
            mode
        };
        self.mode.set((self.mode.get() & !0o7777) | (mode & 0o7777));
        self.changed.set(wall_time());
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
        if let Some(mount) = &self.mounted {
            mount.entry.check_write()?;
            // Ownership is virtual. Never change the host user or group.
            return if (uid, gid) == old && (identity.uid == 0 || identity.uid == old.0) {
                Ok(())
            } else {
                Err(EPERM)
            };
        }
        if identity.uid != 0
            && (identity.uid != old.0 || uid != old.0 || gid != old.1 && !identity.in_group(gid))
        {
            return Err(EPERM);
        }
        // Linux applies the setid rules even for a successful no-op chown.
        if !self.is_directory() {
            self.drop_setid(identity);
        }
        self.owner.set((uid, gid));
        self.changed.set(wall_time());
        self.notify(inotify::ATTRIB);
        Ok(())
    }

    pub(super) fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<usize, i32> {
        if let Some(mount) = &self.mounted {
            return mount.opened.get().ok_or(9)?.read(offset, output);
        }
        let data = self.bytes.as_ref().ok_or(EISDIR)?.borrow();
        let start = offset.min(data.len() as u64) as usize;
        let count = (data.len() - start).min(output.len());
        match &*data {
            FileContents::Inline(data) => {
                output[..count].copy_from_slice(&data[start..start + count]);
            }
            FileContents::Shared(data) => return data.read_at(start, &mut output[..count]),
        }
        Ok(count)
    }

    pub(super) fn write_room(&self, offset: u64) -> Result<u64, i32> {
        if let Some(mount) = &self.mounted {
            mount.entry.check_write()?;
            return Ok((i64::MAX as u64).saturating_sub(offset));
        }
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

    fn drop_setid(&self, identity: FileIdentity<'_>) {
        let mode = self.mode.get();
        if mode & 0o6000 == 0 {
            return;
        }
        // As in setattr_should_drop_sgid, a non-executable group bit may
        // survive if the caller belongs to the file's group.
        let clear_group =
            mode & 0o010 != 0 || (identity.uid != 0 && !identity.in_group(self.owner.get().1));
        self.mode
            .set(mode & if clear_group { !0o6000 } else { !0o4000 });
    }

    pub(super) fn write_at(
        &self,
        identity: FileIdentity<'_>,
        offset: u64,
        bytes: &[u8],
    ) -> Result<usize, i32> {
        if let Some(mount) = &self.mounted {
            return mount.opened.get().ok_or(9)?.write(offset, bytes);
        }
        let offset = usize::try_from(offset).map_err(|_| ENOSPC)?;
        let end = offset.checked_add(bytes.len()).ok_or(ENOSPC)?;
        let mut data = self.bytes.as_ref().ok_or(EISDIR)?.borrow_mut();
        let old = data.len();
        let old_charge = data.writable_len();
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
        self.account_resize(old_charge, data.writable_len());
        if !bytes.is_empty() {
            if identity.uid != 0 {
                self.drop_setid(identity);
            }
            self.record_modification(wall_time());
            self.notify(inotify::MODIFY);
        }
        Ok(bytes.len())
    }

    pub(super) fn truncate(&self, identity: FileIdentity<'_>, size: u64) -> Result<(), i32> {
        self.truncate_inner(identity, size, true)
    }

    pub(super) fn truncate_by_path(
        &self,
        identity: FileIdentity<'_>,
        size: u64,
    ) -> Result<(), i32> {
        // Unlike ftruncate and O_TRUNC, vfs_truncate does not explicitly
        // request mtime and ctime updates when the size stays the same.
        self.truncate_inner(identity, size, false)
    }

    pub(super) fn mark_private_mapping(&self) {
        self.mapped_private.set(true);
    }

    fn file_shrunk(&self, size: u64) {
        // Separately opened host files have distinct TempInodes.
        if self.mapped_private.get() || self.mounted.is_some() {
            self.allocation.shrinks.borrow_mut().push(FileShrink {
                key: self.lock_key(),
                size,
            });
        }
    }

    fn truncate_inner(
        &self,
        identity: FileIdentity<'_>,
        size: u64,
        touch_unchanged: bool,
    ) -> Result<(), i32> {
        if self.text_busy() {
            return Err(26); // ETXTBSY
        }
        if let Some(mount) = &self.mounted {
            let old = mount.size()?;
            mount.truncate(size)?;
            if size < old {
                self.file_shrunk(size);
            }
            return Ok(());
        }
        let size = usize::try_from(size).map_err(|_| ENOSPC)?;
        let mut data = self.bytes.as_ref().ok_or(EISDIR)?.borrow_mut();
        let old = data.len();
        let old_charge = data.writable_len();
        let seals = self.seals().unwrap_or_default();
        if size < old && seals & SEAL_SHRINK != 0 || size > old && seals & SEAL_GROW != 0 {
            return Err(EPERM);
        }
        self.check_growth(old, size)?;
        match &mut *data {
            FileContents::Inline(data) => Self::resize_inline(data, size)?,
            FileContents::Shared(data) => data.truncate(size)?,
        }
        self.account_resize(old_charge, data.writable_len());
        if size < old {
            self.file_shrunk(size as u64);
        }
        if identity.uid != 0 {
            self.drop_setid(identity);
        }
        if size != old || touch_unchanged {
            self.record_modification(wall_time());
        }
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

    pub(super) fn share(&self, memory: &Rc<SharedMemory>) -> Result<(), i32> {
        if self.mounted.is_some() {
            return Err(95); // No coherent MAP_SHARED writeback to host files yet.
        }
        let mut data = self.bytes.as_ref().ok_or(EISDIR)?.borrow_mut();
        if let FileContents::Inline(bytes) = &*data {
            *data = FileContents::Shared(SharedFile::from_bytes(memory, bytes)?);
        }
        Ok(())
    }

    pub(super) fn past_end(&self, offset: u64) -> bool {
        self.bytes
            .as_ref()
            .is_some_and(|data| offset >= data.borrow().len() as u64)
    }

    pub(super) fn page_cached(&self, offset: u64) -> bool {
        self.bytes
            .as_ref()
            .is_some_and(|bytes| match &*bytes.borrow() {
                FileContents::Inline(bytes) => offset < bytes.len() as u64,
                FileContents::Shared(file) => {
                    offset < file.len as u64
                        && file
                            .pages
                            .get(&(offset as usize / PAGE_SIZE))
                            .is_some_and(|entry| !entry.reserved)
                }
            })
    }

    pub(super) fn has_page_backing(&self) -> bool {
        self.bytes
            .as_ref()
            .is_some_and(|data| matches!(*data.borrow(), FileContents::Shared(_)))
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
        match data.read_at(offset as usize, output) {
            Ok(PAGE_SIZE) => Ok(()),
            Ok(_) => Err(EIO),
            Err(error) => Err(error),
        }
    }

    pub(super) fn has_shared_page(&self, offset: u64, page: &Rc<SharedPage>) -> bool {
        self.bytes
            .as_ref()
            .is_some_and(|contents| match &*contents.borrow() {
                FileContents::Shared(data) => data
                    .pages
                    .get(&(offset as usize / PAGE_SIZE))
                    .is_some_and(|current| Rc::ptr_eq(&current.page, page)),
                FileContents::Inline(_) => false,
            })
    }

    pub(super) fn lock_key(&self) -> (u32, u64) {
        (self.filesystem as u32, self.inode)
    }
}

pub(super) fn wall_time() -> Timespec {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| Timespec::try_from(elapsed).ok())
        .unwrap_or_default()
}

impl Drop for TempNode {
    fn drop(&mut self) {
        let names = &self.allocation.names;
        names.set(names.get() - 1);
    }
}

impl TempInode {
    fn account_resize(&self, old: usize, size: usize) {
        self.allocation
            .bytes
            .set(self.allocation.bytes.get() - old + size);
    }
}

impl Drop for TempInode {
    fn drop(&mut self) {
        if self.links.get() == 0 && self.ever_named.get() {
            self.allocation
                .notifications
                .send(self.inode, inotify::DELETE_SELF, 0, &[], false);
        }
        self.allocation.nodes.set(self.allocation.nodes.get() - 1);
        let xattrs = self.xattrs.get_mut();
        if !xattrs.is_empty() {
            let bytes = xattrs
                .iter()
                .map(|(name, value)| XATTR_ENTRY_COST + name.len() + value.len())
                .sum();
            self.account_resize(bytes, 0);
            self.allocation
                .xattr_bytes
                .set(self.allocation.xattr_bytes.get() - bytes);
        }
        if let Some(data) = &mut self.bytes {
            self.allocation
                .bytes
                .set(self.allocation.bytes.get() - data.get_mut().writable_len());
        }
        if self.mounted.is_none()
            && let Some(link) = &self.link
        {
            self.allocation
                .bytes
                .set(self.allocation.bytes.get() - link.len());
        }
    }
}

pub(super) struct TempPath {
    pub(super) binding: super::guest_bind::Binding,
    pub(super) path: Vec<u8>,
    pub(super) mount: &'static [u8],
    pub(super) trailing_slash: bool,
    pub(super) node: Option<Rc<TempNode>>,
    // A mutation may need a private parent for a missing name or an
    // existing image directory that has not been attached to its parent.
    pub(super) image_parent: Option<FileMetadata>,
    pub(super) host: Option<crate::host::mount::Entry>,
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
    roots: [(&'static [u8], Rc<TempNode>); 2],
    // Keep the original directory inode so watches and ".." refer to it.
    // Children created by this guest live in the usual per-inode index.
    image_dirs: BTreeMap<Box<[u8]>, Rc<TempNode>>,
    // Index only basenames, so moving a subtree never copies descendant paths.
    entries: BTreeMap<u64, BTreeMap<Box<[u8]>, Rc<TempNode>>>,
    image_changes: image::ImageChanges,
    allocation: Rc<Allocation>,
    next_inode: u64,
    memory: Option<Rc<SharedMemory>>,
}

impl Default for TmpFs {
    fn default() -> Self {
        let allocation = Rc::new(Allocation {
            notifications: inotify::Notifications::default(),
            shrinks: RefCell::default(),
            bytes: Cell::new(0),
            xattr_bytes: Cell::new(0),
            nodes: Cell::new(0),
            names: Cell::new(0),
            limit: Cell::new(MAX_BYTES),
        });
        let roots = std::array::from_fn(|index| {
            let mount = [TEMPORARY_MOUNT, SHARED_MOUNT][index];
            let root = Rc::new(TempNode::new(
                if mount == SHARED_MOUNT {
                    Filesystem::Shared
                } else {
                    Filesystem::Temporary
                },
                FIRST_INODE + index as u64,
                0o1777,
                (0, 0),
                NodeKind::Directory,
                allocation.clone(),
            ));
            (mount, root)
        });
        Self {
            roots,
            image_dirs: BTreeMap::new(),
            image_changes: image::ImageChanges::default(),
            entries: BTreeMap::new(),
            allocation,
            next_inode: FIRST_INODE + 2,
            memory: None,
        }
    }
}

impl TmpFs {
    pub(super) fn take_shrinks(&self) -> Vec<FileShrink> {
        self.allocation.shrinks.take()
    }

    // Linux shmem_default_max_inodes uses half the guest's RAM pages on
    // arm64. The quota is a limit, no inode storage is preallocated.
    fn node_limit(&self) -> usize {
        (self.allocation.limit.get() / PAGE_SIZE / 2).clamp(self.roots.len(), MAX_NODES)
    }

    pub(super) fn space(&self) -> (u64, u64, u64, u64) {
        // All writable mounts share the same logical byte and inode quotas.
        // The resident page budget is charged separately as pages materialize.
        let limit = self.allocation.limit.get();
        let available = limit - self.allocation.bytes.get();
        (
            (limit / PAGE_SIZE) as u64,
            (available / PAGE_SIZE) as u64,
            self.node_limit() as u64,
            self.node_limit()
                .saturating_sub(self.allocation.nodes.get()) as u64,
        )
    }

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
        Rc::get_mut(&mut node.shared).ok_or(EIO)?.memfd = Some(Memfd {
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
        node.truncate(FileIdentity::ROOT, size)?;
        Ok(Rc::new(node))
    }

    fn anonymous_file(&mut self, owner: (u32, u32)) -> Result<TempNode, i32> {
        if self.allocation.names.get() >= self.node_limit() {
            return Err(ENOSPC);
        }
        let node = TempNode::new(
            Filesystem::Shared,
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

    // Walk upward only when a caller needs a textual path. A detached name
    // must never start resolving to another link to the same file.
    pub(super) fn absolute_path(&self, node: &Rc<TempNode>, proc_link: bool) -> Option<Vec<u8>> {
        if let Some(mount) = &node.mounted {
            return Some(mount.entry.guest_path());
        }
        let mut reversed = Vec::new();
        let mut current = node.clone();
        let mut deleted = false;
        loop {
            let next = {
                let location = current.location.borrow();
                let Some(location) = location.as_ref() else {
                    break;
                };
                if location.deleted {
                    if !proc_link {
                        return None;
                    }
                    deleted = true;
                }
                reversed.extend(location.name.iter().rev());
                reversed.push(b'/');
                location.parent.upgrade()?
            };
            current = next;
        }
        let mount = self
            .roots
            .iter()
            .find(|(_, root)| Rc::ptr_eq(root, &current))
            .map(|(mount, _)| *mount)
            .or_else(|| {
                self.image_dirs
                    .iter()
                    .find_map(|(name, root)| Rc::ptr_eq(root, &current).then_some(name.as_ref()))
            })?;
        if !mount.is_empty() {
            reversed.extend(mount.iter().rev());
            reversed.push(b'/');
        }
        if reversed.is_empty() {
            reversed.push(b'/');
        }
        reversed.reverse();
        if deleted {
            reversed.extend_from_slice(b" (deleted)");
        }
        Some(reversed)
    }

    pub(super) fn child(&self, directory: &TempNode, name: &[u8]) -> Option<&Rc<TempNode>> {
        self.entries.get(&directory.inode)?.get(name)
    }

    pub(super) fn image_dir(&self, path: &[u8]) -> Option<&Rc<TempNode>> {
        self.image_dirs.get(path)
    }

    // Ordinary lookups visit one component at a time. Only ".." and a second
    // lookup of a mutation's parent need to find a changed ancestor again.
    pub(super) fn image_child(&self, path: &[u8], ancestors: bool) -> Option<&Rc<TempNode>> {
        if self.image_dirs.is_empty() || path.is_empty() {
            return None;
        }
        let mut prefix = parent(path);
        loop {
            if let Some(mut node) = self.image_dir(prefix) {
                let start = prefix.len() + usize::from(!prefix.is_empty());
                for part in path[start..].split(|&b| b == b'/') {
                    node = self.child(node, part)?;
                }
                return Some(node);
            }
            if !ancestors || prefix.is_empty() {
                return None;
            }
            prefix = parent(prefix);
        }
    }

    pub(super) fn at(&self, path: &[u8]) -> Option<(&'static [u8], Option<&Rc<TempNode>>)> {
        let &(mount, ref root) = self
            .roots
            .iter()
            .find(|(mount, _)| path == *mount || descendant(path, mount))?;
        let mut node = Some(root);
        if path.len() > mount.len() {
            for part in path[mount.len() + 1..].split(|&ch| ch == b'/') {
                node = node.and_then(|parent| self.child(parent, part));
            }
        }
        Some((mount, node))
    }

    fn attach(&mut self, parent: &TempNode, path: &[u8], node: Rc<TempNode>) {
        self.entries
            .entry(parent.inode)
            .or_default()
            .insert(basename(path).into(), node);
    }

    fn detach(&mut self, parent: &TempNode, path: &[u8]) -> Option<Rc<TempNode>> {
        let children = self.entries.get_mut(&parent.inode)?;
        let entry = children.remove(basename(path))?;
        // The two mount roots live for the whole guest. Reuse their small
        // child maps across repeated create/unlink cycles in /tmp and /dev/shm.
        if children.is_empty() && parent.location.borrow().is_some() {
            self.entries.remove(&parent.inode);
        }
        Some(entry)
    }

    pub(super) fn unnamed(
        &mut self,
        directory: &TempPath,
        mode: u16,
        exclusive: bool,
        identity: FileIdentity<'_>,
    ) -> Result<Rc<TempNode>, i32> {
        if let Some(host) = &directory.host {
            host.check_write()?;
            return Err(95);
        }
        let parent = directory.node.as_ref().ok_or(ENOENT)?;
        if !parent.is_directory() {
            return Err(ENOTDIR);
        }
        if !parent.allows(identity, WRITE | EXECUTE) {
            return Err(EACCES);
        }
        if self.allocation.names.get() >= self.node_limit() {
            return Err(ENOSPC);
        }
        let gid = if parent.mode.get() & 0o2000 != 0 {
            parent.owner.get().1
        } else {
            identity.gid
        };
        let node = TempNode::new(
            parent.filesystem,
            self.next_inode,
            mode,
            (identity.uid, gid),
            NodeKind::File,
            self.allocation.clone(),
        );
        self.next_inode += 1;
        if let Some(memory) = &self.memory {
            node.share(memory)?;
        }
        node.links.set(0);
        node.linkable.set(!exclusive);
        // Like an unlinked file, this description keeps its original name in
        // /proc even if a different name is subsequently published.
        node.set_location(parent, format!("#{}", node.inode).as_bytes());
        if let Some(location) = node.location.borrow_mut().as_mut() {
            location.deleted = true;
        }
        Ok(Rc::new(node))
    }

    pub(super) fn hard_link(
        &mut self,
        source: &TempNode,
        path: &TempPath,
        identity: FileIdentity<'_>,
    ) -> Result<(), i32> {
        if path.node.is_some() {
            return Err(EEXIST);
        }
        if path.trailing_slash {
            return Err(ENOENT);
        }
        if source.mounted.is_some() || path.host.is_some() {
            return Err(18);
        }
        let parent = self.writable_parent(path, identity, false)?;
        if source.filesystem as u32 != parent.filesystem as u32 {
            return Err(18); // EXDEV
        }
        if source.is_directory() {
            return Err(EPERM);
        }
        // A non-owner may only link a regular file they can read and write,
        // without executable setgid or setuid bits.
        let mode = source.mode.get();
        if identity.uid != 0
            && identity.uid != source.owner.get().0
            && (!source.is_file()
                || mode & 0o4000 != 0
                || mode & 0o2010 == 0o2010
                || !source.allows(identity, super::credentials::READ | WRITE))
        {
            return Err(EPERM);
        }
        if source.links.get() == 0 && !source.linkable.get() {
            return Err(ENOENT);
        }
        if self.allocation.names.get() >= self.node_limit() {
            return Err(ENOSPC);
        }
        let entry = Rc::new(TempNode::entry(source.shared.clone()));
        entry.set_location(&parent, &path.path);
        self.attach(&parent, &path.path, entry.clone());
        let now = wall_time();
        source.links.set(source.links.get() + 1);
        source.linkable.set(false);
        source.changed.set(now);
        parent.record_modification(now);
        self.notifications()
            .send(source.inode, inotify::ATTRIB, 0, &[], false);
        entry.notify_parent(inotify::CREATE, 0);
        Ok(())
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
        if let Some(host) = &path.host {
            if path.node.is_some() {
                return Err(EEXIST);
            }
            return host.symlink(&target);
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
        if let Some(host) = &path.host {
            if path.node.is_some() {
                return Err(EEXIST);
            }
            host.check_write()?;
            if kind != NodeKind::Directory {
                return Err(95);
            }
            host.mkdir(mode)?;
            return self.mounted_node(host.clone(), host.metadata()?, None);
        }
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
        if path.node.is_some() {
            return Err(EEXIST);
        }
        if self.allocation.names.get() >= self.node_limit() {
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
            directory_parent.filesystem,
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
        Rc::get_mut(&mut node.shared).ok_or(EIO)?.link = target;
        node.set_location(&directory_parent, &path.path);
        directory_parent.record_modification(node.modified.get());
        if kind == NodeKind::Directory {
            directory_parent.links.set(directory_parent.links.get() + 1);
        }
        let node = Rc::new(node);
        self.next_inode += 1;
        self.attach(&directory_parent, &path.path, node.clone());
        node.notify_parent(inotify::CREATE, 0);
        Ok(node)
    }

    pub(super) fn remove(
        &mut self,
        path: &TempPath,
        directory: bool,
        identity: FileIdentity<'_>,
    ) -> Result<(), i32> {
        let node = path.node.as_ref().ok_or(ENOENT)?;
        if let Some(host) = &path.host {
            if host.path.is_empty() {
                return Err(16);
            }
            return host.remove(directory);
        }
        if path.path == path.mount {
            return Err(16); // EBUSY
        }
        let directory_parent = self.writable_parent(path, identity, true)?;
        match (directory, node.is_directory()) {
            (true, false) => return Err(ENOTDIR),
            (false, true) => return Err(EISDIR),
            _ => {}
        }
        if directory
            && self
                .entries
                .get(&node.inode)
                .is_some_and(|children| !children.is_empty())
        {
            return Err(ENOTEMPTY);
        }
        let Some(node) = self.detach(&directory_parent, &path.path) else {
            return Err(ENOENT);
        };
        let now = wall_time();
        directory_parent.record_modification(now);
        if directory {
            directory_parent.links.set(directory_parent.links.get() - 1);
        }
        node.notify_parent(inotify::DELETE, 0);
        node.unlink(now);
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
        match (&from.host, &to.host) {
            (Some(a), Some(b)) => {
                if a.path.is_empty() || b.path.is_empty() {
                    return Err(16);
                }
                a.check_write()?;
                if mode != RenameMode::Replace {
                    return Err(95);
                }
                return a.rename(b);
            }
            (None, None) => {}
            _ => return Err(18),
        }
        if from.mount != to.mount {
            return Err(18); // EXDEV
        }
        if from.path == from.mount || to.path == to.mount {
            return Err(16); // EBUSY
        }
        let old_parent = self.writable_parent(from, identity, true)?;
        let new_parent = self.writable_parent(to, identity, true)?;
        if mode == RenameMode::NoReplace && to.node.is_some() {
            return Err(EEXIST);
        }
        if to
            .node
            .as_ref()
            .is_some_and(|node| source.inode == node.inode)
        {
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
            if target_dir
                && to.node.as_ref().is_some_and(|node| {
                    self.entries
                        .get(&node.inode)
                        .is_some_and(|children| !children.is_empty())
                })
            {
                return Err(ENOTEMPTY);
            }
        }

        let now = wall_time();
        let moved = self.detach(&old_parent, &from.path).ok_or(ENOENT)?;
        if let Some(replaced) = self.detach(&new_parent, &to.path) {
            if exchange {
                self.attach(&old_parent, &from.path, replaced);
            } else {
                replaced.unlink(now);
            }
        }
        self.attach(&new_parent, &to.path, moved);
        old_parent.record_modification(now);
        new_parent.record_modification(now);
        source.moved(&new_parent, &to.path, now);
        if exchange && let Some(target) = &to.node {
            target.moved(&old_parent, &from.path, now);
        }
        old_parent.links.set(
            old_parent.links.get() - u32::from(source_dir) + u32::from(exchange && target_dir),
        );
        new_parent
            .links
            .set(new_parent.links.get() - u32::from(target_dir) + u32::from(source_dir));
        Ok(())
    }

    pub(super) fn writable_parent(
        &mut self,
        path: &TempPath,
        identity: FileIdentity<'_>,
        replace: bool,
    ) -> Result<Rc<TempNode>, i32> {
        let name = parent(&path.path);
        if let Some(metadata) = path.image_parent
            && !self.image_dirs.contains_key(name)
            && self.image_child(name, true).is_none()
        {
            if !identity.permits(metadata.mode, metadata.owner, WRITE | EXECUTE) {
                return Err(EACCES);
            }
            // A new name needs a slot in addition to the parent directory.
            if self.allocation.names.get() + usize::from(path.node.is_none()) >= self.node_limit() {
                return Err(ENOSPC);
            }
            self.image_directory(name, metadata)?;
        }
        let parent = if path.mount.is_empty() {
            self.image_dir(name)
                .or_else(|| self.image_child(name, true))
        } else {
            self.at(name).and_then(|(_, node)| node)
        }
        .ok_or(ENOENT)?;
        if !parent.is_directory() {
            return Err(ENOTDIR);
        }
        if !parent.allows(identity, WRITE | EXECUTE) {
            return Err(EACCES);
        }
        if !replace && self.child(parent, basename(&path.path)).is_some() {
            return Err(EEXIST);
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
        Ok(parent.clone())
    }

    // Reconstruct a view from the open inode. In particular, a rename must
    // not redirect an existing descriptor to a replacement at its old path.
    pub(super) fn directory_path(&self, node: &Rc<TempNode>) -> Option<TempPath> {
        let absolute = self.absolute_path(node, false)?;
        Some(Self::directory_entry(
            node,
            absolute.strip_prefix(b"/")?.to_vec(),
        ))
    }

    pub(super) fn directory_entry(node: &Rc<TempNode>, path: Vec<u8>) -> TempPath {
        TempPath {
            binding: Default::default(),
            path,
            mount: match node.filesystem {
                Filesystem::Temporary => TEMPORARY_MOUNT,
                Filesystem::Shared => SHARED_MOUNT,
                _ => b"",
            },
            trailing_slash: false,
            node: Some(node.clone()),
            image_parent: None,
            host: node.mounted.as_ref().map(|m| m.entry.clone()),
        }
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
        let parent_inode = node
            .location
            .borrow()
            .as_ref()
            .map_or(root_inode, |location| location.parent_inode);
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
        entries.extend(self.children(node));
        Ok(entries)
    }

    pub(super) fn children<'name>(
        &self,
        node: &TempNode,
    ) -> impl Iterator<Item = DirectoryEntry<'name>> {
        self.entries
            .get(&node.inode)
            .into_iter()
            .flatten()
            .map(|(name, child)| DirectoryEntry {
                name: Cow::Owned(name.to_vec()),
                inode: child.inode,
                kind: u64::from(child.mode.get() >> 12),
            })
    }
}

fn basename(path: &[u8]) -> &[u8] {
    path.rsplit(|&byte| byte == b'/').next().unwrap_or_default()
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
fn xattr_charges_are_atomic_and_released_with_the_inode() -> Result<(), i32> {
    let mut fs = TmpFs::default();
    let file = fs.anonymous_file((0, 0))?;
    let name = b"user.key".to_vec();
    let limit = XATTR_ENTRY_COST + name.len() + 3;
    fs.allocation.limit.set(limit);
    file.change_xattr(name.clone(), Some(b"abc".to_vec()), 0)?;
    assert_eq!(file.write_at(FileIdentity::ROOT, 0, b"a"), Err(ENOSPC));
    let before = file.metadata().changed;
    assert_eq!(
        file.change_xattr(name.clone(), Some(vec![0; 4]), 0),
        Err(ENOSPC)
    );
    assert_eq!(file.metadata().changed, before);
    assert_eq!(file.get_xattr(&name)?, b"abc");
    file.change_xattr(name.clone(), Some(vec![]), XATTR_REPLACE)?;
    assert_eq!(fs.allocation.bytes.get(), limit - 3);
    file.change_xattr(name.clone(), None, 0)?;
    assert_eq!(fs.allocation.bytes.get(), 0);
    assert_eq!(fs.allocation.xattr_bytes.get(), 0);

    fs.allocation.limit.set(MAX_BYTES);
    for index in 0..MAX_INODE_XATTRS {
        let key = format!("user.{index}").into_bytes();
        file.change_xattr(key, Some(vec![]), 0)?;
    }
    assert_eq!(file.change_xattr(name, Some(vec![]), 0), Err(ENOSPC));
    drop(file);
    assert_eq!(fs.allocation.bytes.get(), 0);
    assert_eq!(fs.allocation.xattr_bytes.get(), 0);
    Ok(())
}

#[test]
fn explicit_times_preserve_omitted_fields_and_select_inotify_events() -> Result<(), i32> {
    let mut fs = TmpFs::default();
    let file = fs.anonymous_file((0, 0))?;
    let watch = fs.notifications().create(true)?;
    watch.add(
        file.inode,
        inotify::ACCESS | inotify::MODIFY | inotify::ATTRIB,
    )?;
    let access = Timespec {
        tv_sec: -1,
        tv_nsec: 123,
    };
    let modification = Timespec {
        tv_sec: 2,
        tv_nsec: 456,
    };
    let initial = file.metadata();
    assert_eq!(initial.accessed, initial.modified);
    assert_eq!(initial.modified, initial.changed);

    file.set_times(Some(access), None);
    assert_eq!(file.metadata().accessed, access);
    assert_eq!(file.metadata().modified, initial.modified);
    assert_eq!(watch.read(16)?[4..8], inotify::ACCESS.to_le_bytes());

    file.set_times(None, Some(modification));
    assert_eq!(file.metadata().accessed, access);
    assert_eq!(file.metadata().modified, modification);
    assert_eq!(watch.read(16)?[4..8], inotify::MODIFY.to_le_bytes());

    // Use a sentinel so the test does not depend on the clock's resolution.
    file.changed.set(access);
    file.set_times(None, None);
    assert_eq!(file.metadata().changed, access);
    assert_eq!(watch.bytes(), 0);
    file.set_times(Some(access), Some(modification));
    assert_ne!(file.metadata().changed, access);
    assert_eq!(watch.read(16)?[4..8], inotify::ATTRIB.to_le_bytes());
    assert_eq!(watch.bytes(), 0);
    Ok(())
}

#[test]
fn tmpfs_tracks_content_and_directory_changes_separately() -> Result<(), i32> {
    let mut fs = TmpFs::default();
    let root = fs
        .at(TEMPORARY_MOUNT)
        .and_then(|(_, root)| root.cloned())
        .ok_or(ENOENT)?;
    let identity = FileIdentity::ROOT;
    let mut path = TempPath {
        binding: Default::default(),
        host: None,
        image_parent: None,
        path: b"tmp/file".to_vec(),
        mount: TEMPORARY_MOUNT,
        trailing_slash: false,
        node: None,
    };
    let old = Timespec {
        tv_sec: -1,
        tv_nsec: 0,
    };
    root.record_modification(old);
    let file = fs.create(&path, 0o600, NodeKind::File, identity)?;
    path.node = Some(file.clone());
    assert_eq!(root.metadata().modified, file.metadata().changed);
    root.record_modification(old);
    file.set_times(Some(old), Some(old));
    file.changed.set(old);
    file.truncate_by_path(FileIdentity::ROOT, 0)?;
    assert_eq!(file.metadata().modified, old);
    assert_eq!(file.metadata().changed, old);
    file.truncate(FileIdentity::ROOT, 0)?;
    assert_ne!(file.metadata().modified, old);
    assert_eq!(file.metadata().modified, file.metadata().changed);
    file.record_modification(old);
    file.write_at(FileIdentity::ROOT, 0, b"a")?;
    assert_ne!(file.metadata().modified, old);
    assert_eq!(file.metadata().modified, file.metadata().changed);
    assert_eq!(root.metadata().modified, old);

    file.record_modification(old);
    file.change_mode(identity, 0o644)?;
    assert_ne!(file.metadata().changed, old);
    assert_eq!(file.metadata().modified, old);
    file.changed.set(old);
    fs.remove(&path, false, identity)?;
    assert_ne!(file.metadata().changed, old);
    assert_eq!(file.metadata().accessed, old);
    assert_eq!(file.metadata().modified, old);
    assert_eq!(root.metadata().modified, file.metadata().changed);
    assert_eq!(root.metadata().changed, root.metadata().modified);

    let links = root.metadata().links;
    path.node = None;
    path.node = Some(fs.create(&path, 0o700, NodeKind::Directory, identity)?);
    assert_eq!(root.metadata().links, links + 1);
    fs.remove(&path, true, identity)?;
    root.record_modification(old);
    // Reusing a resolved path must not commit metadata for a failed removal.
    assert_eq!(fs.remove(&path, true, identity), Err(ENOENT));
    assert_eq!(root.metadata().links, links);
    assert_eq!(root.metadata().modified, old);
    assert_eq!(root.metadata().changed, old);
    path.node = None;
    path.node = Some(fs.create(&path, 0o700, NodeKind::Directory, identity)?);
    fs.remove(&path, true, identity)?;
    assert_eq!(root.metadata().links, links);
    Ok(())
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

    file.write_at(FileIdentity::ROOT, 3 * page - 1, &[0, 0])?;
    file.write_at(FileIdentity::ROOT, size - 1, b"x")?;
    assert_eq!(file.metadata().allocated_blocks, Some(3 * page / 512));
    assert_eq!(file.seek_extent(0, true), Some(2 * page));
    assert_eq!(file.seek_extent(2 * page + 1, true), Some(2 * page + 1));
    assert_eq!(file.seek_extent(2 * page + 1, false), Some(4 * page));
    assert_eq!(file.seek_extent(4 * page, true), Some(size + 3 - page));
    assert_eq!(file.seek_extent(size - 1, false), Some(size));
    assert_eq!(file.seek_extent(size, true), None);
    assert_eq!(file.seek_extent(size, false), None);
    assert_eq!(budget.used(), 3 * page);

    file.truncate(FileIdentity::ROOT, 2 * page + 5)?;
    assert_eq!(file.metadata().allocated_blocks, Some(page / 512));
    assert_eq!(file.seek_extent(2 * page, false), Some(2 * page + 5));
    file.truncate(FileIdentity::ROOT, 0)?;
    assert_eq!(file.metadata().allocated_blocks, Some(0));
    assert_eq!(budget.used(), 0);
    Ok(())
}

#[test]
fn hard_links_share_one_quota_charge_until_the_last_descriptor_closes() -> Result<(), i32> {
    let mut fs = TmpFs::default();
    let identity = FileIdentity::ROOT;
    let before = fs.space();
    let mut source = TempPath {
        binding: Default::default(),
        host: None,
        image_parent: None,
        path: b"tmp/source".to_vec(),
        mount: TEMPORARY_MOUNT,
        trailing_slash: false,
        node: None,
    };
    let mut alias = TempPath {
        binding: Default::default(),
        host: None,
        image_parent: None,
        path: b"tmp/alias".to_vec(),
        mount: TEMPORARY_MOUNT,
        trailing_slash: false,
        node: None,
    };
    let file = fs.create(&source, 0o600, NodeKind::File, identity)?;
    file.write_at(FileIdentity::ROOT, 0, &[1; PAGE_SIZE])?;
    let charged = fs.space();
    assert_eq!(charged.1 + 1, before.1);
    assert_eq!(charged.3 + 1, before.3);
    fs.hard_link(&file, &alias, identity)?;
    assert_eq!(fs.space(), charged);
    // A stale lookup must never replace an existing directory entry.
    assert_eq!(fs.hard_link(&file, &alias, identity), Err(EEXIST));
    assert!(matches!(
        fs.create(&alias, 0o600, NodeKind::File, identity),
        Err(EEXIST)
    ));
    source.node = Some(file.clone());
    alias.node = fs.at(&alias.path).and_then(|(_, node)| node.cloned());
    fs.remove(&source, false, identity)?;
    fs.remove(&alias, false, identity)?;
    drop((source, alias));
    assert_eq!(fs.space(), charged);
    drop(file);
    assert_eq!(fs.space(), before);
    Ok(())
}

#[test]
fn inode_quota_tracks_guest_memory_and_releases_open_nodes() -> Result<(), i32> {
    let mut fs = TmpFs::default();
    fs.allocation.limit.set(8 * PAGE_SIZE);
    let free = fs.space().3;
    assert_eq!((fs.node_limit(), free), (4, 2));
    let first = fs.anonymous_file((0, 0))?;
    let second = fs.anonymous_file((0, 0))?;
    assert!(matches!(fs.anonymous_file((0, 0)), Err(ENOSPC)));
    drop(first);
    let third = fs.anonymous_file((0, 0))?;
    assert_eq!(fs.space().3, 0);
    drop((second, third));
    assert_eq!(fs.space().3, free);
    fs.allocation.limit.set(usize::MAX);
    assert_eq!(fs.node_limit(), MAX_NODES);
    Ok(())
}
