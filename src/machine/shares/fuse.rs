//! Serve Linux FUSE requests from the descriptors supplied by the launcher.
//! A request error is an errno returned to the calling guest task.
use super::wire::{self, EINVAL, EIO, FuseHandleId, Input, Reply};
use super::{MAX_IO, RegularInput};
use crate::host::mount::{
    Directory, Entry, GuestOwner, Metadata, Mount, Opened, ROOT_OWNER, WatchToken,
};
use rustix::fs::{Timespec, UTIME_NOW};
use std::collections::BTreeMap;
use std::os::unix::fs::FileExt as _;
use std::rc::Rc;

// Private virtiofs operations used by the shares driver only.
const WATCH_ADD: u32 = 0x4b570001;
const WATCH_DEL: u32 = 0x4b570002;
const WATCH_READ: u32 = 0x4b570003;
const ROOT: u64 = 1;
// Ordinary shares have bit 62 set. This node can never name an exported path.
const STDIN: u64 = 2;
// The synthetic root and redirected stdin do not need entries in the handle tables.
const UNTRACKED_HANDLE: FuseHandleId = FuseHandleId::from_raw(0);
const ENOENT: i32 = 2;
const EBADF: i32 = 9;
const EACCES: i32 = 13;
const EROFS: i32 = 30;
const ESTALE: i32 = 116;
const ENOSYS: i32 = 38;
const EMFILE: i32 = 24;
const MAX_NODES: usize = 65536;

struct Node {
    entry: Entry,
    lookups: u64,
}

struct Handle {
    file: Opened,
    read: bool,
    write: bool,
}

pub(super) struct Export {
    roots: Vec<Rc<Mount>>,
    stdin: Option<RegularInput>,
    nodes: BTreeMap<u64, Node>,
    // GETATTR may omit the handle. Index by (node, handle) so finding
    // an open descriptor for a given node never scans other files.
    handles: BTreeMap<(u64, FuseHandleId), Handle>,
    directories: BTreeMap<(u64, FuseHandleId), Directory>,
    next: FuseHandleId,
    watches: usize,
    pub(super) signal: Option<std::fs::File>,
}

impl Export {
    pub(super) fn new(roots: Vec<Rc<Mount>>, stdin: Option<RegularInput>) -> Self {
        Self {
            roots,
            stdin,
            nodes: BTreeMap::new(),
            handles: BTreeMap::new(),
            directories: BTreeMap::new(),
            next: FuseHandleId::from_raw(1),
            watches: 0,
            signal: None,
        }
    }

    pub(super) fn reset(&mut self) {
        if self.watches != 0
            && let Some(root) = self.roots.first()
        {
            let _ = root.changes(true);
        }
        self.watches = 0;
        self.signal = None;
        self.nodes.clear();
        self.handles.clear();
        self.directories.clear();
    }

    fn entry(&self, id: u64) -> Reply<&Entry> {
        self.nodes.get(&id).map(|n| &n.entry).ok_or(ESTALE)
    }

    fn child(&self, parent: u64, name: &[u8]) -> Reply<Entry> {
        if name.is_empty()
            || name.len() > 255
            || matches!(name, b"." | b"..")
            || name.contains(&b'/')
        {
            return Err(EINVAL);
        }
        if parent == ROOT {
            let index = std::str::from_utf8(name)
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or(ENOENT)?;
            let mount = self.roots.get(index).ok_or(ENOENT)?.clone();
            return Ok(Entry {
                mount,
                path: Vec::new(),
                owner: ROOT_OWNER,
            });
        }
        let mut entry = self.entry(parent)?.clone();
        entry.owner = ROOT_OWNER;
        if !entry.path.is_empty() {
            entry.path.push(b'/');
        }
        entry.path.extend(name);
        Ok(entry)
    }

    fn remember(&mut self, mut entry: Entry, meta: &Metadata) -> Reply<(u64, Vec<u8>)> {
        let node = entry.mount.inode(meta.inode);
        if self.nodes.len() >= MAX_NODES && !self.nodes.contains_key(&node) {
            return Err(12);
        }
        entry.owner = meta.owner;
        self.nodes
            .entry(node)
            .and_modify(|n| {
                n.lookups = n.lookups.saturating_add(1);
                n.entry.path.clone_from(&entry.path);
                n.entry.owner = meta.owner;
            })
            .or_insert(Node { entry, lookups: 1 });
        Ok((node, wire::attr(node, meta, true)))
    }

    fn forget(&mut self, node: u64, count: u64) {
        if let Some(n) = self.nodes.get_mut(&node) {
            n.lookups = n.lookups.saturating_sub(count);
            if n.lookups == 0 {
                self.nodes.remove(&node);
            }
        }
    }

    fn handle(&self, node: u64, id: FuseHandleId) -> Reply<&Handle> {
        self.handles.get(&(node, id)).ok_or(EBADF)
    }

    fn attributes(&self, node: u64, file: Option<&Opened>) -> Reply<Vec<u8>> {
        if node == ROOT {
            return Ok(wire::attr(
                ROOT,
                &Metadata {
                    inode: ROOT,
                    mode: 0o040755,
                    size: 0,
                    modified: Timespec::default(),
                    link: None,
                    owner: ROOT_OWNER,
                },
                false,
            ));
        }
        let entry = self.entry(node)?;
        // Linux can send GETATTR without a handle even for fstat. A host
        // rename must not redirect the open inode to a replacement file.
        let handle_range =
            || (node, FuseHandleId::from_raw(0))..=(node, FuseHandleId::from_raw(u64::MAX));
        let pinned = file.or_else(|| {
            self.handles
                .range(handle_range())
                .next()
                .map(|(_, h)| &h.file)
        });
        let mut meta = match pinned {
            Some(file) => file.metadata()?,
            None => match self.directories.range(handle_range()).next() {
                Some((_, dir)) => dir.metadata()?,
                None => entry.metadata()?,
            },
        };
        if entry.mount.inode(meta.inode) != node {
            return Err(ESTALE);
        }
        if entry.owner != meta.owner {
            // A queue overflow may have invalidated ownership since open.
            // The descriptor is still valid. Never reintroduce a forgotten
            // owner into Linux's inode cache through a later fstat.
            meta.owner = ROOT_OWNER;
        }
        Ok(wire::attr(node, &meta, false))
    }

    fn set_attributes(&self, node: u64, input: &Input<'_>) -> Reply<Vec<u8>> {
        let entry = self.entry(node)?;
        entry.check_write()?;
        let valid = input.word(0)?;
        if valid & 6 != 0 {
            return Err(1);
        } // Never change host ownership.
        let file = if valid & (1 << 6) != 0 {
            Some(self.handle(node, input.handle(8)?)?)
        } else {
            None
        };
        let opened = file.map(|f| &f.file);
        if valid & 8 != 0 {
            let size = input.long(16)?;
            match file {
                Some(h) if h.write => h.file.truncate(size)?,
                Some(_) => return Err(EBADF),
                None => {
                    let file = entry.open(false, true, None)?;
                    if entry.mount.inode(file.metadata()?.inode) != node {
                        return Err(ESTALE);
                    }
                    file.truncate(size)?;
                }
            }
        }
        if valid & 1 != 0 {
            entry.chmod(node, opened, input.word(68)? as u16)?;
        }
        if valid & 0x30 != 0 {
            let time = |i: usize| -> Reply<Option<Timespec>> {
                if valid & (16 << i) == 0 {
                    return Ok(None);
                }
                if valid & (128 << i) != 0 {
                    return Ok(Some(Timespec {
                        tv_sec: 0,
                        tv_nsec: UTIME_NOW,
                    }));
                }
                Ok(Some(Timespec {
                    tv_sec: input.long(32 + 8 * i)? as i64,
                    tv_nsec: input.word(56 + 4 * i)? as _,
                }))
            };
            entry.times(node, opened, [time(0)?, time(1)?])?;
        }
        self.attributes(node, opened)
    }

    fn reserve_handle(&mut self) -> Reply<FuseHandleId> {
        // The launcher's budget covers all shares, including read-only
        // files held only by this worker.
        let limit = self.roots.first().ok_or(ESTALE)?.handle_limit;
        if self.handles.len() + self.directories.len() >= limit {
            return Err(EMFILE);
        }
        let handle = self.next;
        self.next = FuseHandleId::from_raw(handle.as_raw().checked_add(1).ok_or(EMFILE)?);
        Ok(handle)
    }

    fn open(&mut self, id: u64, input: &Input<'_>, create: Option<GuestOwner>) -> Reply<Vec<u8>> {
        let handle = self.reserve_handle()?;
        let flags = input.word(0)?;
        let (read, write) = match flags & 3 {
            0 => (true, false),
            1 => (false, true),
            2 => (true, true),
            _ => return Err(EINVAL),
        };
        let (entry, mode) = if let Some(owner) = create {
            (
                self.child(id, input.name(16)?)?,
                Some((input.word(4)? as u16, owner)),
            )
        } else {
            (self.entry(id)?.clone(), None)
        };
        let file = entry.open(read, write, mode)?;
        let meta = file.metadata()?;
        let (node, mut data) = if create.is_some() {
            self.remember(entry, &meta)?
        } else {
            if entry.mount.inode(meta.inode) != id {
                return Err(ESTALE);
            }
            (id, Vec::new())
        };
        // Only truncate after checking the opened object's identity.
        if create.is_none() && flags & 0x200 != 0 {
            if !write {
                return Err(13);
            }
            file.truncate(0)?;
        }
        self.handles
            .insert((node, handle), Handle { file, read, write });
        data.extend(wire::opened(handle, true));
        Ok(data)
    }

    fn directory_handle(&mut self, node: u64, handle: FuseHandleId) -> Reply<&mut Directory> {
        self.directories.get_mut(&(node, handle)).ok_or(EBADF)
    }

    fn directory(
        &mut self,
        node: u64,
        handle: FuseHandleId,
        offset: u64,
        size: usize,
    ) -> Reply<Vec<u8>> {
        let roots = node == ROOT;
        if roots && handle != UNTRACKED_HANDLE {
            return Err(EBADF);
        }
        let mut out = Vec::new();
        let mut index = 0;
        let mut add = |ino, mode, name: &[u8]| {
            index += 1;
            index <= offset || wire::dirent(&mut out, size, index, ino, mode, name)
        };
        if !add(node, 0o040000, b".") || !add(u64::MAX, 0o040000, b"..") {
            return Ok(out);
        }
        if roots {
            for (i, m) in self.roots.iter().enumerate() {
                if !add(
                    m.inode(m.root_inode),
                    if m.directory { 0o040000 } else { 0o100000 },
                    i.to_string().as_bytes(),
                ) {
                    break;
                }
            }
        } else {
            let dir = self.directory_handle(node, handle)?;
            // The first two guest cookies belong to "." and "..".
            let mut position = offset.saturating_sub(2);
            loop {
                let entries = dir.entries(position)?;
                if entries.is_empty() {
                    break;
                }
                for (name, ino, mode) in entries {
                    position += 1;
                    if !wire::dirent(&mut out, size, position + 2, *ino, *mode, name) {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }

    fn rename_entries(
        &self,
        node: u64,
        input: &Input<'_>,
        extended: bool,
    ) -> Reply<(Entry, Entry)> {
        let base = if extended {
            if input.word(8)? != 0 {
                return Err(EINVAL);
            }
            16
        } else {
            8
        };
        let old = input.name(base)?;
        let source = self.child(node, old)?;
        let dest = self.child(input.long(0)?, input.name(base + old.len() + 1)?)?;
        Ok((source, dest))
    }

    fn rename(&mut self, node: u64, input: &Input<'_>, extended: bool) -> Reply<()> {
        let (source, dest) = self.rename_entries(node, input, extended)?;
        source.rename(&dest)?;
        for n in self.nodes.values_mut() {
            if !Rc::ptr_eq(&source.mount, &n.entry.mount) {
                continue;
            }
            if let Some(tail) = n.entry.path.strip_prefix(source.path.as_slice())
                && (tail.is_empty() || tail.starts_with(b"/"))
            {
                n.entry.path = [dest.path.as_slice(), tail].concat();
            }
        }
        Ok(())
    }

    fn dispatch(
        &mut self,
        op: u32,
        node: u64,
        input: Input<'_>,
        caller: GuestOwner,
    ) -> Reply<Vec<u8>> {
        if op == LOOKUP && node == ROOT && input.name(0)? == b"stdin" {
            return self.stdin.as_ref().ok_or(ENOENT)?.attr(true);
        }
        if node == STDIN {
            return self.stdin.as_mut().ok_or(ESTALE)?.request(op, input);
        }
        match op {
            WATCH_ADD | WATCH_DEL => {
                let add = op == WATCH_ADD;
                let entry = self.entry(node)?;
                let token = WatchToken::from_raw(input.long(0)?);
                if let Some(signal) = entry.watch(node, token, add)? {
                    self.signal = Some(signal);
                }
                self.watches = if add {
                    self.watches.saturating_add(1)
                } else {
                    self.watches.saturating_sub(1)
                };
                if self.watches == 0 {
                    self.signal = None;
                }
            }
            WATCH_READ => return self.roots.first().ok_or(ENOSYS)?.changes(false),
            INIT => return wire::init(&input),
            DESTROY => self.reset(),
            LOOKUP | SYMLINK | MKDIR | MKNOD => {
                let offset = match op {
                    MKDIR => 8,
                    MKNOD => 16,
                    _ => 0,
                };
                let name = input.name(offset)?;
                let entry = self.child(node, name)?;
                match op {
                    MKDIR => entry.mkdir(input.word(0)? as u16, caller)?,
                    SYMLINK => entry.symlink(input.name(name.len() + 1)?)?,
                    MKNOD => {
                        let mode = input.word(0)? as u16;
                        if mode & 0o170000 != 0o100000 {
                            return Err(95);
                        }
                        entry.open(false, true, Some((mode, caller)))?;
                    }
                    _ => {}
                }
                let meta = entry.metadata()?;
                return self.remember(entry, &meta).map(|(_, result)| result);
            }
            GETATTR => {
                let file = if input.word(0)? & 1 != 0 {
                    Some(&self.handle(node, input.handle(8)?)?.file)
                } else {
                    None
                };
                return self.attributes(node, file);
            }
            SETATTR => return self.set_attributes(node, &input),
            READLINK => return self.entry(node)?.metadata()?.link.ok_or(EINVAL),
            UNLINK | RMDIR => self.child(node, input.name(0)?)?.remove(op == RMDIR)?,
            RENAME | RENAME2 => self.rename(node, &input, op == RENAME2)?,
            OPEN | CREATE => return self.open(node, &input, (op == CREATE).then_some(caller)),
            READ | WRITE | READDIR => {
                let offset = input.long(8)?;
                let size = input.word(16)? as usize;
                if size > MAX_IO {
                    return Err(EINVAL);
                }
                let handle = input.handle(0)?;
                if op == READDIR {
                    return self.directory(node, handle, offset, size);
                }
                let h = self.handle(node, handle)?;
                if op == READ {
                    if !h.read {
                        return Err(EBADF);
                    }
                    let mut data = vec![0; size];
                    let n = h.file.read(offset, &mut data)?;
                    data.truncate(n);
                    return Ok(data);
                }
                if !h.write {
                    return Err(EBADF);
                }
                let n = h
                    .file
                    .write(offset, input.0.get(40..40 + size).ok_or(EINVAL)?)?;
                return Ok((n as u64).to_le_bytes().to_vec());
            }
            STATFS => {
                let root = if node == ROOT {
                    self.roots.first().ok_or(ENOENT)?
                } else {
                    &self.entry(node)?.mount
                };
                let [
                    blocks,
                    free,
                    available,
                    files,
                    free_files,
                    block_size,
                    name_max,
                    fragment,
                ] = root.statfs()?;
                let mut out = vec![0; 80];
                for (i, n) in [blocks, free, available, files, free_files]
                    .into_iter()
                    .enumerate()
                {
                    wire::long(&mut out, i * 8, n);
                }
                for (i, n) in [block_size, name_max, fragment].into_iter().enumerate() {
                    wire::word(&mut out, 40 + i * 4, n as u32);
                }
                return Ok(out);
            }
            RELEASE => {
                let id = input.handle(0)?;
                self.handle(node, id)?;
                self.handles.remove(&(node, id));
            }
            FSYNC => self.handle(node, input.handle(0)?)?.file.sync()?,
            OPENDIR => {
                if node == ROOT {
                    return Ok(wire::opened(UNTRACKED_HANDLE, false));
                }
                let handle = self.reserve_handle()?;
                let dir = self.entry(node)?.open_dir(node)?;
                self.directories.insert((node, handle), dir);
                return Ok(wire::opened(handle, false));
            }
            FSYNCDIR | RELEASEDIR => {
                let handle = input.handle(0)?;
                if node != ROOT || handle != UNTRACKED_HANDLE {
                    let dir = self.directory_handle(node, handle)?;
                    if op == FSYNCDIR {
                        dir.sync()?;
                    } else {
                        self.directories.remove(&(node, handle));
                    }
                }
            }
            FLUSH => {}
            _ => return Err(ENOSYS),
        }
        Ok(Vec::new())
    }

    // A guest mutation already passes through Linux fsnotify. Bracket just
    // that request, including writes on directly transferred descriptors.
    fn mutation(&self, op: u32, node: u64, input: &Input<'_>) -> Reply<(Entry, u32, Vec<u8>)> {
        const MODIFY: u32 = 0x02;
        const ATTRIB: u32 = 0x04;
        const CLOSE_WRITE: u32 = 0x08;
        const MOVE: u32 = 0xc0 | 0x800;
        const CREATED: u32 = 0x100;
        const DELETED: u32 = 0x200 | 0x400;
        let (entry, mask) = match op {
            MKDIR => (self.child(node, input.name(8)?)?, CREATED),
            CREATE | MKNOD => (self.child(node, input.name(16)?)?, CREATED | CLOSE_WRITE),
            SYMLINK => (self.child(node, input.name(0)?)?, CREATED),
            UNLINK | RMDIR => (self.child(node, input.name(0)?)?, DELETED | ATTRIB),
            RENAME | RENAME2 => {
                let (source, dest) = self.rename_entries(node, input, op == RENAME2)?;
                return Ok((source, MOVE | ATTRIB | DELETED, dest.path));
            }
            SETATTR => (self.entry(node)?.clone(), ATTRIB | MODIFY | CLOSE_WRITE),
            WRITE => (self.entry(node)?.clone(), MODIFY),
            OPEN if input.word(0)? & 0x200 != 0 => (self.entry(node)?.clone(), MODIFY),
            RELEASE if self.handle(node, input.handle(0)?)?.write => {
                (self.entry(node)?.clone(), CLOSE_WRITE)
            }
            _ => return Err(EINVAL),
        };
        Ok((entry, mask, Vec::new()))
    }

    pub(super) fn request(&mut self, packet: &[u8], capacity: usize) -> Vec<u8> {
        if packet.len() < 40 {
            return Vec::new();
        }
        let h = Input(packet);
        let (Ok(len), Ok(op), Ok(unique), Ok(node)) = (h.word(0), h.word(4), h.long(8), h.long(16))
        else {
            return Vec::new();
        };
        if len as usize != packet.len() {
            return Vec::new();
        }
        let input = Input(&packet[40..]);
        // FORGET messages have no output descriptors, even on error.
        if op == FORGET {
            if let Ok(count) = input.long(0) {
                self.forget(node, count)
            }
            return Vec::new();
        }
        if op == BATCH_FORGET {
            if let Ok(n) = input.word(0)
                && input.0.len() == 8 + n as usize * 16
            {
                for item in input.0[8..].chunks_exact(16) {
                    let item = Input(item);
                    if let (Ok(id), Ok(count)) = (item.long(0), item.long(8)) {
                        self.forget(id, count)
                    }
                }
            }
            return Vec::new();
        }
        if capacity < 16 {
            return Vec::new();
        }
        let mut out = vec![0; 16];
        wire::long(&mut out, 8, unique);
        let mutation = if self.watches != 0 {
            self.mutation(op, node, &input).ok()
        } else {
            None
        };
        if let Some((entry, _, _)) = &mutation {
            entry.watch_barrier(0, &[]);
        }
        let caller = packet[24..32].try_into().expect("FUSE header uid and gid");
        let result = self.dispatch(op, node, input, caller);
        if let Some((entry, mask, dest)) = mutation
            && result.is_ok()
        {
            entry.watch_barrier(mask, &dest);
        }
        match result {
            Ok(bytes) if bytes.len() <= capacity - 16 => out.extend(bytes),
            Ok(_) => wire::word(&mut out, 4, (-EIO) as u32),
            Err(errno) => wire::word(&mut out, 4, (-errno) as u32),
        }
        let length = out.len();
        wire::word(&mut out, 0, length as u32);
        out
    }
}

// A redirected file is never a host mount. Its only capability is a
// positional read of the supplied descriptor, even if it was opened O_RDWR.
impl RegularInput {
    fn attr(&self, entry: bool) -> Reply<Vec<u8>> {
        let meta = Metadata {
            inode: STDIN,
            mode: if self.readable { 0o100444 } else { 0o100222 },
            size: rustix::fs::fstat(self.file.as_ref())
                .map_err(|_| EIO)?
                .st_size as u64,
            modified: Timespec::default(),
            link: None,
            owner: ROOT_OWNER,
        };
        Ok(wire::attr(STDIN, &meta, entry))
    }

    fn request(&mut self, op: u32, input: Input<'_>) -> Reply<Vec<u8>> {
        match op {
            GETATTR => self.attr(false),
            OPEN => {
                let flags = input.word(0)?;
                if flags & 0x200 != 0 {
                    return Err(EROFS);
                }
                // Let PID 1 preserve O_WRONLY for Linux's read checks.
                // Reject writes synchronously and never reopen for writing.
                match flags & 3 {
                    0 if self.readable => Ok(wire::opened(UNTRACKED_HANDLE, false)),
                    0 => Err(EACCES),
                    1 if self.write_only_pending => {
                        self.write_only_pending = false;
                        Ok(wire::opened(UNTRACKED_HANDLE, true))
                    }
                    _ => Err(EROFS),
                }
            }
            READ if self.readable => {
                let offset = input.long(8)?;
                let size = input.word(16)? as usize;
                if size > MAX_IO || offset > i64::MAX as u64 {
                    return Err(EINVAL);
                }
                let mut bytes = vec![0; size];
                let count = self.file.read_at(&mut bytes, offset).map_err(|_| EIO)?;
                bytes.truncate(count);
                Ok(bytes)
            }
            READ | WRITE => Err(EBADF),
            SETATTR => Err(EROFS),
            RELEASE | FLUSH | FSYNC => Ok(Vec::new()),
            _ => Err(ENOSYS),
        }
    }
}

// FUSE opcodes, independent of the mount broker's private protocol.
const LOOKUP: u32 = 1;
const FORGET: u32 = 2;
const GETATTR: u32 = 3;
const SETATTR: u32 = 4;
const READLINK: u32 = 5;
const SYMLINK: u32 = 6;
const MKNOD: u32 = 8;
const MKDIR: u32 = 9;
const UNLINK: u32 = 10;
const RMDIR: u32 = 11;
const RENAME: u32 = 12;
const OPEN: u32 = 14;
const READ: u32 = 15;
const WRITE: u32 = 16;
const STATFS: u32 = 17;
const RELEASE: u32 = 18;
const FSYNC: u32 = 20;
const FLUSH: u32 = 25;
const INIT: u32 = 26;
const OPENDIR: u32 = 27;
const READDIR: u32 = 28;
const RELEASEDIR: u32 = 29;
const FSYNCDIR: u32 = 30;
const CREATE: u32 = 35;
const DESTROY: u32 = 38;
const BATCH_FORGET: u32 = 42;
const RENAME2: u32 = 45;

#[test]
fn root_readdir_keeps_handle_zero_when_seeking() -> Reply<()> {
    let mut export = Export::new(Vec::new(), None);
    let opened = export.dispatch(OPENDIR, ROOT, Input(&[0; 8]), ROOT_OWNER)?;
    assert_eq!(opened, [0; 16]);
    let mut request = [0; 40];
    wire::word(&mut request, 16, 32); // One directory entry at a time.
    for (offset, name) in [(0, b".".as_slice()), (1, b".."), (0, b".")] {
        wire::long(&mut request, 8, offset);
        let entry = export.dispatch(READDIR, ROOT, Input(&request), ROOT_OWNER)?;
        assert_eq!(Input(&entry).long(8)?, offset + 1);
        let len = Input(&entry).word(16)? as usize;
        assert_eq!(&entry[24..24 + len], name);
    }
    let other_node = (1 << 62) | 1;
    for op in [FSYNCDIR, RELEASEDIR] {
        assert!(
            export
                .dispatch(op, ROOT, Input(&request), ROOT_OWNER)?
                .is_empty()
        );
        assert_eq!(
            export.dispatch(op, other_node, Input(&request), ROOT_OWNER),
            Err(EBADF)
        );
    }
    wire::long(&mut request, 0, 1);
    for op in [READDIR, FSYNCDIR, RELEASEDIR] {
        assert_eq!(
            export.dispatch(op, ROOT, Input(&request), ROOT_OWNER),
            Err(EBADF)
        );
    }
    Ok(())
}
