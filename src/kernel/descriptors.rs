use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use crate::image::FileData;
use anyhow::Context as _;

use super::super::initramfs::{DirectoryEntry, FileMetadata};
use super::generated::numbers::{
    SYS_CLOSE_RANGE, SYS_COPY_FILE_RANGE, SYS_DUP, SYS_DUP3, SYS_FCNTL, SYS_GETDENTS64, SYS_IOCTL,
    SYS_LSEEK, SYS_MMAP, SYS_PIPE2, SYS_PREADV2, SYS_PWRITE64, SYS_PWRITEV, SYS_PWRITEV2, SYS_READ,
    SYS_READV, SYS_SENDFILE64, SYS_SPLICE, SYS_WRITE, SYS_WRITEV,
};
use super::{
    Descriptor, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_READ, FMODE_STREAM, FMODE_WRITE, O_CLOEXEC,
    O_NONBLOCK, S_IFIFO, Socket, Stream, SyscallContext, entry, io, read_u32, read_u64, write_u16,
    write_u32, write_u64,
};
use crate::kernel::tmpfs::TempNode;

#[path = "descriptors/reopen.rs"]
mod reopen;

// Bound each guest pipe independently of the host's tunables. Capacity
// describes how much data may be queued, not an eager allocation.
pub(super) const MAX_PIPE_SIZE: usize = 64 * 1024;
const PIPE_BUF: usize = 4096;
const CLOSE_RANGE_CLOEXEC: u32 = 4;
const CLOSE_RANGE_UNSHARE: u32 = 2;

pub(in crate::kernel) struct Pipe {
    capacity: usize,
    bytes: VecDeque<u8>,
    readers: usize,
    writers: usize,
    reader_generation: u64,
    writer_generation: u64,
    read_revision: u64,
    write_revision: u64,
}

impl Default for Pipe {
    fn default() -> Self {
        Self {
            capacity: MAX_PIPE_SIZE,
            bytes: VecDeque::new(),
            readers: 0,
            writers: 0,
            reader_generation: 0,
            writer_generation: 0,
            read_revision: 0,
            write_revision: 0,
        }
    }
}

pub(super) struct PipeEnd {
    pipe: Rc<RefCell<Pipe>>,
    readable: bool,
    writable: bool,
    pub(super) nonblocking: Cell<bool>,
}

impl PipeEnd {
    fn pair(nonblocking: bool) -> [Rc<Self>; 2] {
        let pipe = Rc::new(RefCell::new(Pipe::default()));
        [
            Self::open(pipe.clone(), true, false, nonblocking),
            Self::open(pipe, false, true, nonblocking),
        ]
    }

    pub(super) fn open(
        pipe: Rc<RefCell<Pipe>>,
        readable: bool,
        writable: bool,
        nonblocking: bool,
    ) -> Rc<Self> {
        let mut state = pipe.borrow_mut();
        if readable {
            state.readers += 1;
            state.reader_generation = state.reader_generation.wrapping_add(1);
        }
        if writable {
            state.writers += 1;
            state.writer_generation = state.writer_generation.wrapping_add(1);
        }
        drop(state);
        Rc::new(Self {
            pipe,
            readable,
            writable,
            nonblocking: Cell::new(nonblocking),
        })
    }

    pub(super) fn peer(pipe: &RefCell<Pipe>, write: bool) -> (usize, u64) {
        let state = pipe.borrow();
        if write {
            (state.readers, state.reader_generation)
        } else {
            (state.writers, state.writer_generation)
        }
    }

    pub(super) fn peer_ready(&self, generation: u64) -> bool {
        let (count, current) = Self::peer(&self.pipe, self.writable);
        count != 0 || generation != current
    }

    pub(super) fn capacity(&self) -> u64 {
        self.pipe.borrow().capacity as u64
    }

    pub(super) fn resize(&self, bytes: u32) -> u64 {
        let Some(size) = bytes.max(super::PAGE as u32).checked_next_power_of_two() else {
            return -22i64 as u64; // EINVAL
        };
        let size = size as usize;
        if size > MAX_PIPE_SIZE {
            return -1i64 as u64; // EPERM
        }
        let mut pipe = self.pipe.borrow_mut();
        if size < pipe.bytes.len() {
            return -16i64 as u64; // EBUSY
        }
        if size > pipe.capacity && pipe.bytes.len() == pipe.capacity {
            pipe.write_revision = pipe.write_revision.wrapping_add(1);
        }
        pipe.bytes.shrink_to(size);
        pipe.capacity = size;
        size as u64
    }

    pub(super) fn same_pipe(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.pipe, &other.pipe)
    }

    // Reserve no bytes across guest scheduling points. The socket receive
    // callback runs synchronously and can only consume this much input.
    pub(super) fn splice_room(&self) -> Result<usize, i32> {
        let pipe = self.pipe.borrow();
        if pipe.readers == 0 {
            return Err(32); // EPIPE
        }
        match pipe.capacity - pipe.bytes.len() {
            0 => Err(11), // EAGAIN
            room => Ok(room),
        }
    }

    pub(super) fn read(
        &self,
        count: u64,
        copy: impl FnOnce(&[u8]) -> anyhow::Result<usize>,
    ) -> anyhow::Result<u64> {
        let mut pipe = self.pipe.borrow_mut();
        if count == 0 {
            return Ok(0);
        }
        if pipe.bytes.is_empty() {
            return Ok(if pipe.writers == 0 { 0 } else { -11i64 as u64 });
        }
        let count = count.min(pipe.bytes.len() as u64) as usize;
        let was_full = pipe.bytes.len() == pipe.capacity;
        let copied = copy(&pipe.bytes.make_contiguous()[..count])?;
        pipe.bytes.drain(..copied);
        if was_full && copied != 0 {
            pipe.write_revision = pipe.write_revision.wrapping_add(1);
        }
        Ok(if copied == 0 {
            -14i64 as u64
        } else {
            copied as u64
        })
    }

    pub(super) fn write<B: AsRef<[u8]>>(
        &self,
        count: u64,
        read: impl FnOnce(usize) -> anyhow::Result<Option<B>>,
    ) -> anyhow::Result<u64> {
        let mut pipe = self.pipe.borrow_mut();
        if count == 0 {
            return Ok(0);
        }
        if pipe.readers == 0 {
            return Ok(-32i64 as u64);
        }
        let available = pipe.capacity - pipe.bytes.len();
        if available == 0 || (count <= PIPE_BUF as u64 && count > available as u64) {
            return Ok(-11i64 as u64);
        }
        let count = count.min(available as u64) as usize;
        let Some(bytes) = read(count)? else {
            return Ok(-14i64 as u64);
        };
        pipe.bytes.extend(bytes.as_ref());
        pipe.read_revision = pipe.read_revision.wrapping_add(1);
        Ok(count as u64)
    }

    pub(super) fn poll(&self) -> u64 {
        const POLLIN: u64 = 0x0001;
        const POLLOUT: u64 = 0x0004;
        const POLLERR: u64 = 0x0008;
        const POLLHUP: u64 = 0x0010;
        const POLLRDNORM: u64 = 0x0040;
        const POLLWRNORM: u64 = 0x0100;
        let pipe = self.pipe.borrow();
        let mut events = 0;
        if self.writable {
            let ready = if pipe.bytes.len() < pipe.capacity {
                POLLOUT | POLLWRNORM
            } else {
                0
            };
            let error = if pipe.readers == 0 { POLLERR } else { 0 };
            events |= ready | error;
        }
        if self.readable {
            let ready = if pipe.bytes.is_empty() {
                0
            } else {
                POLLIN | POLLRDNORM
            };
            let closed = if pipe.writers == 0 { POLLHUP } else { 0 };
            events |= ready | closed;
        }
        events
    }

    pub(super) fn poll_revisions(&self) -> [u64; 2] {
        let pipe = self.pipe.borrow();
        [pipe.read_revision, pipe.write_revision]
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        let mut state = self.pipe.borrow_mut();
        state.readers -= usize::from(self.readable);
        state.writers -= usize::from(self.writable);
    }
}

pub(in crate::kernel) struct FileState {
    // Only the original redirected stdin description publishes its file
    // position to the launcher. A procfs reopen gets an independent offset.
    pub(super) sync_input: Cell<bool>,
    pub(super) position: Cell<u64>,
    pub(super) flags: Cell<u32>,
}

#[derive(Clone)]
pub(in super::super) struct OpenFile<'image> {
    opener: Rc<()>,
    data: FileData<'image>,
    metadata: Option<FileMetadata>,
    directory: Option<Vec<DirectoryEntry<'image>>>,
    directory_path: Option<Vec<u8>>,
    binding: crate::kernel::guest_bind::Binding,
    temporary: Option<Rc<TempNode>>,
    notify_open: Option<Rc<crate::kernel::inotify::OpenFile>>,
    mode: u32,
    flags: u32,
    state: Option<Rc<FileState>>,
    stdio: Option<Rc<Stream>>,
    pipe: Option<Rc<PipeEnd>>,
    pub(in super::super) socket: Option<Rc<Socket<'image>>>,
    event: Option<super::EventFile<'image>>,
}

#[derive(Default)]
pub(in super::super) struct InheritedFiles<'image> {
    files: BTreeMap<u64, OpenFile<'image>>,
    descriptors: BTreeMap<u32, Descriptor>,
}

impl<'image> SyscallContext<'_, 'image> {
    pub(super) fn file_state(&mut self, memory: &[u8], file: u64) -> anyhow::Result<Rc<FileState>> {
        let position = read_u64(memory, file + io::FILE_FIELD_12 as u64)?;
        let flags = read_u32(memory, file + io::FILE_FIELD_6 as u64)? as u32;
        Ok(self
            .shared_file_states
            .entry(file)
            .or_insert_with(|| {
                Rc::new(FileState {
                    sync_input: Cell::new(false),
                    position: Cell::new(position),
                    flags: Cell::new(flags),
                })
            })
            .clone())
    }

    fn describe_file(&mut self, memory: &[u8], file: u64) -> anyhow::Result<OpenFile<'image>> {
        let mode = read_u32(memory, file + io::FILE_FIELD_1 as u64)? as u32;
        let flags = read_u32(memory, file + io::FILE_FIELD_6 as u64)? as u32;
        let state = if mode & FMODE_STREAM == 0 {
            Some(self.file_state(memory, file)?)
        } else {
            None
        };
        let handle = self.task.file(file)?;
        Ok(OpenFile {
            opener: handle.opener.clone(),
            data: handle.data.clone(),
            metadata: handle.metadata,
            directory: handle.directory.clone(),
            directory_path: handle.directory_path.clone(),
            binding: handle.binding.clone(),
            temporary: handle.temporary.clone(),
            notify_open: handle.notify_open.clone(),
            mode,
            flags,
            state,
            stdio: self.stream_files.get(&file).cloned(),
            pipe: self.pipes.get(&file).cloned(),
            socket: self.sockets.get(&file).cloned(),
            event: self.event_files.get(&file).cloned(),
        })
    }

    pub(super) fn transfer_files(
        &mut self,
        memory: &[u8],
        descriptors: &[u32],
    ) -> anyhow::Result<Result<Vec<OpenFile<'image>>, i32>> {
        let Some(files) = descriptors
            .iter()
            .map(|&fd| {
                self.descriptor_file(fd)
                    .filter(|file| self.control_file != Some(*file))
            })
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(Err(9)); // EBADF
        };
        Ok(Ok(files
            .into_iter()
            .map(|file| self.describe_file(memory, file))
            .collect::<anyhow::Result<_>>()?))
    }

    pub(super) fn fadvise(&self, memory: &[u8], regs: u64) -> anyhow::Result<u64> {
        let fd = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let Some(file) = self.descriptor_file(fd) else {
            return Ok(-9i64 as u64); // EBADF
        };
        if self.pipes.contains_key(&file)
            || self
                .task
                .file(file)?
                .metadata
                .is_some_and(|m| m.mode & super::S_IFMT == S_IFIFO)
        {
            return Ok(-29i64 as u64); // ESPIPE
        }
        let offset = read_u64(memory, regs + 8)? as i64;
        let len = read_u64(memory, regs + 16)? as i64;
        let advice = read_u32(memory, regs + 24)? as u32;
        // Like generic_fadvise on a filesystem without a backing device,
        // validate all six POSIX hints without changing host cache policy.
        if offset < 0 || len < 0 || advice > 5 {
            return Ok(-22i64 as u64); // EINVAL
        }
        Ok(0)
    }

    fn install_file_description(
        &mut self,
        memory: &mut [u8],
        description: OpenFile<'image>,
    ) -> anyhow::Result<u64> {
        let operations = self.stream_operations_for(&description.data);
        let file = self.task.open(memory, description.data)?;
        let handle = self
            .task
            .files
            .get_mut(&file)
            .context("Missing installed file")?;
        if let Some(metadata) = description
            .temporary
            .as_ref()
            .map(|node| node.metadata())
            .or(description.metadata)
        {
            write_u16(memory, handle.inode, metadata.mode)?;
        }
        handle.opener = description.opener;
        handle.metadata = description.metadata;
        handle.directory = description.directory;
        handle.directory_path = description.directory_path;
        handle.binding = description.binding;
        handle.temporary = description.temporary;
        handle.notify_open = description.notify_open;
        write_u32(memory, file + io::FILE_FIELD_1 as u64, description.mode)?;
        let flags = description
            .state
            .as_ref()
            .map_or(description.flags, |state| state.flags.get());
        write_u32(memory, file + io::FILE_FIELD_6 as u64, flags)?;
        if let Some(state) = description.state {
            write_u64(
                memory,
                file + io::FILE_FIELD_12 as u64,
                state.position.get(),
            )?;
            self.shared_file_states.insert(file, state);
        }
        if description.mode & FMODE_STREAM != 0 {
            write_u64(memory, file + io::FILE_FIELD_2 as u64, operations)?;
        }
        if let Some(stdio) = description.stdio {
            self.stream_files.insert(file, stdio);
        }
        if let Some(pipe) = description.pipe {
            self.pipes.insert(file, pipe);
        }
        if let Some(socket) = description.socket {
            self.sockets.insert(file, socket);
        }
        if let Some(event) = description.event {
            self.event_files.insert(file, event);
        }
        Ok(file)
    }

    pub(super) fn receive_files(
        &mut self,
        memory: &mut [u8],
        descriptors: Vec<u32>,
        files: Vec<OpenFile<'image>>,
        close_on_exec: bool,
    ) -> anyhow::Result<()> {
        for (fd, description) in descriptors.into_iter().zip(files) {
            let file = self.install_file_description(memory, description)?;
            self.files.insert(
                fd,
                Descriptor {
                    file: Some(file),
                    close_on_exec,
                },
            );
        }
        Ok(())
    }

    pub(in super::super) fn inherited_files(
        &mut self,
        memory: &[u8],
        exec: bool,
    ) -> anyhow::Result<InheritedFiles<'image>> {
        let mut inherited = InheritedFiles::default();
        for (&fd, slot) in &self.files {
            let Some(file) = slot.file else {
                continue;
            };
            if self.control_file == Some(file) || (exec && slot.close_on_exec) {
                if exec && let Some(node) = &self.task.file(file)?.temporary {
                    node.release_locks(self.task.pid);
                }
                continue;
            }
            inherited.descriptors.insert(
                fd,
                Descriptor {
                    file: Some(file),
                    close_on_exec: slot.close_on_exec,
                },
            );
        }
        for file in inherited.descriptors.values().filter_map(|slot| slot.file) {
            if let std::collections::btree_map::Entry::Vacant(entry) = inherited.files.entry(file) {
                entry.insert(self.describe_file(memory, file)?);
            }
        }
        Ok(inherited)
    }

    pub(in super::super) fn restore_files(
        &mut self,
        memory: &mut [u8],
        inherited: InheritedFiles<'image>,
    ) -> anyhow::Result<()> {
        self.files.clear();
        for file in std::mem::take(&mut self.stream_files).into_keys() {
            self.release_file(file)?;
        }
        let mut addresses = BTreeMap::new();
        for (old, description) in inherited.files {
            let file = self.install_file_description(memory, description)?;
            addresses.insert(old, (file, false));
        }
        for (fd, mut slot) in inherited.descriptors {
            let (file, seen) = addresses
                .get_mut(&slot.file.context("Missing inherited descriptor")?)
                .context("Missing inherited file address")?;
            if *seen {
                self.retain_file(*file)?;
            }
            *seen = true;
            slot.file = Some(*file);
            self.files.insert(fd, slot);
        }
        Ok(())
    }

    fn retain_file(&mut self, file: u64) -> anyhow::Result<()> {
        let handle = self
            .task
            .files
            .get_mut(&file)
            .context("Missing duplicated file")?;
        handle.duplicates += 1;
        Ok(())
    }

    pub(super) fn release_file(&mut self, file: u64) -> anyhow::Result<()> {
        let handle = self
            .task
            .files
            .get_mut(&file)
            .context("Missing closed file")?;
        if let Some(node) = &handle.temporary {
            node.release_locks(self.task.pid);
        }
        debug_assert_eq!(
            handle.duplicates as usize,
            self.files
                .values()
                .filter(|slot| slot.file == Some(file))
                .count()
        );
        if handle.duplicates > 0 {
            handle.duplicates -= 1;
            return Ok(());
        }
        self.task.close_handle(file)?;
        self.pipes.remove(&file);
        if self.sockets.remove(&file).is_some() {
            self.unix_sockets.roots_changed();
        }
        self.event_files.remove(&file);
        self.shared_file_states.remove(&file);
        self.stream_files.remove(&file);
        if self.control_file == Some(file) {
            self.control_file = None;
        }
        Ok(())
    }

    pub(super) fn shared_file_state(
        &self,
        registers: &[u64; 31],
    ) -> [Option<(u64, Rc<FileState>)>; 2] {
        if self.shared_file_states.is_empty() {
            return [None, None];
        }
        let lookup = |fd: u64| {
            let file = self.descriptor_file(fd as u32)?;
            self.shared_file_states
                .get(&file)
                .map(|state| (file, state.clone()))
        };
        let fd = match registers[8] {
            SYS_COPY_FILE_RANGE | SYS_SPLICE => {
                return [lookup(registers[0]), lookup(registers[2])];
            }
            SYS_SENDFILE64 => return [lookup(registers[0]), lookup(registers[1])],
            SYS_MMAP => registers[4],
            SYS_READ | SYS_READV | SYS_PREADV2 | SYS_WRITE | SYS_WRITEV | SYS_PWRITE64
            | SYS_PWRITEV | SYS_PWRITEV2 | SYS_GETDENTS64 | SYS_LSEEK | SYS_FCNTL | SYS_IOCTL => {
                registers[0]
            }
            _ => return [None, None],
        };
        [lookup(fd), None]
    }

    pub(super) fn descriptor_call(
        &mut self,
        memory: &mut [u8],
        call: u64,
        regs: u64,
    ) -> anyhow::Result<u64> {
        let first = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let second = read_u32(memory, regs + 8)? as u32;
        let third = read_u32(memory, regs + 16)? as u32;
        let fd = first as u32;
        match call {
            SYS_PIPE2 => self.pipe2(memory, first, second),
            SYS_DUP => self.duplicate(memory, fd, 0, false),
            SYS_DUP3 => {
                if fd == second || third & !(O_CLOEXEC as u32) != 0 {
                    return Ok(-22i64 as u64);
                }
                let Some(file) = self.descriptor_file(fd) else {
                    return Ok(-9i64 as u64);
                };
                if second >= self.fd_limit(memory)? {
                    return Ok(-9i64 as u64);
                }
                // Both descriptor numbers may already refer to this file.
                self.retain_file(file)?;
                let previous = self.files.insert(
                    second,
                    Descriptor {
                        file: Some(file),
                        close_on_exec: third != 0,
                    },
                );
                if let Some(file) = previous.and_then(|slot| slot.file) {
                    self.release_file(file)?;
                }
                Ok(u64::from(second))
            }
            SYS_CLOSE_RANGE => {
                if fd > second || third & !(CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_UNSHARE) != 0 {
                    return Ok(-22i64 as u64);
                }
                if third & CLOSE_RANGE_CLOEXEC != 0 {
                    for (_, slot) in self.files.range_mut(fd..=second) {
                        slot.close_on_exec = true;
                    }
                } else {
                    let closed: Vec<_> = self.files.range(fd..=second).map(|(&fd, _)| fd).collect();
                    for fd in closed {
                        if let Some(file) = self.files.remove(&fd).and_then(|slot| slot.file) {
                            self.release_file(file)?;
                        }
                    }
                }
                Ok(0)
            }
            _ => unreachable!("Not a descriptor syscall"),
        }
    }

    pub(super) fn available_fds(&self, minimum: u32, limit: u32) -> impl Iterator<Item = u32> + '_ {
        // A dense table is common when opening a sequence of files. Avoid
        // searching all lower descriptors again on every open.
        let count = self.files.len() as u32;
        let dense = self
            .files
            .last_key_value()
            .is_some_and(|(&last, _)| last + 1 == count);
        let first = if dense { minimum.max(count) } else { minimum };
        (first..limit).filter(|fd| !self.files.contains_key(fd))
    }

    pub(super) fn free_fd(&self, memory: &[u8]) -> anyhow::Result<Option<u32>> {
        Ok(self.available_fds(0, self.fd_limit(memory)?).next())
    }

    pub(super) fn free_fd_pair(&self, memory: &[u8]) -> anyhow::Result<Option<[u32; 2]>> {
        let mut free = self.available_fds(0, self.fd_limit(memory)?);
        Ok(free.next().zip(free.next()).map(|(a, b)| [a, b]))
    }

    pub(super) fn duplicate(
        &mut self,
        memory: &[u8],
        fd: u32,
        minimum: u32,
        close_on_exec: bool,
    ) -> anyhow::Result<u64> {
        let Some(file) = self.descriptor_file(fd) else {
            return Ok(-9i64 as u64);
        };
        let Some(new_fd) = self.available_fds(minimum, self.fd_limit(memory)?).next() else {
            return Ok(-24i64 as u64);
        };
        self.retain_file(file)?;
        self.files.insert(
            new_fd,
            Descriptor {
                file: Some(file),
                close_on_exec,
            },
        );
        Ok(u64::from(new_fd))
    }

    fn pipe2(&mut self, memory: &mut [u8], output: u64, flags: u32) -> anyhow::Result<u64> {
        if flags & !(O_CLOEXEC as u32 | O_NONBLOCK) != 0 {
            return Ok(-22i64 as u64);
        }
        let Some([read, write]) = self.free_fd_pair(memory)? else {
            return Ok(-24i64 as u64);
        };
        let mut pair = [0; 8];
        pair[..4].copy_from_slice(&read.to_le_bytes());
        pair[4..].copy_from_slice(&write.to_le_bytes());
        if self.store_user(output, &pair)? != 0 {
            return Ok(-14i64 as u64);
        }
        let pipe_inode = (1u64 << 63) | self.task.pid << 32 | u64::from(read);
        let ends = PipeEnd::pair(flags & O_NONBLOCK != 0);
        for (access, (fd, end)) in [read, write].into_iter().zip(ends).enumerate() {
            let file = self.task.open(memory, FileData::Bytes(b""))?;
            let inode = self.task.file(file)?.inode;
            let mode = S_IFIFO | 0o600;
            write_u16(memory, inode, mode)?;
            self.task
                .files
                .get_mut(&file)
                .context("Missing pipe file")?
                .metadata = Some(FileMetadata {
                inode: pipe_inode,
                mode,
                owner: self.task.credentials.effective(),
                links: 1,
                size: 0,
                device: 0,
                filesystem: crate::kernel::initramfs::Filesystem::Pipe,
                ..FileMetadata::default()
            });
            let fmode = [FMODE_READ | FMODE_CAN_READ, FMODE_WRITE | FMODE_CAN_WRITE][access];
            write_u32(memory, file + io::FILE_FIELD_1 as u64, FMODE_STREAM | fmode)?;
            write_u32(
                memory,
                file + io::FILE_FIELD_6 as u64,
                flags & O_NONBLOCK | access as u32,
            )?;
            write_u64(
                memory,
                file + io::FILE_FIELD_2 as u64,
                self.stream_operations,
            )?;
            self.pipes.insert(file, end);
            self.files.insert(
                fd,
                Descriptor {
                    file: Some(file),
                    close_on_exec: flags & O_CLOEXEC as u32 != 0,
                },
            );
        }
        Ok(0)
    }
}
