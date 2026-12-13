use crate::diagnostic::DiagnosticError;
use crate::diagnostic::Required as _;
use crate::guest::memory::KernelMemoryError;
use crate::kernel::FileSlotError;
use crate::kernel::{KernelError, KernelResult};
use std::cell::{Cell, OnceCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use crate::image::FileData;

use super::super::initramfs::{DirectoryEntry, FileMetadata};
use super::generated::numbers::{
    SYS_ACCEPT, SYS_ACCEPT4, SYS_CLOSE_RANGE, SYS_CONNECT, SYS_COPY_FILE_RANGE, SYS_DUP, SYS_DUP3,
    SYS_EPOLL_PWAIT, SYS_EPOLL_PWAIT2, SYS_FCNTL, SYS_FLOCK, SYS_GETDENTS64, SYS_IOCTL, SYS_LSEEK,
    SYS_MMAP, SYS_PIPE2, SYS_PREADV2, SYS_PWRITE64, SYS_PWRITEV, SYS_PWRITEV2, SYS_READ, SYS_READV,
    SYS_RECVFROM, SYS_RECVMSG, SYS_SENDFILE64, SYS_SENDMMSG, SYS_SENDMSG, SYS_SENDTO, SYS_SPLICE,
    SYS_TEE, SYS_UNSHARE, SYS_WRITE, SYS_WRITEV,
};
use super::{
    Descriptor, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_READ, FMODE_STREAM, FMODE_WRITE, O_CLOEXEC,
    O_DIRECT, O_NONBLOCK, S_IFIFO, Socket, Stream, SyscallContext, entry, io, read_u32, read_u64,
    write_u16, write_u32, write_u64,
};
use crate::kernel::record_locks::Record;
use crate::kernel::tmpfs::TempNode;

#[path = "descriptors/control_io.rs"]
mod control_io;
pub(in crate::kernel::run) use control_io::ControlIo;

#[path = "descriptors/reopen.rs"]
mod reopen;

#[path = "descriptors/tables.rs"]
mod tables;
pub(super) use tables::{CopyTableError, FileTable};

// Bound each guest pipe independently of the host's tunables. Capacity
// describes how much data may be queued, not an eager allocation.
pub(super) const MAX_PIPE_SIZE: usize = 64 * 1024;

#[path = "descriptors/pipe.rs"]
mod pipe;
pub(in crate::kernel) use pipe::Pipe;
pub(super) use pipe::{PendingPipeWrite, PipeEnd};

pub(in crate::kernel) struct FileState {
    pub(in crate::kernel) record_locks: OnceCell<Box<crate::kernel::record_locks::Registration>>,
    // An mmap can outlive the descriptor that opened the file.
    _open_node: Option<Rc<crate::kernel::tmpfs::OpenNode>>,
    // Only the original redirected stdin description publishes its file
    // position to the launcher. A procfs reopen gets an independent offset.
    pub(super) sync_input: Cell<bool>,
    pub(super) position: Cell<u64>,
    pub(super) flags: Cell<u32>,
}

#[derive(Clone)]
pub(in super::super) struct OpenFile<'image> {
    exported: std::cell::OnceCell<Rc<()>>,
    opener: Rc<()>,
    maps_image: Option<std::rc::Weak<crate::kernel::GuestProgram>>,
    data: FileData<'image>,
    metadata: Option<FileMetadata>,
    directory: Option<Vec<DirectoryEntry<'image>>>,
    directory_path: Option<Vec<u8>>,
    binding: crate::kernel::guest_bind::Binding,
    temporary: Option<Rc<TempNode>>,
    open_node: Option<Rc<crate::kernel::tmpfs::OpenNode>>,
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
    owner: Option<Rc<tables::TableOwner>>,
    files: BTreeMap<u64, OpenFile<'image>>,
    descriptors: BTreeMap<u32, Descriptor>,
}

// A sleeping syscall retains its open file descriptions, even when another
// thread closes the last descriptor or reuses the number. The references
// are private to the blocked thread and invisible to fork and /proc/self/fd.
pub(super) enum BlockedFiles {
    Io {
        first: (u32, u64),
        second: Option<(u32, u64)>,
    },
    RecordLock {
        fd: u32,
        file: u64,
        request: Record,
    },
}

impl BlockedFiles {
    fn iter(&self) -> impl Iterator<Item = (u32, u64)> {
        let (first, second) = match self {
            Self::Io { first, second } => (*first, *second),
            Self::RecordLock { fd, file, .. } => ((*fd, *file), None),
        };
        std::iter::once(first).chain(second)
    }
}

impl<'image> SyscallContext<'_, 'image> {
    pub(super) fn descriptor_file(&self, fd: u32) -> Option<u64> {
        if !self.blocked_files.is_empty()
            && let Some(held) = self.blocked_files.get(&self.threads.tid())
            && let Some((_, file)) = held.iter().find(|&(number, _)| number == fd)
        {
            return Some(file);
        }
        self.files.get(&fd).and_then(|slot| slot.file)
    }

    pub(in super::super) fn hold_blocked_files(
        &mut self,
        regs: &[u64; 31],
    ) -> Result<(), DiagnosticError> {
        // With no sibling, only a signal could change this thread's table.
        // Delivering a signal ends this syscall, even when it will restart.
        if self.threads.count() == 1 && !self.files.shared() {
            return Ok(());
        }
        let other = match regs[8] {
            SYS_READ | SYS_READV | SYS_WRITE | SYS_WRITEV | SYS_PREADV2 | SYS_PWRITEV2
            | SYS_CONNECT | SYS_ACCEPT | SYS_ACCEPT4 | SYS_RECVFROM | SYS_RECVMSG | SYS_SENDTO
            | SYS_SENDMSG | SYS_SENDMMSG | SYS_EPOLL_PWAIT | SYS_EPOLL_PWAIT2 | SYS_FLOCK
            | SYS_IOCTL => None,
            SYS_TEE | SYS_SENDFILE64 => Some(regs[1]),
            SYS_SPLICE | SYS_COPY_FILE_RANGE => Some(regs[2]),
            _ => return Ok(()),
        };
        let lookup = |value: u64| -> Result<_, DiagnosticError> {
            let fd = value as u32;
            Ok((
                fd,
                self.descriptor_file(fd)
                    .or_invariant("Missing blocked descriptor")?,
            ))
        };
        let held = BlockedFiles::Io {
            first: lookup(regs[0])?,
            second: other.map(lookup).transpose()?,
        };
        for (_, file) in held.iter() {
            self.retain_file(file)?;
        }
        self.blocked_files.insert(self.threads.tid(), held);
        Ok(())
    }

    pub(super) fn hold_record_lock(
        &mut self,
        fd: u32,
        file: u64,
        request: Record,
    ) -> Result<(), DiagnosticError> {
        self.retain_file(file)?;
        self.blocked_files.insert(
            self.threads.tid(),
            BlockedFiles::RecordLock { fd, file, request },
        );
        Ok(())
    }

    pub(in super::super) fn release_blocked_files(&mut self) -> Result<(), DiagnosticError> {
        if let Some(held) = self.blocked_files.remove(&self.threads.tid()) {
            for (_, file) in held.iter() {
                self.put_file(file)?;
            }
        }
        Ok(())
    }

    // An unrelated process may be making progress while this read sleeps.
    // Wake on data or EOF, and recheck flags changed by another thread.
    pub(in super::super) fn pipe_read_sleeping(&self, regs: &[u64; 31]) -> bool {
        matches!(regs[8], SYS_READ | SYS_READV)
            && self
                .descriptor_file(regs[0] as u32)
                .and_then(|file| self.pipes.get(&file))
                .is_some_and(|pipe| {
                    !pipe.nonblocking.get()
                        && pipe.poll() & (crate::guest::io::POLLIN | crate::guest::io::POLLHUP) == 0
                })
    }

    pub(super) fn file_state(&mut self, memory: &[u8], file: u64) -> KernelResult<Rc<FileState>> {
        if let Some(state) = self.shared_file_states.get(&file) {
            return Ok(state.clone());
        }
        let position = read_u64(memory, file + io::FILE_FIELD_12 as u64)?;
        let flags = read_u32(memory, file + io::FILE_FIELD_6 as u64)? as u32;
        let state = Rc::new(FileState {
            record_locks: OnceCell::new(),
            _open_node: self.task.file(file)?.open_node.clone(),
            sync_input: Cell::new(false),
            position: Cell::new(position),
            flags: Cell::new(flags),
        });
        self.shared_file_states.insert(file, state.clone());
        Ok(state)
    }

    pub(super) fn describe_file(
        &mut self,
        memory: &[u8],
        file: u64,
    ) -> KernelResult<OpenFile<'image>> {
        let mode = read_u32(memory, file + io::FILE_FIELD_1 as u64)? as u32;
        let flags = read_u32(memory, file + io::FILE_FIELD_6 as u64)? as u32;
        let state = if mode & FMODE_STREAM == 0 {
            Some(self.file_state(memory, file)?)
        } else {
            None
        };
        let handle = self.task.file(file)?;
        handle.exported.get_or_init(|| Rc::new(()));
        Ok(OpenFile {
            exported: handle.exported.clone(),
            opener: handle.opener.clone(),
            maps_image: handle.maps_image.clone(),
            data: handle.data.clone(),
            metadata: handle.metadata,
            directory: handle.directory.clone(),
            directory_path: handle.directory_path.clone(),
            binding: handle.binding.clone(),
            temporary: handle.temporary.clone(),
            open_node: handle.open_node.clone(),
            mode,
            flags,
            state,
            stdio: self.stream_files.get(&file).cloned(),
            pipe: self.pipes.get(&file).cloned(),
            socket: self.sockets.get(&file).cloned(),
            event: self.event_files.get(&file).cloned(),
        })
    }

    pub(super) fn fadvise(&self, memory: &[u8], regs: u64) -> KernelResult<u64> {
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
    ) -> KernelResult<u64> {
        let operations = self.stream_operations_for(&description.data);
        let (file, handle) = match self.task.open(memory, description.data) {
            Ok(pair) => pair,
            Err(FileSlotError::Full) => {
                crate::diagnostic::bail!("Missing reserved guest file slot")
            }
            Err(FileSlotError::Occupied(error)) => return Err(KernelError::Diagnostic(error)),
            Err(FileSlotError::Memory(error)) => return Err(KernelError::Memory(error)),
        };
        if let Some(metadata) = description
            .temporary
            .as_ref()
            .map(|node| node.metadata())
            .or(description.metadata)
        {
            write_u16(memory, handle.inode, metadata.mode)?;
        }
        handle.opener = description.opener;
        handle.exported = description.exported;
        handle.maps_image = description.maps_image;
        handle.metadata = description.metadata;
        handle.directory = description.directory;
        handle.directory_path = description.directory_path;
        handle.binding = description.binding;
        handle.temporary = description.temporary;
        handle.open_node = description.open_node;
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
    ) -> KernelResult<()> {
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
    ) -> KernelResult<InheritedFiles<'image>> {
        let mut inherited = InheritedFiles::default();
        if exec && !self.files.shared() {
            // Exec detaches a CLONE_FILES process before closing CLOEXEC fds.
            // Otherwise the caller's table and its POSIX locks survive.
            inherited.owner = Some(self.files.owner.clone());
        }
        for (&fd, slot) in self.files.iter() {
            let Some(file) = slot.file else {
                continue;
            };
            if self.control_file == Some(file) || (exec && slot.close_on_exec) {
                if let Some(owner) = &inherited.owner {
                    self.task
                        .rootfs
                        .record_locks
                        .close(self.task.file(file)?, &owner.key);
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
    ) -> KernelResult<()> {
        self.files.clear_initial_slots();
        for file in std::mem::take(&mut self.stream_files).into_keys() {
            self.release_file(file)?;
        }
        if let Some(owner) = inherited.owner {
            self.files.owner = owner;
        }
        let mut addresses = BTreeMap::new();
        for (old, description) in inherited.files {
            let file = self.install_file_description(memory, description)?;
            addresses.insert(old, (file, false));
        }
        for (fd, mut slot) in inherited.descriptors {
            let (file, seen) = addresses
                .get_mut(&slot.file.or_invariant("Missing inherited descriptor")?)
                .or_invariant("Missing inherited file address")?;
            if *seen {
                self.retain_file(*file)?;
            }
            *seen = true;
            slot.file = Some(*file);
            self.files.insert(fd, slot);
        }
        Ok(())
    }

    fn retain_file(&mut self, file: u64) -> Result<(), DiagnosticError> {
        let handle = self
            .task
            .files
            .get_mut(&file)
            .or_invariant("Missing duplicated file")?;
        handle.duplicates += 1;
        Ok(())
    }

    pub(super) fn release_file(&mut self, file: u64) -> Result<(), DiagnosticError> {
        let handle = self
            .task
            .files
            .get(&file)
            .or_invariant("Missing closed file")?;
        self.task
            .rootfs
            .record_locks
            .close(handle, &self.files.owner.key);
        self.put_file(file)
    }

    // Only a real descriptor close releases process-owned record locks.
    fn put_file(&mut self, file: u64) -> Result<(), DiagnosticError> {
        let handle = self
            .task
            .files
            .get_mut(&file)
            .or_invariant("Missing file reference")?;
        debug_assert_eq!(
            handle.duplicates as usize,
            self.files
                .values()
                .filter(|slot| slot.file == Some(file))
                .count()
                + self
                    .parked_files
                    .values()
                    .flat_map(|table| table.values())
                    .filter(|slot| slot.file == Some(file))
                    .count()
                + self
                    .blocked_files
                    .values()
                    .flat_map(BlockedFiles::iter)
                    .filter(|&(_, held)| held == file)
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
    ) -> KernelResult<u64> {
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
            SYS_UNSHARE => match first {
                0 => Ok(0),
                super::process_syscalls::CLONE_FILES => {
                    self.unshare_files(None).map_err(KernelError::Diagnostic)
                }
                // Do not partially apply requests for unsupported namespaces.
                _ => Ok(-38i64 as u64),
            },
            SYS_CLOSE_RANGE => self
                .close_range(fd, second, third)
                .map_err(KernelError::Diagnostic),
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

    pub(super) fn free_fd(&self, memory: &[u8]) -> Result<Option<u32>, KernelMemoryError> {
        if self.available_slots() == 0 {
            return Ok(None);
        }
        Ok(self.available_fds(0, self.fd_limit(memory)?).next())
    }

    pub(super) fn free_fd_pair(
        &self,
        memory: &[u8],
    ) -> Result<Option<[u32; 2]>, KernelMemoryError> {
        // Do this before publishing either descriptor to the guest.
        if self.available_slots() < 2 {
            return Ok(None);
        }
        let mut free = self.available_fds(0, self.fd_limit(memory)?);
        Ok(free.next().zip(free.next()).map(|(a, b)| [a, b]))
    }

    pub(super) fn duplicate(
        &mut self,
        memory: &[u8],
        fd: u32,
        minimum: u32,
        close_on_exec: bool,
    ) -> KernelResult<u64> {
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

    fn pipe2(&mut self, memory: &mut [u8], output: u64, flags: u32) -> KernelResult<u64> {
        if flags & !(O_CLOEXEC as u32 | O_NONBLOCK | O_DIRECT) != 0 {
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
        let pipe_inode = self.task.rootfs.new_stream_inode();
        let ends = PipeEnd::pair(flags);
        for (access, (fd, end)) in [read, write].into_iter().zip(ends).enumerate() {
            let owner = self.task.credentials.effective();
            let (file, handle) = match self.task.open(memory, FileData::Bytes(b"")) {
                Ok(pair) => pair,
                Err(FileSlotError::Full) => return Ok(-23i64 as u64),
                Err(FileSlotError::Occupied(error)) => return Err(KernelError::Diagnostic(error)),
                Err(FileSlotError::Memory(error)) => return Err(KernelError::Memory(error)),
            };
            let inode = handle.inode;
            let mode = S_IFIFO | 0o600;
            write_u16(memory, inode, mode)?;
            handle.metadata = Some(FileMetadata {
                inode: pipe_inode,
                mode,
                owner,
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
                flags & O_NONBLOCK | u32::from(end.direct.get()) * O_DIRECT | access as u32,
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
