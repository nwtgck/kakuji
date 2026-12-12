use std::borrow::Cow;
use std::rc::Rc;

use crate::kernel::credentials::{READ, WRITE};
use crate::kernel::initramfs::{GuestPath, WorkingDirectory};
use anyhow::Context as _;

use super::generated::numbers::{
    SYS_FALLOCATE, SYS_FCHMOD, SYS_FCHMODAT2, SYS_FCHOWN, SYS_FCHOWNAT, SYS_FDATASYNC, SYS_FSYNC,
    SYS_FTRUNCATE, SYS_MKDIRAT, SYS_MKNODAT, SYS_UNLINKAT, SYS_WRITE,
};
use super::{
    AT_FDCWD, Descriptor, FMODE_ATOMIC_POS, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_LSEEK,
    FMODE_PREAD, FMODE_PWRITE, FMODE_READ, FMODE_STREAM, FMODE_WRITE, FileData, O_CLOEXEC, O_CREAT,
    O_DIRECTORY, O_EXCL, O_NONBLOCK, PAGE, PipeEnd, S_IFIFO, S_IFMT, SyscallContext, UserString,
    entry, io, read_u32, read_u64, write_u16, write_u32, write_u64,
};
use crate::kernel::tmpfs::{LockKind, NodeKind, RenameMode, TempNode, TempPath};

const O_TRUNC: u64 = 0x200;
const O_APPEND: u64 = 0x400;
const AT_REMOVEDIR: u64 = 0x200;
const EAGAIN: i32 = 11;
const EFAULT: i32 = 14;
const EINVAL: i32 = 22;

fn errno(error: i32) -> u64 {
    (-i64::from(error)) as u64
}

pub(super) struct FifoOpen {
    node: Rc<TempNode>,
    pipe: Rc<PipeEnd>,
    pending_generation: Option<u64>,
}

impl SyscallContext<'_, '_> {
    pub(super) fn memfd_create(&mut self, memory: &mut [u8], regs: u64) -> anyhow::Result<u64> {
        const MFD_CLOEXEC: u64 = 1;
        const MFD_ALLOW_SEALING: u64 = 2;
        let address = read_u64(memory, regs)?;
        let flags = read_u32(memory, regs + 8)?;
        if flags & !(MFD_CLOEXEC | MFD_ALLOW_SEALING) != 0 {
            return Ok(errno(EINVAL));
        }
        let name = match self.cpu.user_c_string(&self.task.user, address)? {
            UserString::Value(name) if name.len() <= 249 => name,
            UserString::Fault => return Ok(errno(EFAULT)),
            _ => return Ok(errno(EINVAL)),
        };
        let Some(fd) = self.free_socket_fd() else {
            return Ok(errno(24));
        };
        let owner = self.task.credentials.effective();
        let node = match self.task.rootfs.temporary.borrow_mut().memfd(
            name,
            owner,
            flags & MFD_ALLOW_SEALING != 0,
        ) {
            Ok(node) => node,
            Err(error) => return Ok(errno(error)),
        };
        let file = self.task.open(memory, FileData::Bytes(b""))?;
        let handle = self
            .task
            .files
            .get_mut(&file)
            .context("Missing memfd handle")?;
        write_u16(memory, handle.inode, node.metadata().mode)?;
        handle.temporary = Some(node);
        let mode = FMODE_READ
            | FMODE_WRITE
            | FMODE_LSEEK
            | FMODE_PREAD
            | FMODE_PWRITE
            | FMODE_ATOMIC_POS
            | FMODE_CAN_READ
            | FMODE_CAN_WRITE;
        write_u32(memory, file + io::FILE_FIELD_1 as u64, mode)?;
        write_u32(memory, file + io::FILE_FIELD_6 as u64, 2)?;
        self.files.insert(
            fd,
            Descriptor {
                file: Some(file),
                close_on_exec: flags & MFD_CLOEXEC != 0,
            },
        );
        Ok(u64::from(fd))
    }

    pub(super) fn flock(&mut self, memory: &[u8], regs: u64) -> anyhow::Result<u64> {
        const LOCK_NB: u64 = 4;
        let fd = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let operation = read_u32(memory, regs + 8)?;
        let kind = match operation & !LOCK_NB {
            1 => Some(LockKind::Read),
            2 => Some(LockKind::Write),
            8 => None,
            _ => return Ok(errno(EINVAL)),
        };
        let Some(file) = self.descriptor_file(fd) else {
            return Ok(errno(9));
        };
        let Some(node) = self
            .task
            .file(file)?
            .temporary
            .clone()
            .filter(|node| node.is_file())
        else {
            return Ok(errno(95));
        };
        let owner = self.file_state(memory, file)?;
        let result = node.flock(&owner, kind);
        self.waiting = result == Err(EAGAIN) && operation & LOCK_NB == 0;
        Ok(result.map_or_else(errno, |()| 0))
    }

    pub(super) fn change_file_attributes(
        &mut self,
        memory: &[u8],
        call: u64,
        regs: u64,
    ) -> anyhow::Result<u64> {
        const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        const AT_EMPTY_PATH: u64 = 0x1000;
        let fd = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as i32;
        let direct = matches!(call, SYS_FCHMOD | SYS_FCHOWN);
        let node = if direct {
            self.node_for_attributes(fd)?
        } else {
            let flags = match call {
                SYS_FCHMODAT2 => read_u32(memory, regs + 24)?,
                SYS_FCHOWNAT => read_u32(memory, regs + 32)?,
                _ => 0,
            };
            if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
                return Ok(errno(EINVAL));
            }
            let address = read_u64(memory, regs + 8)?;
            let name = match self.cpu.user_c_string(&self.task.user, address)? {
                UserString::Value(name) => name,
                UserString::Fault => return Ok(errno(EFAULT)),
                UserString::TooLong => return Ok(errno(36)),
            };
            if name.is_empty() {
                if flags & AT_EMPTY_PATH == 0 {
                    return Ok(errno(2));
                }
                self.node_for_attributes(fd)?
            } else {
                let name = match self.path_at(fd, &name)? {
                    Ok(name) => name,
                    Err(error) => return Ok(errno(error)),
                };
                let rootfs = self.task.rootfs;
                let identity = self.task.credentials.file_identity(false);
                let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
                match rootfs.resolve(&name, follow, identity) {
                    Ok(GuestPath::Temporary(path)) => path.node.ok_or(2),
                    Ok(GuestPath::Image(_)) => Err(30),
                    Err(error) => Err(error),
                }
            }
        };
        let node = match node {
            Ok(node) => node,
            Err(error) => return Ok(errno(error)),
        };
        let identity = self.task.credentials.file_identity(false);
        let args = regs + if direct { 8 } else { 16 };
        let first = read_u32(memory, args)? as u32;
        let result = if matches!(call, SYS_FCHOWN | SYS_FCHOWNAT) {
            node.change_owner(identity, first, read_u32(memory, args + 8)? as u32)
        } else if node.link().is_some() {
            Err(95) // EOPNOTSUPP
        } else {
            node.change_mode(identity, first as u16)
        };
        Ok(result.map_or_else(errno, |()| 0))
    }

    fn node_for_attributes(&self, fd: i32) -> anyhow::Result<Result<Rc<TempNode>, i32>> {
        if fd == AT_FDCWD {
            return Ok(match &self.working_directory {
                WorkingDirectory::Temporary(node) => Ok(node.clone()),
                _ => Err(30),
            });
        }
        let Some(file) = self.descriptor_file(fd as u32) else {
            return Ok(Err(9));
        };
        Ok(self.task.file(file)?.temporary.clone().ok_or(30))
    }

    pub(super) fn set_umask(&mut self, memory: &[u8], regs: u64) -> anyhow::Result<u64> {
        let mask = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u16 & 0o777;
        Ok(u64::from(std::mem::replace(&mut self.umask, mask)))
    }

    pub(super) fn path_at<'path>(
        &self,
        fd: i32,
        name: &'path [u8],
    ) -> anyhow::Result<Result<Cow<'path, [u8]>, i32>> {
        if name.starts_with(b"/") || name.is_empty() {
            return Ok(Ok(Cow::Borrowed(name)));
        }
        let base = if fd == AT_FDCWD {
            self.working_directory.path(self.task.rootfs)
        } else {
            let Some(file) = self.descriptor_file(fd as u32) else {
                return Ok(Err(9)); // EBADF
            };
            let handle = self.task.file(file)?;
            if handle.directory.is_none() {
                return Ok(Err(20)); // ENOTDIR
            }
            match &handle.temporary {
                Some(node) => self
                    .task
                    .rootfs
                    .temporary
                    .borrow()
                    .path_of(node)
                    .map(|path| Cow::Owned([b"/", path].concat())),
                None => handle.directory_path.as_deref().map(Cow::Borrowed),
            }
        };
        let Some(base) = base else {
            return Ok(Err(2)); // ENOENT
        };
        if base == b"/".as_slice() {
            return Ok(Ok(Cow::Borrowed(name)));
        }
        let path = base.as_ref();
        if path.len() + 1 + name.len() >= PAGE {
            return Ok(Err(36)); // ENAMETOOLONG
        }
        Ok(Ok(Cow::Owned([path, b"/", name].concat())))
    }

    pub(super) fn open_temporary(
        &mut self,
        memory: &mut [u8],
        path: TempPath,
        flags: u64,
        mode: u16,
    ) -> anyhow::Result<u64> {
        let read = flags & 3 != 1;
        let write = flags & 3 == 1 || flags & 3 == 2;
        if flags & 3 == 3 {
            return Ok(errno(EINVAL));
        }
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        let node = if let Some(node) = &path.node {
            if flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL) {
                return Ok(errno(17)); // EEXIST
            }
            if node.link().is_some() {
                return Ok(errno(40)); // ELOOP
            }
            let access = if read { READ } else { 0 }
                | if write || flags & O_TRUNC != 0 {
                    WRITE
                } else {
                    0
                };
            if !node.allows(identity, access) {
                return Ok(errno(13));
            }
            node.clone()
        } else {
            if flags & O_CREAT == 0 {
                return Ok(errno(2)); // ENOENT
            }
            if path.trailing_slash || flags & O_DIRECTORY != 0 {
                return Ok(errno(EINVAL));
            }
            match rootfs.temporary.borrow_mut().create(
                &path,
                mode & 0o777 & !self.umask,
                NodeKind::File,
                identity,
            ) {
                Ok(node) => node,
                Err(error) => return Ok(errno(error)),
            }
        };
        let entries = if node.is_directory() {
            if write || flags & (O_CREAT | O_TRUNC) != 0 {
                return Ok(errno(21)); // EISDIR
            }
            match rootfs.temporary_directory(&path)? {
                Ok(entries) => Some(entries),
                Err(error) => return Ok(errno(error)),
            }
        } else {
            if flags & O_DIRECTORY != 0 {
                return Ok(errno(20)); // ENOTDIR
            }
            if node.is_fifo() {
                let pipe = node.pipe();
                let nonblocking = flags & u64::from(O_NONBLOCK) != 0;
                let (peers, generation) = PipeEnd::peer(&pipe, write);
                if write && !read && nonblocking && peers == 0 {
                    return Ok(errno(6)); // ENXIO
                }
                let pending_generation =
                    (!nonblocking && read != write && peers == 0).then_some(generation);
                let pipe = PipeEnd::open(pipe, read, write, nonblocking);
                return self.finish_fifo_open(
                    memory,
                    FifoOpen {
                        node,
                        pipe,
                        pending_generation,
                    },
                    flags,
                );
            }
            if !node.is_file() {
                return Ok(errno(6)); // ENXIO
            }
            if path.node.is_some()
                && flags & O_TRUNC != 0
                && let Err(error) = node.truncate(0)
            {
                return Ok(errno(error));
            }
            None
        };
        let file = self.task.open(memory, FileData::Bytes(b""))?;
        let handle = self
            .task
            .files
            .get_mut(&file)
            .context("Missing temporary file handle")?;
        write_u16(memory, handle.inode, node.metadata().mode)?;
        handle.notify_open = Some(crate::kernel::inotify::OpenFile::new(node.clone(), write));
        handle.temporary = Some(node);
        handle.directory = entries;
        let mut mode = FMODE_LSEEK | FMODE_ATOMIC_POS;
        if read {
            mode |= FMODE_READ | FMODE_PREAD | FMODE_CAN_READ;
        }
        if write {
            mode |= FMODE_WRITE | FMODE_PWRITE | FMODE_CAN_WRITE;
        }
        write_u32(memory, file + io::FILE_FIELD_1 as u64, mode)?;
        write_u32(
            memory,
            file + io::FILE_FIELD_6 as u64,
            (flags & !O_CLOEXEC) as u32,
        )?;
        Ok(file)
    }

    pub(super) fn finish_fifo_open(
        &mut self,
        memory: &mut [u8],
        pending: FifoOpen,
        flags: u64,
    ) -> anyhow::Result<u64> {
        if pending
            .pending_generation
            .is_some_and(|generation| !pending.pipe.peer_ready(generation))
        {
            self.fifo_waiters.insert(self.threads.tid(), pending);
            self.waiting = true;
            return Ok(errno(EAGAIN));
        }
        let file = self.task.open(memory, FileData::Bytes(b""))?;
        let handle = self
            .task
            .files
            .get_mut(&file)
            .context("Missing FIFO handle")?;
        write_u16(memory, handle.inode, pending.node.metadata().mode)?;
        handle.temporary = Some(pending.node);
        self.pipes.insert(file, pending.pipe);
        let mut mode = FMODE_STREAM;
        if flags & 3 != 1 {
            mode |= FMODE_READ | FMODE_CAN_READ;
        }
        if flags & 3 != 0 {
            mode |= FMODE_WRITE | FMODE_CAN_WRITE;
        }
        write_u32(memory, file + io::FILE_FIELD_1 as u64, mode)?;
        write_u64(
            memory,
            file + io::FILE_FIELD_2 as u64,
            self.stream_operations,
        )?;
        write_u32(
            memory,
            file + io::FILE_FIELD_6 as u64,
            (flags & !O_CLOEXEC) as u32,
        )?;
        Ok(file)
    }

    pub(super) fn temporary_path_call(
        &mut self,
        memory: &[u8],
        call: u64,
        regs: u64,
    ) -> anyhow::Result<u64> {
        let fd = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as i32;
        let address = read_u64(memory, regs + 8)?;
        let option = read_u64(memory, regs + 16)?;
        let name = match self.load_at_path(fd, address)? {
            Ok(name) => name,
            Err(error) => return Ok(errno(error)),
        };
        if call == SYS_UNLINKAT && option & !AT_REMOVEDIR != 0 {
            return Ok(errno(EINVAL));
        }
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        let path = match rootfs.resolve_entry(&name, identity) {
            Ok(GuestPath::Temporary(path)) => path,
            Ok(GuestPath::Image(_)) if call == SYS_MKDIRAT => return Ok(errno(17)), // EEXIST
            Ok(GuestPath::Image(_)) => return Ok(errno(30)),                        // EROFS
            Err(error) => return Ok(errno(error)),
        };
        let mut temporary = rootfs.temporary.borrow_mut();
        let result = match call {
            SYS_MKNODAT if option as u16 & S_IFMT != S_IFIFO => Err(1), // EPERM
            SYS_MKDIRAT | SYS_MKNODAT => temporary
                .create(
                    &path,
                    option as u16 & 0o777 & !self.umask,
                    if call == SYS_MKDIRAT {
                        NodeKind::Directory
                    } else {
                        NodeKind::Fifo
                    },
                    identity,
                )
                .map(|_| ()),
            SYS_UNLINKAT => temporary.remove(&path, option & AT_REMOVEDIR != 0, identity),
            _ => unreachable!("Not a temporary path syscall"),
        };
        Ok(result.map_or_else(errno, |()| 0))
    }

    pub(super) fn symlink_at(&mut self, memory: &[u8], regs: u64) -> anyhow::Result<u64> {
        let target = match self
            .cpu
            .user_c_string(&self.task.user, read_u64(memory, regs)?)?
        {
            UserString::Value(target) if !target.is_empty() => target,
            UserString::Value(_) => return Ok(errno(2)), // ENOENT
            UserString::Fault => return Ok(errno(EFAULT)),
            UserString::TooLong => return Ok(errno(36)), // ENAMETOOLONG
        };
        let fd = read_u32(memory, regs + 8)? as i32;
        let name = match self.load_at_path(fd, read_u64(memory, regs + 16)?)? {
            Ok(name) => name,
            Err(error) => return Ok(errno(error)),
        };
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        let path = match rootfs.resolve_entry(&name, identity) {
            Ok(GuestPath::Temporary(path)) => path,
            Ok(GuestPath::Image(_)) => return Ok(errno(30)), // EROFS
            Err(error) => return Ok(errno(error)),
        };
        Ok(rootfs
            .temporary
            .borrow_mut()
            .symlink(&path, target, identity)
            .map_or_else(errno, |()| 0))
    }

    pub(super) fn load_at_path(
        &mut self,
        fd: i32,
        address: u64,
    ) -> anyhow::Result<Result<Vec<u8>, i32>> {
        let name = match self.cpu.user_c_string(&self.task.user, address)? {
            UserString::Value(name) if !name.is_empty() => name,
            UserString::Value(_) => return Ok(Err(2)),
            UserString::Fault => return Ok(Err(EFAULT)),
            UserString::TooLong => return Ok(Err(36)), // ENAMETOOLONG
        };
        Ok(match self.path_at(fd, &name)? {
            Ok(Cow::Borrowed(_)) => Ok(name),
            Ok(Cow::Owned(path)) => Ok(path),
            Err(error) => Err(error),
        })
    }

    pub(super) fn temporary_rename(
        &mut self,
        memory: &[u8],
        regs: u64,
        with_flags: bool,
    ) -> anyhow::Result<u64> {
        let mode = if with_flags {
            match read_u32(memory, regs + 32)? {
                0 => RenameMode::Replace,
                1 => RenameMode::NoReplace,
                2 => RenameMode::Exchange,
                _ => return Ok(errno(EINVAL)),
            }
        } else {
            RenameMode::Replace
        };
        let from_fd = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as i32;
        let to_fd = read_u64(memory, regs + 16)? as i32;
        let from = match self.load_at_path(from_fd, read_u64(memory, regs + 8)?)? {
            Ok(name) => name,
            Err(error) => return Ok(errno(error)),
        };
        let to = match self.load_at_path(to_fd, read_u64(memory, regs + 24)?)? {
            Ok(name) => name,
            Err(error) => return Ok(errno(error)),
        };
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        let (from, to) = match (
            rootfs.resolve_entry(&from, identity),
            rootfs.resolve_entry(&to, identity),
        ) {
            (Ok(GuestPath::Temporary(from)), Ok(GuestPath::Temporary(to))) => (from, to),
            (Err(error), _) | (_, Err(error)) => return Ok(errno(error)),
            (Ok(GuestPath::Image(_)), Ok(GuestPath::Image(_))) => return Ok(errno(30)), // EROFS
            _ => return Ok(errno(18)),                                                  // EXDEV
        };
        Ok(rootfs
            .temporary
            .borrow_mut()
            .rename(&from, &to, mode, identity)
            .map_or_else(errno, |()| 0))
    }

    pub(super) fn temporary_fd(&self, memory: &[u8], regs: u64) -> anyhow::Result<bool> {
        let fd = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        Ok(self.descriptor_file(fd).is_some_and(|file| {
            self.task
                .files
                .get(&file)
                .and_then(|handle| handle.temporary.as_ref())
                .is_some_and(|node| node.is_file())
        }))
    }

    pub(super) fn temporary_file_call(
        &mut self,
        memory: &mut [u8],
        call: u64,
        regs: u64,
    ) -> anyhow::Result<u64> {
        let fd = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let Some(file) = self.descriptor_file(fd) else {
            return Ok(errno(9));
        };
        let handle = self.task.file(file)?;
        let Some(node) = handle.temporary.clone() else {
            return Ok(errno(EINVAL));
        };
        if matches!(call, SYS_FSYNC | SYS_FDATASYNC) {
            return Ok(0);
        }
        let mode = read_u32(memory, file + io::FILE_FIELD_1 as u64)? as u32;
        if mode & FMODE_WRITE == 0 {
            return Ok(errno(9));
        }
        let address = read_u64(memory, regs + 8)?;
        if call == SYS_FALLOCATE {
            if address != 0 {
                return Ok(errno(95));
            }
            let offset = read_u64(memory, regs + 16)? as i64;
            let length = read_u64(memory, regs + 24)? as i64;
            if offset < 0 || length <= 0 {
                return Ok(errno(EINVAL));
            }
            let Some(end) = offset.checked_add(length) else {
                return Ok(errno(27));
            };
            if !node.is_file() {
                return Ok(errno(19));
            }
            return Ok(node
                .truncate(node.metadata().size.max(end as u64))
                .map_or_else(errno, |()| 0));
        }
        if call == SYS_FTRUNCATE {
            return Ok(if address as i64 >= 0 {
                node.truncate(address).map_or_else(errno, |()| 0)
            } else {
                errno(EINVAL)
            });
        }
        let count = read_u64(memory, regs + 16)?;
        let position = file + io::FILE_FIELD_12 as u64;
        let sequential = call == SYS_WRITE;
        let offset = if sequential {
            read_u64(memory, position)?
        } else {
            read_u64(memory, regs + 24)?
        };
        if (offset as i64) < 0 {
            return Ok(errno(EINVAL));
        }
        let flags = read_u32(memory, file + io::FILE_FIELD_6 as u64)?;
        let offset = if flags & O_APPEND != 0 {
            node.metadata().size
        } else {
            offset
        };
        let written = self.write_tmp_bytes(&node, address, offset, count)?;
        if sequential && (written as i64) > 0 {
            write_u64(memory, position, offset + written)?;
        }
        Ok(written)
    }

    pub(super) fn write_tmp_bytes(
        &mut self,
        node: &TempNode,
        address: u64,
        offset: u64,
        count: u64,
    ) -> anyhow::Result<u64> {
        if count == 0 {
            return Ok(0);
        }
        let limit = match node.write_room(offset) {
            Ok(room) => count.min(room),
            Err(error) => return Ok(errno(error)),
        };
        if limit == 0 {
            return Ok(errno(28)); // ENOSPC
        }
        let mut copied = 0;
        while copied < limit {
            let Some(address) = address.checked_add(copied) else {
                break;
            };
            let remaining_in_page = PAGE - (address as usize & (PAGE - 1));
            let count = (limit - copied).min(remaining_in_page as u64) as usize;
            let Some(bytes) = self.cpu.user_read(&self.task.user, address, count)? else {
                break;
            };
            if let Err(error) = node.write_at(offset + copied, &bytes) {
                return Ok(if copied == 0 { errno(error) } else { copied });
            }
            copied += count as u64;
        }
        Ok(if copied == 0 { errno(EFAULT) } else { copied })
    }

    pub(super) fn temporary_lock(
        &mut self,
        memory: &[u8],
        file: u64,
        command: u64,
        address: u64,
    ) -> anyhow::Result<u64> {
        const F_GETLK: u64 = 5;
        const F_SETLKW: u64 = 7;
        const F_RDLCK: i16 = 0;
        const F_WRLCK: i16 = 1;
        const F_UNLCK: i16 = 2;
        const FLOCK_SIZE: usize = 32;

        let handle = self.task.file(file)?;
        let node = handle
            .temporary
            .clone()
            .context("Missing temporary file lock state")?;
        let Some(lock) = self.cpu.user_read(&self.task.user, address, FLOCK_SIZE)? else {
            return Ok(errno(EFAULT));
        };
        let kind = match i16::from_le_bytes([lock[0], lock[1]]) {
            F_RDLCK => Some(LockKind::Read),
            F_WRLCK => Some(LockKind::Write),
            F_UNLCK if command != F_GETLK => None,
            _ => return Ok(errno(EINVAL)),
        };
        let mode = read_u32(memory, file + io::FILE_FIELD_1 as u64)? as u32;
        if command != F_GETLK
            && match kind {
                Some(LockKind::Read) => mode & FMODE_READ == 0,
                Some(LockKind::Write) => mode & FMODE_WRITE == 0,
                None => false,
            }
        {
            return Ok(errno(9));
        }
        let origin = match i16::from_le_bytes([lock[2], lock[3]]) {
            0 => 0,
            1 => read_u64(memory, file + io::FILE_FIELD_12 as u64)?,
            2 => node.metadata().size,
            _ => return Ok(errno(EINVAL)),
        };
        let start = i128::from(origin) + i128::from(read_u64(&lock, 8)? as i64);
        let length = i128::from(read_u64(&lock, 16)? as i64);
        let (start, end) = if length < 0 {
            (start + length, start)
        } else if length == 0 {
            (start, i128::from(i64::MAX) + 1)
        } else {
            (start, start + length)
        };
        if start < 0 || start >= end || end > i128::from(i64::MAX) + 1 {
            return Ok(errno(EINVAL));
        }
        let range = start as u64..end as u64;
        let owner = self.task.pid;
        let conflict = kind.and_then(|kind| node.conflict(owner, &range, kind));
        if command == F_GETLK {
            let mut output = lock;
            if let Some(conflict) = conflict {
                let kind = match conflict.kind {
                    LockKind::Read => F_RDLCK,
                    LockKind::Write => F_WRLCK,
                };
                output[..2].copy_from_slice(&kind.to_le_bytes());
                output[2..4].fill(0); // SEEK_SET
                write_u64(&mut output, 8, conflict.range.start)?;
                let length = if conflict.range.end == i64::MAX as u64 + 1 {
                    0
                } else {
                    conflict.range.end - conflict.range.start
                };
                write_u64(&mut output, 16, length)?;
                write_u32(&mut output, 24, u32::try_from(conflict.owner)?)?;
            } else {
                output[..2].copy_from_slice(&F_UNLCK.to_le_bytes());
            }
            return Ok(if self.store_user(address, &output)? == 0 {
                0
            } else {
                errno(EFAULT)
            });
        }
        if conflict.is_some() {
            self.waiting = command == F_SETLKW;
            return Ok(errno(EAGAIN));
        }
        node.replace_lock(owner, range, kind);
        Ok(0)
    }
}
