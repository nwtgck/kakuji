use std::borrow::Cow;

use anyhow::Context as _;

use super::generated::numbers::{
    SYS_FDATASYNC, SYS_FSYNC, SYS_FTRUNCATE, SYS_MKDIRAT, SYS_UNLINKAT, SYS_WRITE,
};
use super::{
    AT_FDCWD, FMODE_ATOMIC_POS, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_LSEEK, FMODE_PREAD,
    FMODE_PWRITE, FMODE_READ, FMODE_WRITE, FileData, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, PAGE,
    SyscallContext, UserString, entry, io, read_u32, read_u64, write_u16, write_u32, write_u64,
};
use crate::kernel::tmpfs::{LockKind, RenameMode, TempNode, TempPath};

const O_TRUNC: u64 = 0x200;
const O_APPEND: u64 = 0x400;
const AT_REMOVEDIR: u64 = 0x200;
const EAGAIN: i32 = 11;
const EFAULT: i32 = 14;
const EINVAL: i32 = 22;

fn errno(error: i32) -> u64 {
    (-i64::from(error)) as u64
}

impl SyscallContext<'_, '_> {
    pub(super) fn set_umask(&mut self, memory: &[u8], regs: u64) -> anyhow::Result<u64> {
        let mask = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u16 & 0o777;
        Ok(u64::from(std::mem::replace(&mut self.umask, mask)))
    }

    pub(super) fn path_at<'path>(
        &self,
        fd: i32,
        name: &'path [u8],
    ) -> anyhow::Result<Result<Cow<'path, [u8]>, i32>> {
        if fd == AT_FDCWD || name.starts_with(b"/") {
            return Ok(Ok(Cow::Borrowed(name)));
        }
        let Some(file) = self.descriptor_file(fd as u32) else {
            return Ok(Err(9)); // EBADF
        };
        let handle = self.task.file(file)?;
        if handle.directory.is_none() {
            return Ok(Err(20)); // ENOTDIR
        }
        let temporary = self.task.rootfs.temporary.borrow();
        let path = match &handle.temporary {
            Some(node) => temporary.path_of(node),
            None => handle.directory_path.as_deref(),
        };
        let Some(path) = path else {
            return Ok(Err(2)); // ENOENT
        };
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
        let node = if let Some(node) = &path.node {
            if flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL) {
                return Ok(errno(17)); // EEXIST
            }
            node.clone()
        } else {
            if flags & O_CREAT == 0 {
                return Ok(errno(2)); // ENOENT
            }
            if path.trailing_slash || flags & O_DIRECTORY != 0 {
                return Ok(errno(EINVAL));
            }
            match rootfs
                .temporary
                .borrow_mut()
                .create(&path, mode & 0o777 & !self.umask, false)
            {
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
            if flags & O_TRUNC != 0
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
        let mut temporary = self.task.rootfs.temporary.borrow_mut();
        let path = match temporary.resolve(&name) {
            Some(Ok(path)) => path,
            Some(Err(error)) => return Ok(errno(error)),
            None => return Ok(errno(30)), // EROFS
        };
        let result = match call {
            SYS_MKDIRAT => temporary
                .create(&path, option as u16 & 0o777 & !self.umask, true)
                .map(|_| ()),
            SYS_UNLINKAT => temporary.remove(&path, option & AT_REMOVEDIR != 0),
            _ => unreachable!("Not a temporary path syscall"),
        };
        Ok(result.map_or_else(errno, |()| 0))
    }

    fn load_at_path(&mut self, fd: i32, address: u64) -> anyhow::Result<Result<Vec<u8>, i32>> {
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
        let mut temporary = self.task.rootfs.temporary.borrow_mut();
        let (from, to) = match (temporary.resolve(&from), temporary.resolve(&to)) {
            (Some(Ok(from)), Some(Ok(to))) => (from, to),
            (Some(Err(error)), _) | (_, Some(Err(error))) => return Ok(errno(error)),
            (None, None) => return Ok(errno(30)), // EROFS
            _ => return Ok(errno(18)),            // EXDEV
        };
        Ok(temporary
            .rename(&from, &to, mode)
            .map_or_else(errno, |()| 0))
    }

    pub(super) fn temporary_fd(&self, memory: &[u8], regs: u64) -> anyhow::Result<bool> {
        let fd = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        Ok(self.descriptor_file(fd).is_some_and(|file| {
            self.task
                .files
                .get(&file)
                .is_some_and(|handle| handle.temporary.is_some())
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

    fn write_tmp_bytes(
        &mut self,
        node: &TempNode,
        address: u64,
        offset: u64,
        count: u64,
    ) -> anyhow::Result<u64> {
        if count == 0 {
            return Ok(0);
        }
        let limit = count.min(node.write_room(offset));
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
