use std::borrow::Cow;
use std::rc::Rc;

use crate::kernel::credentials::{READ, WRITE};
use crate::kernel::initramfs::{GuestPath, LastComponent, WorkingDirectory};
use anyhow::Context as _;
use rustix::fs::Timespec;

use super::generated::numbers::{
    SYS_FALLOCATE, SYS_FCHMOD, SYS_FCHMODAT2, SYS_FCHOWN, SYS_FCHOWNAT, SYS_FDATASYNC, SYS_FSYNC,
    SYS_FTRUNCATE, SYS_MKDIRAT, SYS_MKNODAT, SYS_UNLINKAT, SYS_WRITE,
};
use super::{
    AT_FDCWD, Descriptor, FMODE_ATOMIC_POS, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_LSEEK,
    FMODE_PATH, FMODE_PREAD, FMODE_PWRITE, FMODE_READ, FMODE_STREAM, FMODE_WRITE, FileData,
    O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NONBLOCK, O_PATH, PAGE, PipeEnd, S_IFIFO, S_IFMT,
    S_IFREG, SyscallContext, UserString, entry, io, read_u32, read_u64, utimes, write_u16,
    write_u32, write_u64,
};
use crate::kernel::tmpfs::{LockKind, NodeKind, RenameMode, TempNode, TempPath};

const O_TRUNC: u64 = 0x200;
pub(super) const O_APPEND: u64 = 0x400;
const AT_REMOVEDIR: u64 = 0x200;
const EAGAIN: i32 = 11;
const EFAULT: i32 = 14;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const EXDEV: i32 = 18;
const EISDIR: i32 = 21;
const EINVAL: i32 = 22;
const ENOTEMPTY: i32 = 39;

fn errno(error: i32) -> u64 {
    (-i64::from(error)) as u64
}

pub(super) struct FifoOpen {
    binding: crate::kernel::guest_bind::Binding,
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
        let Some(fd) = self.free_fd(memory)? else {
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
        write_u32(memory, file + io::FILE_FIELD_6 as u64, 2 | (1 << 17))?; // O_RDWR | O_LARGEFILE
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
            if let Some(file) = self.descriptor_file(fd as u32)
                && read_u32(memory, file + io::FILE_FIELD_6 as u64)? & O_PATH != 0
            {
                return Ok(errno(9));
            }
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
                if call == SYS_FCHMODAT2
                    && let Some(file) = self.descriptor_file(fd as u32)
                    && self.file_metadata(file)?.mode & S_IFMT == super::S_IFLNK
                {
                    return Ok(errno(95)); // EOPNOTSUPP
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
                    Ok(GuestPath::Image(image))
                        if call == SYS_FCHMODAT2 && image.link().is_some() =>
                    {
                        Err(95)
                    }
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

    pub(super) fn update_file_times(
        &self,
        memory: &[u8],
        node: Option<&TempNode>,
        times: u64,
    ) -> anyhow::Result<u64> {
        const UTIME_NOW: i64 = (1 << 30) - 1;
        const UTIME_OMIT: i64 = (1 << 30) - 2;
        let read_time = |address| -> anyhow::Result<Timespec> {
            Ok(Timespec {
                tv_sec: read_u64(memory, address)? as i64,
                tv_nsec: read_u64(memory, address + utimes::TIMESPEC64_FIELD_1 as u64)? as i64,
            })
        };
        let requested = if times == 0 {
            [Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_NOW,
            }; 2]
        } else {
            [
                read_time(times)?,
                read_time(times + utimes::TIMESPEC64_SIZE as u64)?,
            ]
        };
        if requested
            .iter()
            .any(|t| !matches!(t.tv_nsec, 0..=999_999_999 | UTIME_NOW | UTIME_OMIT))
        {
            return Ok(errno(EINVAL));
        }
        let Some(node) = node else {
            return Ok(errno(30));
        }; // EROFS
        let identity = self.task.credentials.file_identity(false);
        if identity.uid != 0 && identity.uid != node.metadata().owner.0 {
            if !requested.iter().all(|t| t.tv_nsec == UTIME_NOW) {
                return Ok(errno(1)); // EPERM
            }
            if !node.allows(identity, WRITE) {
                return Ok(errno(13)); // EACCES
            }
        }
        let now = crate::kernel::tmpfs::wall_time();
        let [access, modification] = requested.map(|t| match t.tv_nsec {
            UTIME_NOW => Some(now),
            UTIME_OMIT => None,
            _ => Some(t),
        });
        if let Err(error) = node.sync_times([access, modification]) {
            return Ok(errno(error));
        }
        node.set_times(access, modification);
        Ok(0)
    }

    fn node_for_attributes(&self, fd: i32) -> anyhow::Result<Result<Rc<TempNode>, i32>> {
        if fd == AT_FDCWD {
            return Ok(match &self.working_directory {
                WorkingDirectory::Temporary(node, _) => Ok(node.clone()),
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
                    .absolute_path(node, false)
                    .map(Cow::Owned),
                None => handle.directory_path.as_deref().map(Cow::Borrowed),
            }
            .map(|path| handle.binding.visible(path))
        };
        let Some(base) = base else {
            return Ok(Err(2)); // ENOENT
        };
        if base == b"/".as_slice() {
            return Ok(Ok(Cow::Borrowed(name)));
        }
        let path = base.as_ref();
        // PATH_MAX applies to the string supplied by the guest. An already
        // open directory may be arbitrarily deep in its filesystem.
        Ok(Ok(Cow::Owned([path, b"/", name].concat())))
    }

    pub(super) fn open_temporary(
        &mut self,
        memory: &mut [u8],
        path: TempPath,
        flags: u64,
        mode: u16,
    ) -> anyhow::Result<u64> {
        let path_only = flags & O_PATH != 0;
        let read = !path_only && flags & 3 != 1;
        let write = flags & 3 == 1 || flags & 3 == 2;
        if flags & 3 == 3 {
            return Ok(errno(EINVAL));
        }
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        const TMPFILE: u64 = 1 << 22;
        let unnamed = flags & TMPFILE != 0;
        if let Some(host) = &path.host
            && (write || flags & O_TRUNC != 0)
            && !host.mount.writable
        {
            return Ok(errno(30));
        }
        let node = if unnamed {
            if !write || flags & O_DIRECTORY == 0 || flags & O_CREAT != 0 {
                return Ok(errno(EINVAL));
            }
            match rootfs.temporary.borrow_mut().unnamed(
                &path,
                mode & 0o777 & !self.umask,
                flags & O_EXCL != 0,
                identity,
            ) {
                Ok(node) => node,
                Err(error) => return Ok(errno(error)),
            }
        } else if let Some(node) = &path.node {
            if flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL) {
                return Ok(errno(17)); // EEXIST
            }
            if node.link().is_some() && !path_only {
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
            if !path_only
                && node.is_file()
                && let Err(e) = node.open_mounted(read, write, flags & O_TRUNC != 0)
            {
                return Ok(errno(e));
            }
            node.clone()
        } else {
            if flags & O_CREAT == 0 {
                return Ok(errno(2)); // ENOENT
            }
            if path.trailing_slash || flags & O_DIRECTORY != 0 {
                return Ok(errno(EINVAL));
            }
            let mode = mode & 0o777 & !self.umask;
            let mut fs = rootfs.temporary.borrow_mut();
            let created = if let Some(host) = &path.host {
                fs.create_mounted(host, mode, read, write)
            } else {
                fs.create(&path, mode, NodeKind::File, identity)
            };
            match created {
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
            if !unnamed && flags & O_DIRECTORY != 0 {
                return Ok(errno(20)); // ENOTDIR
            }
            if !path_only && node.is_fifo() {
                return self.open_fifo(memory, node, path.binding, flags);
            }
            if !path_only && !node.is_file() {
                return Ok(errno(6)); // ENXIO
            }
            if path.host.is_none()
                && path.node.is_some()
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
        if !path_only {
            handle.notify_open = Some(crate::kernel::inotify::OpenFile::new(node.clone(), write));
        }
        handle.temporary = Some(node);
        handle.binding = path.binding;
        handle.directory = entries;
        let mut mode = if path_only {
            FMODE_PATH
        } else {
            FMODE_LSEEK | FMODE_ATOMIC_POS
        };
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

    pub(super) fn open_fifo(
        &mut self,
        memory: &mut [u8],
        node: Rc<TempNode>,
        binding: crate::kernel::guest_bind::Binding,
        flags: u64,
    ) -> anyhow::Result<u64> {
        let read = flags & 3 != 1;
        let write = flags & 3 != 0;
        let pipe = node.pipe();
        let nonblocking = flags & u64::from(O_NONBLOCK) != 0;
        let (peers, generation) = PipeEnd::peer(&pipe, write);
        if write && !read && nonblocking && peers == 0 {
            return Ok(errno(6)); // ENXIO
        }
        let pending_generation =
            (!nonblocking && read != write && peers == 0).then_some(generation);
        let pipe = PipeEnd::open(pipe, read, write, nonblocking);
        self.finish_fifo_open(
            memory,
            FifoOpen {
                binding,
                node,
                pipe,
                pending_generation,
            },
            flags,
        )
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
        handle.binding = pending.binding;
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
        let target = match rootfs.entry_target(&name, identity) {
            Ok(target) => target,
            Err(error) => return Ok(errno(error)),
        };
        match target.last {
            LastComponent::Normal => {}
            _ if call != SYS_UNLINKAT => return Ok(errno(EEXIST)),
            _ if option & AT_REMOVEDIR == 0 => return Ok(errno(EISDIR)),
            LastComponent::Dot => return Ok(errno(EINVAL)),
            LastComponent::DotDot => return Ok(errno(ENOTEMPTY)),
            LastComponent::Root => return Ok(errno(EBUSY)),
        }
        if call == SYS_UNLINKAT && rootfs.binds.borrow().pinned(&target.path) {
            return Ok(errno(EBUSY));
        }
        let path = match target.path {
            GuestPath::Temporary(path) => path,
            GuestPath::Image(_) if call == SYS_MKDIRAT => return Ok(errno(EEXIST)),
            GuestPath::Image(_) => return Ok(errno(30)), // EROFS
        };
        if call == SYS_UNLINKAT && rootfs.contains_host_mount(&path.path) {
            return Ok(errno(EBUSY));
        }
        let mut temporary = rootfs.temporary.borrow_mut();
        let result = match call {
            SYS_MKDIRAT | SYS_MKNODAT => {
                let kind = if call == SYS_MKDIRAT {
                    NodeKind::Directory
                } else {
                    if path.trailing_slash && path.node.is_none() {
                        return Ok(errno(2)); // ENOENT
                    }
                    match option as u16 & S_IFMT {
                        // With no type bits mknodat creates a regular file.
                        0 | S_IFREG => NodeKind::File,
                        S_IFIFO => NodeKind::Fifo,
                        _ => return Ok(errno(1)), // EPERM
                    }
                };
                temporary
                    .create(&path, option as u16 & 0o777 & !self.umask, kind, identity)
                    .map(|_| ())
            }
            SYS_UNLINKAT => temporary.remove(&path, option & AT_REMOVEDIR != 0, identity),
            _ => unreachable!("Not a temporary path syscall"),
        };
        Ok(result.map_or_else(errno, |()| 0))
    }

    pub(super) fn link_at(&mut self, memory: &[u8], regs: u64) -> anyhow::Result<u64> {
        const AT_SYMLINK_FOLLOW: u32 = 0x400;
        const AT_EMPTY_PATH: u32 = 0x1000;
        let flags = read_u32(memory, regs + 32)? as u32;
        if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
            return Ok(errno(EINVAL));
        }
        let from_fd = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as i32;
        let to_fd = read_u32(memory, regs + 16)? as i32;
        let name = match self
            .cpu
            .user_c_string(&self.task.user, read_u64(memory, regs + 8)?)?
        {
            UserString::Value(name) => name,
            UserString::Fault => return Ok(errno(EFAULT)),
            UserString::TooLong => return Ok(errno(36)),
        };
        let to = match self.load_at_path(to_fd, read_u64(memory, regs + 24)?)? {
            Ok(path) => path,
            Err(error) => return Ok(errno(error)),
        };
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        let follow = flags & AT_SYMLINK_FOLLOW != 0;
        let from = match self.path_at(from_fd, &name)? {
            Ok(path) => path,
            Err(error) => return Ok(errno(error)),
        };
        let fd = if from.is_empty() {
            if flags & AT_EMPTY_PATH == 0 {
                return Ok(errno(2));
            }
            if from_fd == AT_FDCWD {
                return Ok(errno(1));
            }
            Some(from_fd as u32)
        } else if follow {
            self.proc_fd(&from, true)
        } else {
            None
        };
        let (source, binding) = if let Some(fd) = fd {
            let Some(file) = self.descriptor_file(fd) else {
                return Ok(errno(if from.is_empty() { 9 } else { 2 }));
            };
            let handle = self.task.file(file)?;
            if from.is_empty()
                && identity.uid != 0
                && !Rc::ptr_eq(&self.task.credentials.instance, &handle.opener)
            {
                return Ok(errno(2));
            }
            (handle.temporary.clone(), handle.binding.clone())
        } else {
            match rootfs.resolve(&from, follow, identity) {
                Ok(GuestPath::Temporary(path)) => match path.node {
                    Some(node) => (Some(node), path.binding),
                    None => return Ok(errno(2)),
                },
                Ok(GuestPath::Image(image)) => (None, image.binding),
                Err(error) => return Ok(errno(error)),
            }
        };
        let path = match rootfs.resolve_for_open(&to, false, identity, true) {
            Ok(GuestPath::Temporary(path)) => path,
            Ok(GuestPath::Image(_)) => return Ok(errno(EEXIST)),
            Err(error) => return Ok(errno(error)),
        };
        if path.node.is_some() {
            return Ok(errno(EEXIST));
        }
        if !binding.same_mount(&path.binding) {
            return Ok(errno(EXDEV));
        }
        let Some(source) = source else {
            return Ok(errno(EXDEV));
        };
        Ok(rootfs
            .temporary
            .borrow_mut()
            .hard_link(&source, &path, identity)
            .map_or_else(errno, |()| 0))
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
            rootfs.entry_target(&from, identity),
            rootfs.entry_target(&to, identity),
        ) {
            (Ok(from), Ok(to)) => (from, to),
            (Err(error), _) | (_, Err(error)) => return Ok(errno(error)),
        };
        if rootfs.binds.borrow().pinned(&from.path) || rootfs.binds.borrow().pinned(&to.path) {
            return Ok(errno(EBUSY));
        }
        if from.parent_mount() != to.parent_mount()
            || !from.path.binding().same_mount(to.path.binding())
        {
            return Ok(errno(EXDEV));
        }
        if from.last != LastComponent::Normal {
            return Ok(errno(EBUSY));
        }
        if to.last != LastComponent::Normal {
            return Ok(errno(if mode == RenameMode::NoReplace {
                EEXIST
            } else {
                EBUSY
            }));
        }
        let (from, to) = match (from.path, to.path) {
            (GuestPath::Temporary(from), GuestPath::Temporary(to)) => (from, to),
            (GuestPath::Image(_), GuestPath::Image(_)) => return Ok(errno(30)), // EROFS
            _ => return Ok(errno(EBUSY)), // A mount point under the image root.
        };
        if rootfs.contains_host_mount(&from.path) || rootfs.contains_host_mount(&to.path) {
            return Ok(errno(EBUSY));
        }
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

    pub(super) fn sync_filesystem(&self, memory: &[u8], regs: u64) -> anyhow::Result<u64> {
        use crate::kernel::initramfs::Filesystem;

        let fd = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let Some(file) = self.descriptor_file(fd) else {
            return Ok(errno(9));
        };
        if read_u32(memory, file + io::FILE_FIELD_6 as u64)? & O_PATH != 0 {
            return Ok(errno(9));
        }
        // Guest-only filesystems have no pending disk I/O. A host share is
        // not a whole host filesystem. Only descriptor-level fsync is supported.
        if let Some(node) = &self.task.file(file)?.temporary
            && matches!(node.metadata().filesystem, Filesystem::Host)
        {
            return Ok(errno(95));
        }
        Ok(0)
    }

    pub(super) fn temporary_file_call(
        &mut self,
        memory: &mut [u8],
        symbols: &super::Symbols,
        call: u64,
        regs: u64,
    ) -> anyhow::Result<u64> {
        let fd = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let Some(file) = self.descriptor_file(fd) else {
            return Ok(errno(9));
        };
        if read_u32(memory, file + io::FILE_FIELD_6 as u64)? & O_PATH != 0 {
            return Ok(errno(9));
        }
        let handle = self.task.file(file)?;
        let Some(node) = handle.temporary.clone() else {
            return Ok(errno(EINVAL));
        };
        if matches!(call, SYS_FSYNC | SYS_FDATASYNC) {
            return Ok(node.sync_file().map_or_else(errno, |()| 0));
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
            let size = node.metadata().size;
            if !self.may_resize(memory, size, end as u64)? {
                return Ok(errno(27));
            }
            return Ok(node
                .truncate(size.max(end as u64))
                .map_or_else(errno, |()| 0));
        }
        if call == SYS_FTRUNCATE {
            if (address as i64) < 0 {
                return Ok(errno(EINVAL));
            }
            if !self.may_resize(memory, node.metadata().size, address)? {
                return Ok(errno(27));
            }
            return Ok(node.truncate(address).map_or_else(errno, |()| 0));
        }
        let count = read_u64(memory, regs + 16)?.min(0x7ffff000);
        let offset = if call == SYS_WRITE {
            None
        } else {
            Some(read_u64(memory, regs + 24)?)
        };
        self.write_regular(memory, symbols, file, offset, &[(address, count)])
    }

    // Check the aggregate request once. Rechecking each vector could signal
    // SIGXFSZ after an earlier vector had already filled the allowed range.
    pub(super) fn write_regular(
        &mut self,
        memory: &mut [u8],
        symbols: &super::Symbols,
        file: u64,
        offset: Option<u64>,
        parts: &[(u64, u64)],
    ) -> anyhow::Result<u64> {
        let Some(node) = self.task.file(file)?.temporary.clone() else {
            return Ok(errno(9));
        };
        let position = file + io::FILE_FIELD_12 as u64;
        let mut start = match offset {
            Some(start) => start,
            None => read_u64(memory, position)?,
        };
        if (start as i64) < 0 {
            return Ok(errno(EINVAL));
        }
        let count = parts.iter().map(|&(_, len)| len).sum::<u64>();
        if count == 0 {
            return Ok(0);
        }
        if read_u32(memory, file + io::FILE_FIELD_6 as u64)? & O_APPEND != 0 {
            start = node.metadata().size;
        }
        let allowed = self.regular_write_limit(memory, symbols, file, start, count)?;
        if (allowed as i64) <= 0 {
            return Ok(allowed);
        }
        let mut written = 0;
        for &(address, len) in parts {
            let size = len.min(allowed - written);
            let n = self.write_tmp_bytes(&node, address, start + written, size)?;
            if (n as i64) < 0 {
                if written == 0 {
                    return Ok(n);
                }
                break;
            }
            written += n;
            if n < size || written == allowed {
                break;
            }
        }
        if offset.is_none() && written != 0 {
            write_u64(memory, position, start + written)?;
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
