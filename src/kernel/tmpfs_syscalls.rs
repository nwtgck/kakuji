use super::Iovec;
use super::vectored_io::RwFlags;
use crate::diagnostic::DiagnosticError;
use crate::guest::memory::KernelMemoryError;
use crate::kernel::FileSlotError;
use crate::kernel::{KernelError, KernelResult};
use std::borrow::Cow;
use std::rc::Rc;

use crate::kernel::credentials::{READ, WRITE};
use crate::kernel::initramfs::{GuestPath, LastComponent, LookupStart, WorkingDirectory};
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
use crate::kernel::record_locks::LockKind;
use crate::kernel::tmpfs::{AllocationMode, NodeKind, RenameMode, TempNode, TempPath};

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

#[derive(Debug, thiserror::Error)]
pub(super) enum DirectoryError {
    #[error("Resolving a path relative to a guest directory (errno {0})")]
    Guest(i32),
    #[error(transparent)]
    InvalidState(DiagnosticError),
}

#[derive(Debug, thiserror::Error)]
pub(super) enum ReadPathError {
    #[error("Reading a guest pathname (errno {0})")]
    Guest(i32),
    #[error(transparent)]
    InvalidState(DiagnosticError),
    #[error(transparent)]
    Cpu(KernelError),
}

pub(super) struct Lookup<'a> {
    pub(super) name: Cow<'a, [u8]>,
    pub(super) start: Option<LookupStart>,
}

pub(super) struct FifoOpen {
    binding: crate::kernel::guest_bind::Binding,
    node: Rc<TempNode>,
    pipe: Rc<PipeEnd>,
    pending_generation: Option<u64>,
}

impl SyscallContext<'_, '_> {
    pub(super) fn memfd_create(&mut self, memory: &mut [u8], regs: u64) -> KernelResult<u64> {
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
        let (file, handle) = match self.task.open(memory, FileData::Bytes(b"")) {
            Ok(pair) => pair,
            Err(FileSlotError::Full) => return Ok(-23i64 as u64),
            Err(FileSlotError::Occupied(error)) => return Err(KernelError::Diagnostic(error)),
            Err(FileSlotError::Memory(error)) => return Err(KernelError::Memory(error)),
        };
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

    pub(super) fn flock(&mut self, memory: &[u8], regs: u64) -> KernelResult<u64> {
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
        if read_u32(memory, file + io::FILE_FIELD_6 as u64)? & O_PATH != 0 {
            return Ok(errno(9));
        }
        let Some(key) = self.task.file(file)?.lock_key() else {
            return Ok(errno(95));
        };
        let owner = self.file_state(memory, file)?;
        if self
            .task
            .rootfs
            .record_locks
            .try_flock(key, &owner, self.task.pid, kind)
        {
            return Ok(0);
        }
        self.waiting = operation & LOCK_NB == 0;
        Ok(errno(EAGAIN))
    }

    pub(super) fn change_file_attributes(
        &mut self,
        memory: &[u8],
        call: u64,
        regs: u64,
    ) -> KernelResult<u64> {
        const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        const AT_EMPTY_PATH: u64 = 0x1000;
        let fd = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as i32;
        let direct = matches!(call, SYS_FCHMOD | SYS_FCHOWN);
        let path = if direct {
            None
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
                None
            } else {
                Some((name, flags & AT_SYMLINK_NOFOLLOW == 0))
            }
        };
        let node = if let Some((name, follow)) = path {
            let lookup = match self.lookup_at_follow(fd, &name, follow) {
                Ok(name) => name,
                Err(DirectoryError::Guest(error)) => return Ok(errno(error)),
                Err(DirectoryError::InvalidState(error)) => {
                    return Err(KernelError::Diagnostic(error));
                }
            };
            let rootfs = self.task.rootfs;
            let identity = self.task.credentials.file_identity(false);
            match rootfs.resolve_for_open_at(&lookup.name, follow, identity, false, lookup.start) {
                Ok(GuestPath::Temporary(path)) => match path.node {
                    Some(node) => node,
                    None => return Ok(errno(2)),
                },
                Ok(GuestPath::Image(image)) if call == SYS_FCHMODAT2 && image.link().is_some() => {
                    return Ok(errno(95));
                }
                Ok(GuestPath::Image(_)) => return Ok(errno(30)),
                Err(error) => return Ok(errno(error)),
            }
        } else if !direct && fd == AT_FDCWD {
            // Only the *at forms can select the working directory. A direct
            // fchmod/fchown must resolve a real descriptor even for -100.
            match self.working_directory.as_ref() {
                WorkingDirectory::Temporary(node, _) => node.clone(),
                WorkingDirectory::Image(..) => return Ok(errno(30)),
            }
        } else {
            let Some(file) = self.descriptor_file(fd as u32) else {
                return Ok(errno(9));
            };
            if direct && read_u32(memory, file + io::FILE_FIELD_6 as u64)? & O_PATH != 0 {
                return Ok(errno(9));
            }
            if call == SYS_FCHMODAT2 && self.file_metadata(file)?.mode & S_IFMT == super::S_IFLNK {
                return Ok(errno(95));
            }
            let Some(node) = self.task.file(file)?.temporary.clone() else {
                return Ok(errno(30));
            };
            node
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
    ) -> Result<u64, KernelMemoryError> {
        const UTIME_NOW: i64 = (1 << 30) - 1;
        const UTIME_OMIT: i64 = (1 << 30) - 2;
        let read_time = |address| -> Result<Timespec, KernelMemoryError> {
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

    pub(super) fn set_umask(&mut self, memory: &[u8], regs: u64) -> Result<u64, KernelMemoryError> {
        let mask = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u16 & 0o777;
        Ok(u64::from(std::mem::replace(&mut self.umask, mask)))
    }

    pub(super) fn lookup_at<'path>(
        &self,
        fd: i32,
        name: &'path [u8],
    ) -> Result<Lookup<'path>, DirectoryError> {
        self.lookup_at_follow(fd, name, false)
    }

    pub(super) fn lookup_at_follow<'path>(
        &self,
        fd: i32,
        name: &'path [u8],
        follow: bool,
    ) -> Result<Lookup<'path>, DirectoryError> {
        let base = if name.is_empty() || name.starts_with(b"/") {
            None
        } else if fd == AT_FDCWD {
            match self.working_directory.as_ref() {
                WorkingDirectory::Temporary(node, binding) => Some((node, binding)),
                WorkingDirectory::Image(..) => None,
            }
        } else if let Some(file) = self.descriptor_file(fd as u32) {
            let handle = self.task.file(file).map_err(DirectoryError::InvalidState)?;
            handle
                .temporary
                .as_ref()
                .filter(|node| node.is_directory())
                .map(|node| (node, &handle.binding))
        } else {
            None
        };
        let Some((node, binding)) = base.filter(|(node, _)| node.host_mount_id().is_none()) else {
            let path = self.path_at(fd, name)?;
            return self.lookup_proc_path(path, follow);
        };

        self.lookup_from_directory(node, binding, name)
    }

    pub(super) fn lookup_from_directory(
        &self,
        node: &std::rc::Rc<TempNode>,
        binding: &crate::kernel::guest_bind::Binding,
        mut name: &[u8],
    ) -> Result<Lookup<'static>, DirectoryError> {
        let mut node = node.clone();
        while node.unlinked_directory() {
            let identity = self.task.credentials.file_identity(self.access_override);
            if !node.allows(identity, crate::kernel::credentials::EXECUTE) {
                return Err(DirectoryError::Guest(13));
            }
            let mut parts = name.splitn(2, |&b| b == b'/');
            match parts.next() {
                Some(b"..") => node = node.former_parent().ok_or(DirectoryError::Guest(2))?,
                Some(b"." | b"") => {}
                _ => return Err(DirectoryError::Guest(2)),
            }
            name = parts.next().unwrap_or(b".");
            if name.is_empty() || name == b"." {
                name = b".";
                break;
            }
        }
        let mut directory = if node.unlinked_directory() {
            crate::kernel::tmpfs::TmpFs::directory_entry(&node, Vec::new())
        } else {
            self.task
                .rootfs
                .temporary
                .borrow()
                .directory_path(&node)
                .ok_or(DirectoryError::Guest(2))?
        };
        directory.binding = binding.clone();
        let visible = binding.visible(Cow::Borrowed(&directory.path));
        let mut full = Vec::with_capacity(visible.len() + name.len() + 2);
        full.push(b'/');
        if !visible.is_empty() {
            full.extend_from_slice(&visible);
            full.push(b'/');
        }
        let prefix = full.len();
        full.extend_from_slice(name);
        Ok(Lookup {
            name: Cow::Owned(full),
            start: Some(LookupStart { directory, prefix }),
        })
    }

    pub(super) fn path_at<'path>(
        &self,
        fd: i32,
        name: &'path [u8],
    ) -> Result<Cow<'path, [u8]>, DirectoryError> {
        if name.starts_with(b"/") || name.is_empty() {
            return Ok(Cow::Borrowed(name));
        }
        let base = if fd == AT_FDCWD {
            self.working_directory.path(self.task.rootfs)
        } else {
            let Some(file) = self.descriptor_file(fd as u32) else {
                return Err(DirectoryError::Guest(9)); // EBADF
            };
            let handle = self.task.file(file).map_err(DirectoryError::InvalidState)?;
            if handle.directory.is_none() {
                return Err(DirectoryError::Guest(20)); // ENOTDIR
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
            return Err(DirectoryError::Guest(2)); // ENOENT
        };
        if base == b"/".as_slice() {
            return Ok(Cow::Borrowed(name));
        }
        let path = base.as_ref();
        // PATH_MAX applies to the string supplied by the guest. An already
        // open directory may be arbitrarily deep in its filesystem.
        Ok(Cow::Owned([path, b"/", name].concat()))
    }

    pub(super) fn open_temporary(
        &mut self,
        memory: &mut [u8],
        path: TempPath,
        flags: u64,
        mode: u16,
    ) -> KernelResult<u64> {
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
                mode & 0o1777 & !self.umask,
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
            if (write || flags & O_TRUNC != 0) && node.text_busy() {
                return Ok(errno(26)); // ETXTBSY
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
            let mode = mode & 0o1777 & !self.umask;
            let mut fs = rootfs.temporary.borrow_mut();
            let created = if let Some(host) = &path.host {
                fs.create_mounted(host, mode & 0o777, read, write)
            } else {
                fs.create(&path, mode, NodeKind::File, identity)
            };
            match created {
                Ok(node) => node,
                Err(error) => return Ok(errno(error)),
            }
        };
        if node.is_directory() {
            if write || flags & (O_CREAT | O_TRUNC) != 0 {
                return Ok(errno(21)); // EISDIR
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
                && let Err(error) = node.truncate(identity, 0)
            {
                return Ok(errno(error));
            }
        }
        self.install_node(
            memory,
            node,
            path.binding,
            flags,
            !unnamed && path.node.is_none(),
        )
    }

    pub(super) fn open_text_file(
        &mut self,
        memory: &mut [u8],
        text: Rc<crate::kernel::tmpfs::TextFile>,
        flags: u64,
        access: u64,
    ) -> KernelResult<u64> {
        if flags & O_DIRECTORY != 0 {
            return Ok(errno(20));
        }
        if flags & 3 == 3 {
            return Ok(errno(EINVAL));
        }
        if !text.node.allows(
            self.task.credentials.file_identity(false),
            (access & 7) as u16,
        ) {
            return Ok(errno(13));
        }
        if flags & (3 | O_TRUNC) != 0 {
            return Ok(errno(26)); // ETXTBSY
        }
        self.install_node(
            memory,
            text.node.clone(),
            text.binding.clone(),
            flags,
            false,
        )
    }

    fn install_node(
        &mut self,
        memory: &mut [u8],
        node: Rc<TempNode>,
        binding: crate::kernel::guest_bind::Binding,
        flags: u64,
        created: bool,
    ) -> KernelResult<u64> {
        let path_only = flags & O_PATH != 0;
        let read = !path_only && flags & 3 != 1;
        let write = !path_only && flags & 3 != 0;
        let (file, handle) = match self.task.open(memory, FileData::Bytes(b"")) {
            Ok(pair) => pair,
            Err(FileSlotError::Full) => return Ok(-23i64 as u64),
            Err(FileSlotError::Occupied(error)) => return Err(KernelError::Diagnostic(error)),
            Err(FileSlotError::Memory(error)) => return Err(KernelError::Memory(error)),
        };
        write_u16(memory, handle.inode, node.metadata().mode)?;
        if !path_only {
            handle.open_node = Some(crate::kernel::tmpfs::OpenNode::new(node.clone(), write));
        }
        // Delay directory enumeration until getdents.
        handle.directory = node.is_directory().then(Vec::new);
        handle.temporary = Some(node);
        handle.binding = binding;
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
        if created {
            mode |= super::FMODE_CREATED;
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
    ) -> KernelResult<u64> {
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
        let initial_writer = (nonblocking && read && !write && peers == 0).then_some(generation);
        let pipe = PipeEnd::with_writer_generation(pipe, read, write, flags as u32, initial_writer);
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
    ) -> KernelResult<u64> {
        if pending
            .pending_generation
            .is_some_and(|generation| !pending.pipe.peer_ready(generation))
        {
            self.fifo_waiters.insert(self.threads.tid(), pending);
            self.waiting = true;
            return Ok(errno(EAGAIN));
        }
        let (file, handle) = match self.task.open(memory, FileData::Bytes(b"")) {
            Ok(pair) => pair,
            Err(FileSlotError::Full) => return Ok(-23i64 as u64),
            Err(FileSlotError::Occupied(error)) => return Err(KernelError::Diagnostic(error)),
            Err(FileSlotError::Memory(error)) => return Err(KernelError::Memory(error)),
        };
        write_u16(memory, handle.inode, pending.node.metadata().mode)?;
        handle.open_node = Some(crate::kernel::tmpfs::OpenNode::new(
            pending.node.clone(),
            flags & 3 != 0,
        ));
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
    ) -> KernelResult<u64> {
        let fd = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as i32;
        let address = read_u64(memory, regs + 8)?;
        let option = read_u64(memory, regs + 16)?;
        let name = match self.load_at_path(fd, address) {
            Ok(name) => name,
            Err(ReadPathError::Guest(error)) => return Ok(errno(error)),
            Err(ReadPathError::InvalidState(error)) => return Err(KernelError::Diagnostic(error)),
            Err(ReadPathError::Cpu(error)) => return Err(error),
        };
        if call == SYS_UNLINKAT && option & !AT_REMOVEDIR != 0 {
            return Ok(errno(EINVAL));
        }
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        let target = match rootfs.entry_target(&name.name, identity, name.start) {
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
        if call == SYS_UNLINKAT
            && option & AT_REMOVEDIR != 0
            && let Err(error) = rootfs.prepare_directory_change(&path, identity, false)
        {
            return Ok(errno(error));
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
                // The guest umask only affects the nine permission bits.
                temporary
                    .create(&path, option as u16 & 0o1777 & !self.umask, kind, identity)
                    .map(|_| ())
            }
            SYS_UNLINKAT => temporary.remove(&path, option & AT_REMOVEDIR != 0, identity),
            _ => unreachable!("Not a temporary path syscall"),
        };
        Ok(result.map_or_else(errno, |()| 0))
    }

    pub(super) fn link_at(&mut self, memory: &[u8], regs: u64) -> KernelResult<u64> {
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
        let to = match self.load_at_path(to_fd, read_u64(memory, regs + 24)?) {
            Ok(path) => path,
            Err(ReadPathError::Guest(error)) => return Ok(errno(error)),
            Err(ReadPathError::InvalidState(error)) => return Err(KernelError::Diagnostic(error)),
            Err(ReadPathError::Cpu(error)) => return Err(error),
        };
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        let follow = flags & AT_SYMLINK_FOLLOW != 0;
        let from = match self.lookup_at(from_fd, &name) {
            Ok(path) => path,
            Err(DirectoryError::Guest(error)) => return Ok(errno(error)),
            Err(DirectoryError::InvalidState(error)) => return Err(KernelError::Diagnostic(error)),
        };
        let source_file = if from.name.is_empty() {
            if flags & AT_EMPTY_PATH == 0 {
                return Ok(errno(2));
            }
            if from_fd == AT_FDCWD {
                return Ok(errno(1));
            }
            let Some(file) = self.descriptor_file(from_fd as u32) else {
                return Ok(errno(9));
            };
            Some(file)
        } else if follow {
            self.proc_fd_file(&from.name, true)
        } else {
            None
        };
        let (source, binding) = if let Some(file) = source_file {
            let handle = self.task.file(file)?;
            if from.name.is_empty()
                && identity.uid != 0
                && !Rc::ptr_eq(&self.task.credentials.instance, &handle.opener)
            {
                return Ok(errno(2));
            }
            (handle.temporary.clone(), handle.binding.clone())
        } else {
            match rootfs.resolve_for_open_at(&from.name, follow, identity, false, from.start) {
                Ok(GuestPath::Temporary(path)) => match path.node {
                    Some(node) => (Some(node), path.binding),
                    None => return Ok(errno(2)),
                },
                Ok(GuestPath::Image(image)) => (None, image.binding),
                Err(error) => return Ok(errno(error)),
            }
        };
        let path = match rootfs.resolve_for_open_at(&to.name, false, identity, true, to.start) {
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

    pub(super) fn symlink_at(&mut self, memory: &[u8], regs: u64) -> KernelResult<u64> {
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
        let name = match self.load_at_path(fd, read_u64(memory, regs + 16)?) {
            Ok(name) => name,
            Err(ReadPathError::Guest(error)) => return Ok(errno(error)),
            Err(ReadPathError::InvalidState(error)) => return Err(KernelError::Diagnostic(error)),
            Err(ReadPathError::Cpu(error)) => return Err(error),
        };
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        let path = match rootfs.resolve_entry_at(&name.name, identity, name.start) {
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
    ) -> Result<Lookup<'static>, ReadPathError> {
        let name = match self.cpu.user_c_string(&self.task.user, address) {
            Ok(UserString::Value(name)) if !name.is_empty() => name,
            Ok(UserString::Value(_)) => return Err(ReadPathError::Guest(2)),
            Ok(UserString::Fault) => return Err(ReadPathError::Guest(EFAULT)),
            Ok(UserString::TooLong) => return Err(ReadPathError::Guest(36)), // ENAMETOOLONG
            Err(error) => return Err(ReadPathError::Cpu(error)),
        };
        match self.lookup_at(fd, &name) {
            Ok(Lookup {
                name: Cow::Borrowed(_),
                start,
            }) => Ok(Lookup {
                name: Cow::Owned(name),
                start,
            }),
            Ok(Lookup {
                name: Cow::Owned(path),
                start,
            }) => Ok(Lookup {
                name: Cow::Owned(path),
                start,
            }),
            Err(DirectoryError::Guest(error)) => Err(ReadPathError::Guest(error)),
            Err(DirectoryError::InvalidState(error)) => Err(ReadPathError::InvalidState(error)),
        }
    }

    pub(super) fn temporary_rename(
        &mut self,
        memory: &[u8],
        regs: u64,
        with_flags: bool,
    ) -> KernelResult<u64> {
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
        let from = match self.load_at_path(from_fd, read_u64(memory, regs + 8)?) {
            Ok(name) => name,
            Err(ReadPathError::Guest(error)) => return Ok(errno(error)),
            Err(ReadPathError::InvalidState(error)) => return Err(KernelError::Diagnostic(error)),
            Err(ReadPathError::Cpu(error)) => return Err(error),
        };
        let to = match self.load_at_path(to_fd, read_u64(memory, regs + 24)?) {
            Ok(name) => name,
            Err(ReadPathError::Guest(error)) => return Ok(errno(error)),
            Err(ReadPathError::InvalidState(error)) => return Err(KernelError::Diagnostic(error)),
            Err(ReadPathError::Cpu(error)) => return Err(error),
        };
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        let (from, to) = match (
            rootfs.entry_target(&from.name, identity, from.start),
            rootfs.entry_target(&to.name, identity, to.start),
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
        if from.path != to.path {
            if let Err(error) = rootfs.prepare_directory_change(&from, identity, true) {
                return Ok(errno(error));
            }
            if mode != RenameMode::NoReplace
                && (mode == RenameMode::Exchange
                    || from.node.as_ref().is_some_and(|node| node.is_directory()))
                && let Err(error) =
                    rootfs.prepare_directory_change(&to, identity, mode == RenameMode::Exchange)
            {
                return Ok(errno(error));
            }
        }
        Ok(rootfs
            .temporary
            .borrow_mut()
            .rename(&from, &to, mode, identity)
            .map_or_else(errno, |()| 0))
    }

    pub(super) fn temporary_fd(&self, memory: &[u8], regs: u64) -> Result<bool, KernelMemoryError> {
        let fd = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        Ok(self.descriptor_file(fd).is_some_and(|file| {
            self.task
                .files
                .get(&file)
                .and_then(|handle| handle.temporary.as_ref())
                .is_some_and(|node| node.is_file())
        }))
    }

    pub(super) fn sync_filesystem(&self, memory: &[u8], regs: u64) -> KernelResult<u64> {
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
    ) -> KernelResult<u64> {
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
            let offset = read_u64(memory, regs + 16)? as i64;
            let length = read_u64(memory, regs + 24)? as i64;
            if offset < 0 || length <= 0 {
                return Ok(errno(EINVAL));
            }
            let Some(operation) = AllocationMode::parse(address as u32) else {
                return Ok(errno(95));
            };
            let Some(end) = offset.checked_add(length) else {
                return Ok(errno(27));
            };
            if !node.is_file() {
                return Ok(errno(19));
            }
            let size = match node.content_size() {
                Ok(size) => size,
                Err(error) => return Ok(errno(error)),
            };
            if operation != AllocationMode::PunchHole
                && !self.may_resize(memory, size, end as u64)?
            {
                return Ok(errno(27));
            }
            return Ok(node
                .allocate_range(
                    self.task.credentials.file_identity(false),
                    operation,
                    offset as usize..end as usize,
                )
                .map_or_else(errno, |()| 0));
        }
        if call == SYS_FTRUNCATE {
            if (address as i64) < 0 {
                return Ok(errno(EINVAL));
            }
            let size = match node.content_size() {
                Ok(size) => size,
                Err(error) => return Ok(errno(error)),
            };
            if !self.may_resize(memory, size, address)? {
                return Ok(errno(27));
            }
            return Ok(node
                .truncate(self.task.credentials.file_identity(false), address)
                .map_or_else(errno, |()| 0));
        }
        let count = read_u64(memory, regs + 16)?.min(0x7ffff000);
        let offset = if call == SYS_WRITE {
            None
        } else {
            Some(read_u64(memory, regs + 24)?)
        };
        self.write_regular(
            memory,
            symbols,
            file,
            offset,
            &[Iovec {
                address,
                len: count,
            }],
            RwFlags::default(),
        )
    }

    // Check the aggregate request once. Rechecking each vector could signal
    // SIGXFSZ after an earlier vector had already filled the allowed range.
    pub(super) fn write_regular(
        &mut self,
        memory: &mut [u8],
        symbols: &super::Symbols,
        file: u64,
        offset: Option<u64>,
        parts: &[Iovec],
        options: RwFlags,
    ) -> KernelResult<u64> {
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
        let count = parts.iter().map(|part| part.len).sum::<u64>();
        if count == 0 {
            return Ok(0);
        }
        let append = match options.append {
            Some(override_append) => override_append,
            None => read_u32(memory, file + io::FILE_FIELD_6 as u64)? & O_APPEND != 0,
        };
        if append {
            start = match node.content_size() {
                Ok(size) => size,
                Err(error) => return Ok(errno(error)),
            };
        }
        let allowed = self.regular_write_limit(memory, symbols, file, start, count)?;
        if (allowed as i64) <= 0 {
            return Ok(allowed);
        }
        let mut written = 0;
        for &Iovec { address, len } in parts {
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
        if written != 0
            && options.sync
            && let Err(error) = node.sync_file()
        {
            return Ok(errno(error));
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
    ) -> KernelResult<u64> {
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
            match node.write_at(
                self.task.credentials.file_identity(false),
                offset + copied,
                &bytes,
            ) {
                Ok(written) => {
                    copied += written as u64;
                    if written < count {
                        return Ok(copied);
                    }
                }
                Err(error) => return Ok(if copied == 0 { errno(error) } else { copied }),
            }
        }
        Ok(if copied == 0 { errno(EFAULT) } else { copied })
    }
}
