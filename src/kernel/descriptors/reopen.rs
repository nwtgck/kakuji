//! Follow a procfs fd link to the guest object it names. Neither a path lookup
//! of the readlink text (stale after unlink) nor dup (shared offset and flags)
//! implements open("/proc/self/fd/N").
use crate::kernel::KernelResult;
use std::rc::Rc;

use crate::kernel::initramfs::Filesystem;

use super::super::{
    FMODE_ATOMIC_POS, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_LSEEK, FMODE_PATH, FMODE_PREAD,
    FMODE_PWRITE, FMODE_READ, FMODE_STREAM, FMODE_WRITE, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL,
    O_NOFOLLOW, O_PATH, S_IFCHR, S_IFDIR, S_IFIFO, S_IFMT, S_IFREG, Stream, SyscallContext, io,
    read_u32,
};
use super::{FileData, OpenFile, PipeEnd};

impl<'a, 'image> SyscallContext<'a, 'image> {
    pub(in super::super) fn open_fd_link(
        &mut self,
        peers: super::super::Peers<'_, 'a, 'image>,
        memory: &mut [u8],
        pid: u64,
        fd: u32,
        flags: u64,
        access: u64,
        trailing_slash: bool,
    ) -> KernelResult<u64> {
        const O_TRUNC: u64 = 0x200;
        let source = match self.proc_owner(peers, pid) {
            Ok(source) => source,
            Err(error) => return Ok(-i64::from(error) as u64),
        };
        let Some(file) = source.proc_descriptor(pid, fd) else {
            return Ok(-2i64 as u64); // ENOENT
        };
        if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
            return Ok(-17i64 as u64); // EEXIST
        }
        let path_only = flags & O_PATH != 0;
        let nofollow = flags & O_NOFOLLOW != 0 && !trailing_slash;
        if nofollow && !path_only {
            return Ok(-40i64 as u64); // ELOOP
        }
        let metadata = source.file_metadata(file)?;
        let kind = metadata.mode & S_IFMT;
        if (trailing_slash || flags & O_DIRECTORY != 0) && (kind != S_IFDIR || nofollow) {
            return Ok(-20i64 as u64); // ENOTDIR
        }
        let handle = source.task.file(file)?;
        let mut opened = OpenFile {
            exported: Default::default(),
            opener: self.task.credentials.instance.clone(),
            maps_image: handle.maps_image.clone(),
            data: handle.data.clone(),
            metadata: Some(metadata),
            directory: None,
            directory_path: None,
            binding: Default::default(),
            temporary: None,
            open_node: None,
            mode: FMODE_PATH,
            flags: (flags & !O_CLOEXEC) as u32,
            state: None,
            stdio: None,
            pipe: None,
            socket: None,
            event: None,
        };
        if nofollow {
            let (link, target) = source.proc_fd_link(memory, pid, fd, file)?;
            opened.metadata = Some(link);
            opened.data = FileData::generated(target.unwrap_or_default());
            return self.install_file_description(memory, opened);
        }
        if flags & 3 == 3 {
            return Ok(-22i64 as u64); // EINVAL
        }
        let read = !path_only && flags & 3 != 1;
        let write = !path_only && flags & 3 != 0;
        let truncate = flags & O_TRUNC != 0;
        let identity = self.task.credentials.file_identity(false);
        if !path_only && !identity.permits(metadata.mode, metadata.owner, (access & 7) as u16) {
            return Ok(-13i64 as u64); // EACCES
        }
        opened.binding = handle.binding.clone();
        opened.temporary = handle.temporary.clone();
        let mut mode = 0;
        if read {
            mode |= FMODE_READ | FMODE_CAN_READ;
        }
        if write {
            mode |= FMODE_WRITE | FMODE_CAN_WRITE;
        }
        match kind {
            S_IFREG | S_IFDIR => {
                if kind == S_IFDIR {
                    if write || truncate || flags & O_CREAT != 0 {
                        return Ok(-21i64 as u64); // EISDIR
                    }
                    opened.directory = handle.directory.clone();
                    opened.directory_path = handle.directory_path.clone();
                } else if let Some(node) = &handle.temporary {
                    if matches!(
                        metadata.filesystem,
                        Filesystem::Host | Filesystem::HostReadOnly
                    ) {
                        // Use only the original, already opened host capability.
                        // Re-resolving the path could select a replacement file.
                        let original = read_u32(memory, file + io::FILE_FIELD_1 as u64)? as u32;
                        if (write || truncate) && metadata.filesystem.read_only() {
                            return Ok(-30i64 as u64);
                        }
                        if (read && original & FMODE_READ == 0)
                            || ((write || truncate) && original & FMODE_WRITE == 0)
                        {
                            return Ok(-13i64 as u64);
                        }
                    }
                    if (write || truncate) && node.text_busy() {
                        return Ok(-26i64 as u64); // ETXTBSY
                    }
                    if truncate
                        && let Err(error) =
                            node.truncate(self.task.credentials.file_identity(false), 0)
                    {
                        return Ok(-i64::from(error) as u64);
                    }
                } else if write || truncate {
                    return Ok(-30i64 as u64); // EROFS
                } else if read
                    && matches!(handle.data, FileData::Input(_))
                    && metadata.mode & 0o400 == 0
                {
                    // Even guest root cannot gain access to write-only host stdin.
                    return Ok(-13i64 as u64);
                }
                if !path_only {
                    if let Some(node) = &handle.temporary {
                        opened.open_node =
                            Some(crate::kernel::tmpfs::OpenNode::new(node.clone(), write));
                    }
                    opened.mode = mode | FMODE_LSEEK | FMODE_ATOMIC_POS;
                    if read {
                        opened.mode |= FMODE_PREAD;
                    }
                    if write {
                        opened.mode |= FMODE_PWRITE;
                    }
                }
            }
            S_IFIFO | S_IFCHR => {
                if let Some(node) = &handle.temporary
                    && node.is_fifo()
                {
                    if !path_only {
                        return self.open_fifo(memory, node.clone(), opened.binding, flags);
                    }
                } else if let Some(end) = source.pipes.get(&file) {
                    // Anonymous pipes never wait for a peer during open.
                    // Each new end owns its flags and contributes to EOF.
                    opened.pipe = Some(PipeEnd::open(end.pipe.clone(), read, write, flags as u32));
                } else if !path_only
                    && matches!(handle.data, FileData::Device(crate::image::Device::Tun))
                {
                    opened.event = Some(super::super::EventFile::Tun(
                        super::super::super::tun::Tun::open(
                            flags & u64::from(super::super::O_NONBLOCK) != 0,
                        ),
                    ));
                } else if !path_only
                    && let FileData::Device(device) = handle.data
                    && matches!(
                        source.event_files.get(&file),
                        Some(super::super::EventFile::Pty(_))
                    )
                {
                    match self.open_pty(device, flags) {
                        Ok(Some(end)) => opened.event = Some(super::super::EventFile::Pty(end)),
                        Ok(None) => return Ok(-6i64 as u64),
                        Err(error) => return Ok(-i64::from(error) as u64),
                    }
                } else if let Some(stream) = source.stream(file) {
                    match stream {
                        Stream::Input if write => return Ok(-13i64 as u64),
                        Stream::Output | Stream::Error if read => return Ok(-13i64 as u64),
                        _ => opened.stdio = Some(Rc::new(stream)),
                    }
                } else if !matches!(handle.data, FileData::Device(_)) {
                    return Ok(-6i64 as u64); // ENXIO
                }
                if !path_only {
                    opened.mode = mode | FMODE_STREAM;
                }
            }
            _ => return Ok(-6i64 as u64), // ENXIO
        }
        self.install_file_description(memory, opened)
    }
}
