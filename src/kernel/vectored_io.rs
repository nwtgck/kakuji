use super::generated::numbers::{SYS_PREADV2, SYS_PWRITEV, SYS_PWRITEV2, SYS_READV, SYS_WRITEV};
use super::{
    EventFile, FMODE_PREAD, FMODE_PWRITE, FMODE_READ, FMODE_STREAM, FMODE_WRITE, READ_GUEST_FILE,
    Stream, Symbols, SyscallContext, WRITE_GUEST_STREAM, entry, io, read_u32, read_u64,
};
use crate::kernel::KernelResult;

const RWF_HIPRI: u32 = 0x01;
const RWF_DSYNC: u32 = 0x02;
const RWF_SYNC: u32 = 0x04;
const RWF_NOWAIT: u32 = 0x08;
const RWF_APPEND: u32 = 0x10;
const RWF_NOAPPEND: u32 = 0x20;
const RWF_NOSIGNAL: u32 = 0x100;

#[derive(Clone, Copy, Default)]
pub(super) struct RwFlags {
    pub(super) nowait: bool,
    pub(super) no_signal: bool,
    pub(super) append: Option<bool>,
    pub(super) sync: bool,
}

impl RwFlags {
    fn from_flags(flags: u32) -> Result<Self, i32> {
        // As in kiocb_set_rw_flags, append overrides apply to this I/O only.
        // HIPRI is a hint. Regular guest I/O completes synchronously.
        if flags
            & !(RWF_HIPRI
                | RWF_DSYNC
                | RWF_SYNC
                | RWF_APPEND
                | RWF_NOAPPEND
                | RWF_NOWAIT
                | RWF_NOSIGNAL)
            != 0
        {
            return Err(95); // EOPNOTSUPP
        }
        let append = match flags & (RWF_APPEND | RWF_NOAPPEND) {
            0 => None,
            RWF_APPEND => Some(true),
            RWF_NOAPPEND => Some(false),
            _ => return Err(22), // EINVAL
        };
        Ok(Self {
            nowait: flags & RWF_NOWAIT != 0,
            no_signal: flags & RWF_NOSIGNAL != 0,
            append,
            sync: flags & (RWF_DSYNC | RWF_SYNC) != 0,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct Iovec {
    pub(super) address: u64,
    pub(super) len: u64,
}

impl SyscallContext<'_, '_> {
    pub(super) fn load_vectors(
        &mut self,
        parts: &[Iovec],
        written: u64,
        count: usize,
    ) -> KernelResult<Option<Vec<u8>>> {
        if let [Iovec { address: base, .. }] = parts {
            return self
                .cpu
                .user_read(&self.task.user, base.wrapping_add(written), count);
        }
        let mut bytes = Vec::with_capacity(count);
        let mut skip = written;
        for &Iovec { address: base, len } in parts {
            if skip >= len {
                skip -= len;
                continue;
            }
            let n = (len - skip).min((count - bytes.len()) as u64) as usize;
            let Some(part) = self
                .cpu
                .user_read(&self.task.user, base.wrapping_add(skip), n)?
            else {
                return Ok(None);
            };
            bytes.extend_from_slice(&part);
            if bytes.len() == count {
                break;
            }
            skip = 0;
        }
        Ok(Some(bytes))
    }

    pub(super) fn store_vectors(
        &mut self,
        buffers: &[Iovec],
        mut skip: usize,
        bytes: &[u8],
    ) -> KernelResult<usize> {
        let mut copied = 0;
        for vector in buffers {
            if copied == bytes.len() {
                break;
            }
            let len = vector.len as usize;
            if skip >= len {
                skip -= len;
                continue;
            }
            let Some(address) = vector.address.checked_add(skip as u64) else {
                break;
            };
            let size = (len - skip).min(bytes.len() - copied);
            let left = self.store_user(address, &bytes[copied..copied + size])?;
            copied += size - left;
            if left != 0 {
                break;
            }
            skip = 0;
        }
        Ok(copied)
    }

    pub(super) fn vectored_io(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        regs: u64,
        call: u64,
    ) -> KernelResult<u64> {
        const IOV_MAX: usize = 1024;
        const MAX_RW_COUNT: u64 = 0x7ffff000;
        let write = matches!(call, SYS_WRITEV | SYS_PWRITEV | SYS_PWRITEV2);
        let version_two = matches!(call, SYS_PREADV2 | SYS_PWRITEV2);
        let fd = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let Some(file) = self.descriptor_file(fd) else {
            return Ok(-9i64 as u64);
        };
        let mode = read_u32(memory, file + io::FILE_FIELD_1 as u64)? as u32;
        if mode & if write { FMODE_WRITE } else { FMODE_READ } == 0 {
            return Ok(-9i64 as u64);
        }
        let offset = if matches!(call, SYS_READV | SYS_WRITEV) {
            None
        } else {
            // The low argument holds the entire offset on Linux AArch64.
            match read_u64(memory, regs + 24)? as i64 {
                -1 if version_two => None,
                offset if offset < 0 => return Ok(-22i64 as u64),
                offset if mode & if write { FMODE_PWRITE } else { FMODE_PREAD } != 0 => {
                    Some(offset as u64)
                }
                _ => return Ok(-29i64 as u64), // ESPIPE
            }
        };
        let list = read_u64(memory, regs + 8)?;
        let count = read_u64(memory, regs + 16)?;
        if count > IOV_MAX as u64 {
            return Ok(-22i64 as u64);
        }
        let Some(vectors) = self
            .cpu
            .user_read(&self.task.user, list, count as usize * 16)?
        else {
            return Ok(-14i64 as u64);
        };
        let mut parts = Vec::with_capacity(count as usize);
        let mut total = 0;
        for item in vectors.chunks_exact(16) {
            let base = read_u64(item, 0)?;
            let len = read_u64(item, 8)?;
            if (len as i64) < 0 {
                return Ok(-22i64 as u64);
            }
            let len = len.min(MAX_RW_COUNT - total);
            total += len;
            if len != 0 {
                parts.push(Iovec { address: base, len });
            }
        }
        if total == 0 {
            return Ok(0);
        }
        let options = if version_two {
            let flags = read_u32(memory, regs + 40)? as u32;
            let options = match RwFlags::from_flags(flags) {
                Ok(options) => options,
                Err(errno) => return Ok(-i64::from(errno) as u64),
            };
            if flags != 0 && !self.pipes.contains_key(&file) {
                if mode & FMODE_STREAM != 0 {
                    return Ok(-95i64 as u64);
                }
                // Do not promise nonblocking access to host-backed data.
                if options.nowait
                    && (write
                        || !self
                            .task
                            .file(file)?
                            .temporary
                            .as_ref()
                            .is_some_and(|node| node.can_read_nowait()))
                {
                    return Ok(-95i64 as u64);
                }
            }
            options
        } else {
            RwFlags::default()
        };
        // These consumers must see one logical read or write. Splitting at
        // vector boundaries can discard a packet or consume a second record.
        if let Some(socket) = self.sockets.get(&file).cloned() {
            return if write {
                self.write_socket_vectors(&socket, &parts, total)
            } else {
                self.read_socket(&socket, &parts, total)
            };
        }
        if let Some(event) = self.event_files.get(&file).cloned() {
            if let Some(status) = self.pty_io_stop(memory, file, write)? {
                return Ok(status);
            }
            match &event {
                EventFile::Tun(tun) if write => return self.write_tun(tun, &parts, total),
                EventFile::Tun(_)
                | EventFile::Pty(_)
                | EventFile::Timer(_)
                | EventFile::Signals(_)
                | EventFile::Counter(_) => {
                    if !write {
                        return self.read_event_file(&event, &parts, total);
                    }
                }
                // Inotify has a scalar read. The others reject ordinary I/O.
                EventFile::Inotify(_) | EventFile::Poll(_) | EventFile::Process(_) => {}
            }
        }
        if let Some(pipe) = self.pipes.get(&file) {
            if !write {
                // One readv consumes at most one packet across all iovecs.
                let mut i = 0;
                let result = pipe.read::<crate::kernel::KernelError>(total, |_, mut bytes| {
                    let mut copied = 0;
                    while !bytes.is_empty() {
                        let Iovec { address, len: left } = &mut parts[i];
                        let n = bytes.len().min(*left as usize);
                        let missing =
                            self.cpu
                                .user_write(&mut self.task.user, *address, &bytes[..n])?;
                        copied += n - missing;
                        if missing != 0 {
                            break;
                        }
                        bytes = &bytes[n..];
                        *address = address.wrapping_add(n as u64);
                        *left -= n as u64;
                        if *left == 0 {
                            i += 1;
                        }
                    }
                    Ok(copied)
                })?;
                return Ok(self.pipe_result(result, options.nowait || pipe.nonblocking.get()));
            }
            return self.write_pipe(
                pipe.clone(),
                std::borrow::Cow::Owned(parts),
                total,
                0,
                options,
            );
        }
        if write && let Some(output) = self.stream(file).and_then(Stream::output) {
            return self.write_redirected(output, std::borrow::Cow::Owned(parts), total, 0);
        }
        let pos = if mode & FMODE_STREAM == 0 {
            file + io::FILE_FIELD_12 as u64
        } else {
            0
        };
        if write && pos != 0 {
            return self.write_regular(memory, symbols, file, offset, &parts, options);
        }
        let mut copied = 0;
        for Iovec { address: base, len } in parts {
            let result = if write {
                self.write_file(WRITE_GUEST_STREAM, file, base, len, 0)?
            } else if let Some(offset) = offset {
                self.read_regular_at(file, base, len, offset + copied)?
            } else {
                self.read_file(memory, READ_GUEST_FILE, file, base, len, pos)?
            };
            if (result as i64) < 0 {
                if copied == 0 {
                    return Ok(result);
                }
                self.waiting = false;
                return Ok(copied);
            }
            copied += result;
            if result < len {
                break;
            }
        }
        Ok(copied)
    }
}
