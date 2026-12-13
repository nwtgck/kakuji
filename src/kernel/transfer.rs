// Use Linux's sendfile and copy_file_range checks and the splice syscall
// wrapper. The adapters below operate on guest queues and file contents.
use super::{
    EventFile, FileData, FileMetadata, S_IFMT, S_IFREG, SYS_SENDFILE64, Socket, Stream, Symbols,
    SyscallContext, destination, entry, io, read_u32, read_u64, socket_syscalls::errno,
    tmpfs_syscalls::O_APPEND, write_u64,
};
use crate::diagnostic::bail;
use crate::diagnostic::{DiagnosticError, Required as _};
use crate::guest::memory::KernelMemoryError;
use crate::image::FileReadError;
use crate::kernel::KernelResult;
use crate::kernel::{FileSource, inotify};

const SPLICE_F_NONBLOCK: u64 = 2;
const SPLICE_F_ALL: u64 = 0xf;

pub(super) enum PipeTransfer {
    Splice,
    Tee,
}

#[derive(Clone, Copy)]
pub(super) struct Scratch {
    superblocks: [u64; 2],
    count: u64,
    position: u64,
}

fn prepare_mapping(
    memory: &mut [u8],
    file: u64,
    inode: u64,
    sb: u64,
) -> Result<(), KernelMemoryError> {
    write_u64(memory, inode + io::INODE_FIELD_6 as u64, sb)?;
    // generic_write_check_limits only accesses mapping->host, the
    // first pointer of address_space, which is the file's inode.
    write_u64(
        memory,
        file + io::FILE_FIELD_3 as u64,
        file + io::FILE_FIELD_5 as u64,
    )
}

impl Scratch {
    // Reserve the two translated superblocks before reporting file capacity.
    // The first write must still work when the descriptor table is full.
    pub(super) fn allocate(task: &mut super::ElfLoader<'_>) -> Result<Self, DiagnosticError> {
        const SIZE: usize = io::SUPER_BLOCK_SIZE.next_multiple_of(16);
        let base = task.arena.allocate(2 * SIZE + 16)?;
        let count = base + (2 * SIZE) as u64;
        Ok(Self {
            superblocks: [base, base + SIZE as u64],
            count,
            position: count + 8,
        })
    }

    pub(super) fn initialize(self, memory: &mut [u8]) -> Result<(), KernelMemoryError> {
        for sb in self.superblocks {
            destination(memory, sb, io::SUPER_BLOCK_SIZE)?.fill(0);
            write_u64(memory, sb + io::SUPER_BLOCK_FIELD_5 as u64, i64::MAX as u64)?;
        }
        Ok(())
    }
}

impl SyscallContext<'_, '_> {
    fn transfer_metadata(&self, file: u64) -> Result<FileMetadata, DiagnosticError> {
        let handle = self.task.file(file)?;
        if handle.temporary.is_none() && handle.metadata.is_none() {
            // Anonymous descriptors such as pipes have no regular file data.
            return Ok(FileMetadata::default());
        }
        self.file_metadata(file)
    }

    pub(super) fn transfer(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        regs: u64,
        syscall: u64,
    ) -> KernelResult<u64> {
        let first = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let (input, output) = if syscall == SYS_SENDFILE64 {
            (read_u32(memory, regs + 8)? as u32, first)
        } else {
            (first, read_u32(memory, regs + 16)? as u32)
        };
        let mut restore = None;
        if let (Some(src), Some(dst)) = (self.descriptor_file(input), self.descriptor_file(output))
        {
            let scratch = self.transfer_scratch;
            let mut from = self.transfer_metadata(src)?;
            let mut to = self.transfer_metadata(dst)?;
            for (file, metadata) in [(src, &mut from), (dst, &mut to)] {
                *metadata = match self.task.file(file)?.live_metadata(*metadata) {
                    Ok(current) => current,
                    Err(error) => return Ok(errno(error)),
                };
            }
            let same_fs = from.filesystem as u32 == to.filesystem as u32;
            let src_inode = self.task.file(src)?.inode;
            let dst_inode = self.task.file(dst)?.inode;
            for (file, inode, size, sb) in [
                (src, src_inode, from.size, scratch.superblocks[0]),
                (
                    dst,
                    dst_inode,
                    to.size,
                    scratch.superblocks[usize::from(!same_fs)],
                ),
            ] {
                prepare_mapping(memory, file, inode, sb)?;
                write_u64(memory, inode + io::INODE_FIELD_11 as u64, size)?;
            }
            // Linux tests inode pointer equality even for independent opens.
            if same_fs && from.inode == to.inode && src_inode != dst_inode && from.inode != 0 {
                let field = dst + io::FILE_FIELD_5 as u64;
                write_u64(memory, field, src_inode)?;
                restore = Some((field, dst_inode));
            }
        }
        let result = match syscall {
            SYS_SENDFILE64 => io::__arm64_sys_sendfile64(memory, symbols, self, regs),
            super::SYS_SPLICE => {
                super::generated::splice::__arm64_sys_splice(memory, symbols, self, regs)
            }
            _ => io::__arm64_sys_copy_file_range(memory, symbols, self, regs),
        };
        if let Some((field, inode)) = restore {
            write_u64(memory, field, inode)?;
        }
        result
    }

    pub(super) fn transfer_call(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        call: &str,
        args: &[u64],
    ) -> KernelResult<u64> {
        let (src, pos, dst, out_pos, len) = match (call, args) {
            // The guest has no FMODE_NOWAIT pipe fast path to clear.
            ("pipe_clear_nowait", &[_]) => return Ok(0),
            ("do_splice", &[src, pos, dst, out_pos, len, flags]) => {
                return self.splice(memory, symbols, src, pos, dst, out_pos, len, flags);
            }
            ("get_pipe_info", &[file, 1]) => {
                return Ok(if self.pipes.contains_key(&file) {
                    file
                } else {
                    0
                });
            }
            ("do_splice_direct", &[src, pos, dst, out_pos, len, 0]) => {
                (src, pos, dst, Some(out_pos), len)
            }
            ("splice_file_to_pipe", &[src, pipe, pos, len, _]) => (src, pos, pipe, None, len),
            ("send_sig", &[25, task, 0]) if task == self.task.current_task => {
                self.signal_file_size_limit();
                return Ok(0);
            }
            _ => bail!("Unexpected Linux file transfer {call}({args:?})"),
        };
        self.transfer_file(memory, symbols, src, pos, dst, out_pos, len)
    }

    pub(super) fn regular_write_limit(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        file: u64,
        offset: u64,
        count: u64,
    ) -> KernelResult<u64> {
        let sb = self.transfer_scratch.superblocks[0];
        prepare_mapping(memory, file, self.task.file(file)?.inode, sb)?;
        self.write_limit(memory, symbols, file, offset, count)
    }

    fn write_limit(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        file: u64,
        offset: u64,
        count: u64,
    ) -> KernelResult<u64> {
        let ptr = self.transfer_scratch.count;
        write_u64(memory, ptr, count)?;
        let error = io::generic_write_check_limits(memory, symbols, self, file, offset, ptr)?;
        if error != 0 {
            return Ok(error as i32 as i64 as u64);
        }
        Ok(read_u64(memory, ptr)?)
    }

    #[allow(clippy::too_many_arguments)]
    fn transfer_file(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        src: u64,
        pos: u64,
        dst: u64,
        out_pos: Option<u64>,
        len: u64,
    ) -> KernelResult<u64> {
        if self.transfer_metadata(src)?.mode & S_IFMT != S_IFREG || self.control_file == Some(dst) {
            return Ok(errno(22));
        }
        if out_pos.is_some() && read_u32(memory, dst + io::FILE_FIELD_6 as u64)? & O_APPEND != 0 {
            return Ok(errno(22));
        }
        let offset = read_u64(memory, pos)?;
        let output = match out_pos {
            Some(ptr) => read_u64(memory, ptr)?,
            None => 0,
        };
        let source = self.task.file(src)?.source();
        let size = match source.len() {
            Ok(size) => size,
            Err(error) => return Ok(errno(error)),
        };
        let mut count = len.min(size.saturating_sub(offset));
        if count == 0 {
            return Ok(0);
        }
        if let Some(status) = self.pty_io_stop(memory, dst, true)? {
            return Ok(status);
        }
        let regular = self
            .task
            .file(dst)?
            .temporary
            .as_ref()
            .is_some_and(|node| node.is_file());
        if regular {
            count = self.write_limit(memory, symbols, dst, output, count)?;
            if (count as i64) <= 0 {
                return Ok(count);
            }
        }
        let copied = self.transfer_bytes(&source, offset, dst, output, count)?;
        if (copied as i64) > 0 {
            write_u64(memory, pos, offset + copied)?;
            if regular && let Some(ptr) = out_pos {
                write_u64(memory, ptr, output + copied)?;
            }
            if let FileSource::Temporary(node) = source {
                node.notify(inotify::ACCESS);
            }
        }
        Ok(copied)
    }

    pub(super) fn tee(&mut self, memory: &[u8], regs: u64) -> Result<u64, KernelMemoryError> {
        let flags = read_u32(memory, regs + 24)?;
        if flags & !SPLICE_F_ALL != 0 {
            return Ok(errno(22));
        }
        let len = read_u64(memory, regs + 16)?;
        if len == 0 {
            return Ok(0);
        }
        let src = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let dst = read_u32(memory, regs + 8)? as u32;
        let (Some(src), Some(dst)) = (self.descriptor_file(src), self.descriptor_file(dst)) else {
            return Ok(errno(9));
        };
        if read_u32(memory, src + io::FILE_FIELD_1 as u64)? & u64::from(super::FMODE_READ) == 0
            || read_u32(memory, dst + io::FILE_FIELD_1 as u64)? & u64::from(super::FMODE_WRITE) == 0
        {
            return Ok(errno(9));
        }
        let (Some(input), Some(output)) =
            (self.pipes.get(&src).cloned(), self.pipes.get(&dst).cloned())
        else {
            return Ok(errno(22));
        };
        Ok(self.transfer_pipes(
            &input,
            &output,
            len,
            flags & SPLICE_F_NONBLOCK != 0,
            PipeTransfer::Tee,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn splice(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        src: u64,
        pos: u64,
        dst: u64,
        out_pos: u64,
        len: u64,
        flags: u64,
    ) -> KernelResult<u64> {
        let mode = |file| read_u32(memory, file + io::FILE_FIELD_1 as u64);
        let input_mode = mode(src)? as u32;
        let output_mode = mode(dst)? as u32;
        if input_mode & super::FMODE_READ == 0 || output_mode & super::FMODE_WRITE == 0 {
            return Ok(errno(9));
        }
        if self.control_file == Some(dst) {
            return Ok(errno(22));
        }
        let input = self.pipes.get(&src).cloned();
        let output = self.pipes.get(&dst).cloned();
        let nonblocking = flags & SPLICE_F_NONBLOCK != 0;
        if let (Some(input), Some(output)) = (&input, &output) {
            return Ok(self.transfer_pipes(input, output, len, nonblocking, PipeTransfer::Splice));
        }
        let (file, ptr, write) = match (&input, &output) {
            (Some(_), None) => {
                if out_pos != 0 && output_mode & super::FMODE_PWRITE == 0
                    || read_u32(memory, dst + io::FILE_FIELD_6 as u64)? & O_APPEND != 0
                {
                    return Ok(errno(22));
                }
                (dst, out_pos, true)
            }
            (None, Some(_)) => {
                if pos != 0 && input_mode & super::FMODE_PREAD == 0 {
                    return Ok(errno(22));
                }
                (src, pos, false)
            }
            _ => return Ok(errno(22)),
        };
        let position = if ptr == 0 {
            file + io::FILE_FIELD_12 as u64
        } else {
            ptr
        };
        let scratch = self.transfer_scratch;
        let offset = read_u64(memory, position)?;
        write_u64(memory, scratch.position, offset)?;
        let error = io::rw_verify_area(
            memory,
            symbols,
            self,
            u64::from(write),
            file,
            scratch.position,
            len,
        )?;
        if error != 0 {
            return Ok(error as i32 as i64 as u64);
        }
        let len = len.min(0x7ffff000);
        let regular = self.transfer_metadata(file)?.mode & S_IFMT == S_IFREG;
        if let Some(status) = self.pty_io_stop(memory, file, write)? {
            return Ok(status);
        }
        let result = if let Some(pipe) = input {
            let count = if regular {
                self.write_limit(memory, symbols, file, offset, len)?
            } else {
                len
            };
            if (count as i64) <= 0 {
                return Ok(count);
            }
            self.splice_from_pipe(&pipe, dst, offset, count)?
        } else if self.sockets.contains_key(&src)
            || matches!(self.event_files.get(&src), Some(EventFile::Pty(_)))
        {
            let pipe = output.or_invariant("Missing splice output pipe")?;
            self.splice_to_pipe(src, &pipe, len)?
        } else {
            self.transfer_file(memory, symbols, src, scratch.position, dst, None, len)?
        };
        if result == errno(11) && nonblocking {
            self.waiting = false;
        }
        if regular && (result as i64) > 0 {
            write_u64(memory, position, offset + result)?;
        }
        Ok(result)
    }

    fn splice_from_pipe(
        &mut self,
        pipe: &super::PipeEnd,
        dst: u64,
        offset: u64,
        len: u64,
    ) -> Result<u64, DiagnosticError> {
        // Drain only bytes accepted by the destination, including on short
        // writes and failed nonblocking writes.
        let mut failure = None;
        let record = match self.sockets.get(&dst).map(|socket| socket.as_ref()) {
            Some(Socket::Udp(_) | Socket::Route(_)) => true,
            Some(Socket::Unix(socket)) => socket.kind() != 1,
            _ => false,
        };
        let result = pipe.splice_read::<DiagnosticError>(len, record, |copied, data| {
            let sent = self.transfer_output(dst, offset + copied as u64, data)?;
            if (sent as i64) < 0 {
                failure = Some(sent);
                return Ok(0);
            }
            Ok(sent as usize)
        })?;
        if result == errno(11) {
            self.waiting = !pipe.nonblocking.get();
        }
        if (result as i64) > 0 {
            self.waiting = false;
            return Ok(result);
        }
        Ok(failure.unwrap_or(result))
    }

    fn splice_to_pipe(
        &mut self,
        src: u64,
        pipe: &super::PipeEnd,
        len: u64,
    ) -> Result<u64, DiagnosticError> {
        let room = match pipe.splice_room() {
            Ok(room) => room,
            Err(e) => {
                return Ok(self.pipe_result(errno(e), pipe.nonblocking.get()));
            }
        };
        let count = len.min(room as u64) as usize;
        let write = |data: &[u8]| {
            let written = pipe.splice_write(data);
            crate::diagnostic::ensure!(
                written == data.len() as u64,
                "Guest pipe room changed during splice"
            );
            Ok(data.len())
        };
        if let Some(EventFile::Pty(end)) = self.event_files.get(&src).cloned() {
            return self.read_pty_into(&end, count, |_, data| write(data));
        }
        let socket = self
            .sockets
            .get(&src)
            .cloned()
            .or_invariant("Missing splice source")?;
        let result = match socket.as_ref() {
            Socket::Tcp(tcp) => tcp.receive(count, false, write)?,
            Socket::Unix(unix) if unix.kind() == 1 => {
                let received = unix.receive(count, false, true, write)?;
                if received.as_ref().is_ok_and(|r| !r.files.is_empty()) {
                    self.unix_sockets.roots_changed();
                }
                received.map(|r| r.copied)
            }
            _ => return Ok(errno(22)),
        };
        Ok(self.socket_result(socket.nonblocking().get(), result, 0))
    }

    fn transfer_bytes(
        &mut self,
        source: &FileSource<'_>,
        offset: u64,
        dst: u64,
        output: u64,
        count: u64,
    ) -> Result<u64, DiagnosticError> {
        let mut copied = 0;
        let mut buffer = [0; 16 * 1024];
        let chunk = if self.stream(dst).and_then(Stream::output).is_some() {
            buffer.len().min(rustix::pipe::PIPE_BUF)
        } else {
            buffer.len()
        };
        while copied < count {
            let len = (count - copied).min(chunk as u64) as usize;
            let buffer = &mut buffer[..len];
            let n = match source {
                FileSource::Temporary(node) => match node.read_at(offset + copied, buffer) {
                    Ok(n) => n,
                    Err(e) => return Ok(if copied == 0 { errno(e) } else { copied }),
                },
                FileSource::Image(FileData::Input(input)) => {
                    match super::read_redirected_at(input, offset + copied, buffer) {
                        Ok(n) => n,
                        Err(error) if copied == 0 => return Ok(super::stream_errno(error)),
                        Err(_) => break,
                    }
                }
                FileSource::Image(data) => match data.read_at(offset + copied, buffer) {
                    Ok(n) => n,
                    Err(FileReadError::Io(_)) => {
                        return Ok(if copied == 0 { errno(5) } else { copied });
                    }
                    Err(FileReadError::InvalidOffset) => bail!("Image file offset overflow"),
                },
            };
            if n == 0 {
                break;
            }
            let result = self.transfer_output(dst, output + copied, &buffer[..n])?;
            if (result as i64) < 0 {
                if copied == 0 {
                    return Ok(result);
                }
                // Retrying a blocking syscall after partial success would
                // duplicate the bytes already delivered to a pipe or socket.
                self.waiting = false;
                break;
            }
            copied += result;
            if result < n as u64 {
                break;
            }
        }
        Ok(copied)
    }

    fn transfer_output(
        &mut self,
        dst: u64,
        offset: u64,
        bytes: &[u8],
    ) -> Result<u64, DiagnosticError> {
        let count = bytes.len() as u64;
        if let Some(pipe) = self.pipes.get(&dst) {
            let result = pipe.splice_write(bytes);
            return Ok(self.pipe_result(result, pipe.nonblocking.get()));
        }
        if let Some(socket) = self.sockets.get(&dst).cloned() {
            let result = match socket.as_ref() {
                Socket::Tcp(tcp) => tcp.send(bytes),
                Socket::Route(route) => route.send(bytes, self.task.pid as u32),
                Socket::Udp(udp) => udp.send(bytes, None, false, self.events()),
                Socket::Unix(unix) => {
                    let sender = self.message_credentials();
                    let Ok(sent) = unix.send::<std::convert::Infallible>(
                        count,
                        sender,
                        Default::default(),
                        |n| Ok(Some(bytes[..n].to_vec())),
                    );
                    sent
                }
            };
            return Ok(self.socket_result(socket.nonblocking().get(), result, 0));
        }
        if let Some(EventFile::Pty(end)) = self.event_files.get(&dst).cloned() {
            return Ok(self.write_pty_bytes(&end, bytes));
        }
        if let Some(output) = self.stream(dst).and_then(Stream::output) {
            return Ok(self.write_stdio(output, bytes));
        }
        let handle = self.task.file(dst)?;
        if let FileData::Device(device) = handle.data {
            return Ok(match device {
                super::Device::Full => errno(28),
                _ => count,
            });
        }
        let Some(node) = &handle.temporary else {
            return Ok(errno(22));
        };
        let n = match node.write_room(offset) {
            Ok(0) => return Ok(errno(28)),
            Ok(room) => count.min(room) as usize, // Bounded by bytes.len().
            Err(error) => return Ok(errno(error)),
        };
        Ok(node
            .write_at(
                self.task.credentials.file_identity(false),
                offset,
                &bytes[..n],
            )
            .map_or_else(errno, |written| written as u64))
    }
}
