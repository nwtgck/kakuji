//! A pipe is a bounded ring of page-sized slots. A short packet or a
//! partially drained page still occupies one slot, even for poll and resize.
use crate::guest::io::Output;
use crate::kernel::KernelResult;
use crate::kernel::{inotify, tmpfs::TempNode};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use super::super::transfer::PipeTransfer;
use super::super::vectored_io::RwFlags;
use super::super::{Iovec, O_DIRECT, O_NONBLOCK, PAGE, SyscallContext, socket_syscalls::errno};
use super::MAX_PIPE_SIZE;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Stream,
    Packet,
    // Spliced pages and tee copies are not targets for appending writes.
    Linked,
}

struct Buffer {
    data: Rc<Vec<u8>>,
    start: usize,
    end: usize,
    kind: Kind,
}

impl Buffer {
    fn new(data: Vec<u8>, kind: Kind) -> Self {
        Self {
            start: 0,
            end: data.len(),
            data: Rc::new(data),
            kind,
        }
    }

    fn len(&self) -> usize {
        self.end - self.start
    }

    fn prefix(&self, count: usize) -> Self {
        Self {
            data: self.data.clone(),
            start: self.start,
            end: self.start + count,
            kind: if self.kind == Kind::Packet {
                Kind::Packet
            } else {
                Kind::Linked
            },
        }
    }
}

pub(in crate::kernel) struct Pipe {
    fifo: Option<Rc<TempNode>>,
    capacity: usize,
    buffers: VecDeque<Buffer>,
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
            fifo: None,
            capacity: MAX_PIPE_SIZE,
            buffers: VecDeque::new(),
            readers: 0,
            writers: 0,
            reader_generation: 0,
            writer_generation: 0,
            read_revision: 0,
            write_revision: 0,
        }
    }
}

impl Pipe {
    pub(in crate::kernel) fn fifo(node: Rc<TempNode>) -> Self {
        Self {
            fifo: Some(node),
            ..Self::default()
        }
    }

    // Linux reports FIFO I/O to inode watches. Open and close also
    // notify the parent of the particular name used by the caller.
    fn notify(&self, event: u32) {
        if let Some(node) = &self.fifo {
            node.notify_inode(event);
        }
    }

    fn room(&self) -> usize {
        self.capacity - self.buffers.len() * PAGE
    }

    fn wake_writers(&mut self, was_full: bool) {
        if was_full && self.room() != 0 {
            self.write_revision = self.write_revision.wrapping_add(1);
        }
    }

    fn append(&mut self, bytes: &[u8], kind: Kind) {
        self.buffers.extend(
            bytes
                .chunks(PAGE)
                .map(|part| Buffer::new(part.to_vec(), kind)),
        );
    }
}

pub(in super::super) struct PipeEnd {
    pub(super) pipe: Rc<RefCell<Pipe>>,
    // A nonblocking FIFO reader opened without a writer suppresses HUP
    // until a writer has connected. dup shares this snapshot, open does not.
    initial_writer_generation: Option<u64>,
    readable: bool,
    writable: bool,
    pub(in super::super) nonblocking: Cell<bool>,
    pub(in super::super) direct: Cell<bool>,
}

impl PipeEnd {
    pub(super) fn pair(flags: u32) -> [Rc<Self>; 2] {
        let pipe = Rc::new(RefCell::new(Pipe::default()));
        [
            Self::open(pipe.clone(), true, false, flags & !O_DIRECT),
            Self::open(pipe, false, true, flags),
        ]
    }

    pub(in super::super) fn open(
        pipe: Rc<RefCell<Pipe>>,
        readable: bool,
        writable: bool,
        flags: u32,
    ) -> Rc<Self> {
        Self::with_writer_generation(pipe, readable, writable, flags, None)
    }

    pub(in super::super) fn with_writer_generation(
        pipe: Rc<RefCell<Pipe>>,
        readable: bool,
        writable: bool,
        flags: u32,
        initial_writer_generation: Option<u64>,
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
            initial_writer_generation,
            readable,
            writable,
            nonblocking: Cell::new(flags & O_NONBLOCK != 0),
            direct: Cell::new(flags & O_DIRECT != 0),
        })
    }

    pub(in super::super) fn peer(pipe: &RefCell<Pipe>, write: bool) -> (usize, u64) {
        let state = pipe.borrow();
        if write {
            (state.readers, state.reader_generation)
        } else {
            (state.writers, state.writer_generation)
        }
    }

    pub(in super::super) fn peer_ready(&self, generation: u64) -> bool {
        let (count, current) = Self::peer(&self.pipe, self.writable);
        count != 0 || generation != current
    }

    pub(in super::super) fn available(&self) -> u32 {
        self.pipe
            .borrow()
            .buffers
            .iter()
            .map(Buffer::len)
            .sum::<usize>() as u32
    }

    pub(in super::super) fn capacity(&self) -> u64 {
        self.pipe.borrow().capacity as u64
    }

    pub(in super::super) fn resize(&self, bytes: u32) -> u64 {
        let Some(size) = bytes.max(PAGE as u32).checked_next_power_of_two() else {
            return errno(22);
        };
        let size = size as usize;
        if size > MAX_PIPE_SIZE {
            return errno(1); // EPERM
        }
        let mut pipe = self.pipe.borrow_mut();
        if size < pipe.buffers.len() * PAGE {
            return errno(16); // EBUSY
        }
        let was_full = pipe.room() == 0;
        pipe.capacity = size;
        pipe.wake_writers(was_full);
        size as u64
    }

    pub(in super::super) fn splice_room(&self) -> Result<usize, i32> {
        let pipe = self.pipe.borrow();
        if pipe.readers == 0 {
            return Err(32);
        }
        match pipe.room() {
            0 => Err(11),
            room => Ok(room),
        }
    }

    // A read, including a readv, stops after the first packet and discards
    // its unread tail. A splice only consumes bytes delivered downstream.
    pub(in super::super) fn read<E>(
        &self,
        count: u64,
        copy: impl FnMut(usize, &[u8]) -> Result<usize, E>,
    ) -> Result<u64, E> {
        self.drain(count, false, copy)
    }

    pub(in super::super) fn splice_read<E>(
        &self,
        count: u64,
        record: bool,
        mut copy: impl FnMut(usize, &[u8]) -> Result<usize, E>,
    ) -> Result<u64, E> {
        // A datagram spanning multiple slots must reach the destination in
        // one operation. Stream destinations can consume each slot directly.
        if record {
            let pipe = self.pipe.borrow();
            if pipe.buffers.len() > 1 && count as usize > pipe.buffers[0].len() {
                let mut bytes = Vec::with_capacity(pipe.capacity.min(count as usize));
                for part in &pipe.buffers {
                    let n = part.len().min(count as usize - bytes.len());
                    bytes.extend_from_slice(&part.data[part.start..part.start + n]);
                    if bytes.len() == count as usize {
                        break;
                    }
                }
                drop(pipe);
                let sent = copy(0, &bytes)?;
                return self.drain(sent as u64, true, |_, data| Ok(data.len()));
            }
        }
        self.drain(count, true, copy)
    }

    fn drain<E>(
        &self,
        count: u64,
        splice: bool,
        mut copy: impl FnMut(usize, &[u8]) -> Result<usize, E>,
    ) -> Result<u64, E> {
        let mut pipe = self.pipe.borrow_mut();
        if count == 0 {
            return Ok(0);
        }
        if pipe.buffers.is_empty() {
            return Ok(if pipe.writers == 0 { 0 } else { errno(11) });
        }
        let mut copied = 0;
        let was_full = pipe.room() == 0;
        while let Some(buffer) = pipe.buffers.front_mut() {
            let len = buffer.len().min(count as usize - copied);
            let n = match copy(copied, &buffer.data[buffer.start..buffer.start + len]) {
                Ok(n) => n,
                Err(error) => {
                    // Earlier buffers may already have freed a slot.
                    pipe.wake_writers(was_full);
                    return Err(error);
                }
            };
            if !splice && n < len {
                break;
            }
            buffer.start += n;
            copied += n;
            let packet = !splice && buffer.kind == Kind::Packet;
            if packet || buffer.len() == 0 {
                pipe.buffers.pop_front();
            }
            if packet || n < len || copied as u64 == count {
                break;
            }
        }
        pipe.wake_writers(was_full);
        Ok(if copied == 0 {
            errno(14)
        } else {
            pipe.notify(inotify::ACCESS);
            copied as u64
        })
    }

    pub(in super::super) fn write<E>(
        &self,
        count: u64,
        read: impl FnOnce(usize) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<u64, E> {
        if count == 0 {
            return Ok(0);
        }
        let mut pipe = self.pipe.borrow_mut();
        if pipe.readers == 0 {
            return Ok(errno(32));
        }
        // Linux tries the leading remainder in the previous stream page,
        // leaving only whole pages to allocate if that succeeds.
        let remainder = count as usize % PAGE;
        let merge = remainder != 0
            && pipe
                .buffers
                .back()
                .is_some_and(|last| last.kind == Kind::Stream && last.end + remainder <= PAGE);
        let prefix = if merge { remainder } else { 0 };
        let n = (count as usize).min(pipe.room() + prefix);
        if n == 0 {
            return Ok(errno(11));
        }
        let Some(bytes) = read(n)? else {
            return Ok(errno(14));
        };
        let kind = if self.direct.get() {
            Kind::Packet
        } else {
            Kind::Stream
        };
        if merge && let Some(last) = pipe.buffers.back_mut() {
            // A tee may still reference this page. Only a later append
            // to the original stream needs to separate the backing storage.
            let data = Rc::make_mut(&mut last.data);
            if data.capacity() < last.end + prefix && data.capacity() > PAGE / 2 {
                data.reserve_exact(PAGE - data.len());
            }
            data.extend_from_slice(&bytes[..prefix]);
            last.end += prefix;
        }
        if prefix == 0 && n <= PAGE {
            pipe.buffers.push_back(Buffer::new(bytes, kind));
        } else {
            pipe.append(&bytes[prefix..], kind);
        }
        pipe.read_revision = pipe.read_revision.wrapping_add(1);
        pipe.notify(inotify::MODIFY);
        Ok(n as u64)
    }

    pub(in super::super) fn splice_write(&self, bytes: &[u8]) -> u64 {
        if bytes.is_empty() {
            return 0;
        }
        let room = match self.splice_room() {
            Ok(room) => room,
            Err(error) => return errno(error),
        };
        let n = bytes.len().min(room);
        let mut pipe = self.pipe.borrow_mut();
        pipe.append(&bytes[..n], Kind::Linked);
        pipe.read_revision = pipe.read_revision.wrapping_add(1);
        pipe.notify(inotify::MODIFY);
        n as u64
    }

    fn transfer(&self, target: &Self, len: usize, operation: PipeTransfer) -> u64 {
        if len == 0 {
            return 0;
        }
        let duplicate = matches!(operation, PipeTransfer::Tee);
        if Rc::ptr_eq(&self.pipe, &target.pipe) {
            return errno(22);
        }
        let mut input = self.pipe.borrow_mut();
        let mut output = target.pipe.borrow_mut();
        if input.buffers.is_empty() && input.writers != 0 {
            return errno(11);
        }
        if output.readers == 0 {
            return errno(32);
        }
        let slots = output.room() / PAGE;
        if slots == 0 {
            return errno(11);
        }
        let was_full = input.room() == 0;
        let mut copied = 0;
        for i in 0..slots.min(input.buffers.len()) {
            let src = &mut input.buffers[if duplicate { i } else { 0 }];
            let n = src.len().min(len - copied);
            if !duplicate && n == src.len() {
                if let Some(page) = input.buffers.pop_front() {
                    output.buffers.push_back(page);
                }
            } else {
                output.buffers.push_back(src.prefix(n));
                if !duplicate {
                    src.start += n;
                }
            }
            copied += n;
            if copied == len {
                break;
            }
        }
        input.wake_writers(was_full);
        if copied != 0 {
            output.read_revision = output.read_revision.wrapping_add(1);
            if duplicate {
                input.notify(inotify::ACCESS);
                output.notify(inotify::MODIFY);
            } else {
                output.notify(inotify::MODIFY);
                input.notify(inotify::ACCESS);
            }
        }
        copied as u64
    }

    pub(in super::super) fn poll(&self) -> u64 {
        const POLLIN: u64 = 0x0001;
        const POLLOUT: u64 = 0x0004;
        const POLLERR: u64 = 0x0008;
        const POLLHUP: u64 = 0x0010;
        const POLLRDNORM: u64 = 0x0040;
        const POLLWRNORM: u64 = 0x0100;
        let pipe = self.pipe.borrow();
        let mut events = 0;
        if self.writable {
            if pipe.room() != 0 {
                events |= POLLOUT | POLLWRNORM;
            }
            if pipe.readers == 0 {
                events |= POLLERR;
            }
        }
        if self.readable {
            if !pipe.buffers.is_empty() {
                events |= POLLIN | POLLRDNORM;
            }
            if pipe.writers == 0 && self.initial_writer_generation != Some(pipe.writer_generation) {
                events |= POLLHUP;
            }
        }
        events
    }

    pub(in super::super) fn poll_revisions(&self) -> [u64; 2] {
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

enum WriteTarget {
    Pipe(Rc<PipeEnd>, RwFlags),
    Redirected(Output),
}

// A sleeping write keeps the original iovec layout, but reads payload
// from guest memory only as the destination becomes writable.
pub(in super::super) struct PendingPipeWrite {
    target: WriteTarget,
    parts: Vec<Iovec>,
    total: u64,
    written: u64,
}

impl PendingPipeWrite {
    pub(in super::super) fn resume(
        self,
        context: &mut SyscallContext<'_, '_>,
    ) -> KernelResult<u64> {
        let parts = Cow::Owned(self.parts);
        match self.target {
            WriteTarget::Pipe(pipe, flags) => {
                context.write_pipe(pipe, parts, self.total, self.written, flags)
            }
            WriteTarget::Redirected(output) => {
                context.write_redirected(output, parts, self.total, self.written)
            }
        }
    }
}

impl SyscallContext<'_, '_> {
    pub(in super::super) fn write_redirected(
        &mut self,
        output: Output,
        parts: Cow<'_, [Iovec]>,
        total: u64,
        mut written: u64,
    ) -> KernelResult<u64> {
        // Up to PIPE_BUF, a writev must reach the host pipe in one
        // piece even when the guest buffers straddle pages or iovecs.
        while written < total {
            let count = (total - written).min(rustix::pipe::PIPE_BUF as u64) as usize;
            let Some(bytes) = self.load_vectors(&parts, written, count)? else {
                return Ok(if written == 0 { errno(14) } else { written });
            };
            let result = self.write_stdio(output, &bytes);
            if result == errno(11) {
                self.pipe_writes.insert(
                    self.threads.tid(),
                    PendingPipeWrite {
                        target: WriteTarget::Redirected(output),
                        parts: parts.into_owned(),
                        total,
                        written,
                    },
                );
                return Ok(result);
            }
            if (result as i64) <= 0 {
                return Ok(if written == 0 { result } else { written });
            }
            written += result;
        }
        Ok(written)
    }

    pub(in super::super) fn write_pipe(
        &mut self,
        pipe: Rc<PipeEnd>,
        parts: Cow<'_, [Iovec]>,
        total: u64,
        mut written: u64,
        flags: RwFlags,
    ) -> KernelResult<u64> {
        let result = pipe.write(total - written, |count| {
            self.load_vectors(&parts, written, count)
        })?;
        let nonblocking = flags.nowait || pipe.nonblocking.get();
        if (result as i64) >= 0 {
            written += result;
            if written == total || nonblocking {
                return Ok(written);
            }
        } else if result != errno(11) || nonblocking {
            // Unless suppressed, EPIPE sends SIGPIPE even after a partial write.
            if result != errno(32) || !flags.no_signal {
                self.pipe_result(result, nonblocking);
            }
            return Ok(if written == 0 { result } else { written });
        }
        self.poll_wait.progressed = (result as i64) > 0;
        self.pipe_writes.insert(
            self.threads.tid(),
            PendingPipeWrite {
                target: WriteTarget::Pipe(pipe, flags),
                parts: parts.into_owned(),
                total,
                written,
            },
        );
        self.waiting = true;
        Ok(errno(11))
    }

    pub(in super::super) fn interrupt_pipe_write(&mut self) -> Option<u64> {
        let progress = self.pipe_writes.remove(&self.threads.tid())?.written;
        (progress != 0).then_some(progress)
    }

    pub(in super::super) fn pipe_result(&mut self, result: u64, nonblocking: bool) -> u64 {
        self.waiting = result == errno(11) && !nonblocking;
        if result == errno(32) {
            self.signal_current_thread(13); // SIGPIPE
        }
        result
    }

    pub(in super::super) fn transfer_pipes(
        &mut self,
        input: &PipeEnd,
        output: &PipeEnd,
        len: u64,
        nonblocking: bool,
        operation: PipeTransfer,
    ) -> u64 {
        self.pipe_result(
            input.transfer(output, len as usize, operation),
            nonblocking || input.nonblocking.get() || output.nonblocking.get(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;

    #[test]
    fn failed_copy_wakes_writers_and_keeps_the_unread_tail() {
        let [reader, writer] = PipeEnd::pair(0);
        let capacity = 2 * PAGE;
        assert_eq!(writer.resize(capacity as u32), capacity as u64);
        let Ok(written) = writer.write::<Infallible>(capacity as u64, |n| Ok(Some(vec![7; n])));
        assert_eq!(written, capacity as u64);
        let revision = writer.pipe.borrow().write_revision;
        let result = reader.read(capacity as u64, |offset, part| {
            if offset == 0 {
                Ok(part.len())
            } else {
                Err("copy failed")
            }
        });
        assert_eq!(result, Err("copy failed"));
        assert_ne!(revision, writer.pipe.borrow().write_revision);
        assert_eq!(writer.splice_room(), Ok(PAGE));
        let Ok(copied) = reader.read::<Infallible>(capacity as u64, |_, part| {
            assert_eq!(part, &[7; PAGE]);
            Ok(part.len())
        });
        assert_eq!(copied, PAGE as u64);
        assert_eq!(reader.available(), 0);
    }

    #[test]
    fn duplicate_pages_are_shared_until_an_append() -> anyhow::Result<()> {
        let [source, write] = PipeEnd::pair(0);
        let [copy, destination] = PipeEnd::pair(0);
        assert_eq!(
            write.write::<Infallible>(3, |_| Ok(Some(b"abc".to_vec())))?,
            3
        );
        assert_eq!(source.transfer(&destination, 2, PipeTransfer::Tee), 2);
        let shared = || {
            Rc::ptr_eq(
                &source.pipe.borrow().buffers[0].data,
                &copy.pipe.borrow().buffers[0].data,
            )
        };
        assert!(shared());
        assert_eq!(write.write::<Infallible>(1, |_| Ok(Some(vec![b'd'])))?, 1);
        assert!(!shared());
        assert_eq!(source.available(), 4);
        assert_eq!(copy.available(), 2);
        assert_eq!(
            copy.read::<Infallible>(8, |_, data| {
                assert_eq!(data, b"ab");
                Ok(data.len())
            })?,
            2
        );
        assert!(copy.pipe.borrow().buffers.is_empty());
        assert_eq!(source.transfer(&destination, 4, PipeTransfer::Splice), 4);
        assert!(source.pipe.borrow().buffers.is_empty());
        assert_eq!(
            copy.read::<Infallible>(8, |_, data| {
                assert_eq!(data, b"abcd");
                Ok(data.len())
            })?,
            4
        );
        Ok(())
    }
}
