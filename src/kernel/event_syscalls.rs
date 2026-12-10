use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};

use crate::image::FileData;

use super::generated::numbers::{SYS_EPOLL_CREATE1, SYS_EPOLL_CTL, SYS_EPOLL_PWAIT2, SYS_EVENTFD2};
use super::{
    Descriptor, FILE_TABLE_SIZE, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_READ, FMODE_STREAM,
    FMODE_WRITE, O_CLOEXEC, O_NONBLOCK, PipeEnd, Socket, SyscallContext, entry, io, read_u32,
    read_u64, socket_syscalls::errno, write_u32, write_u64,
};

const EVENTFD_MAX: u64 = u64::MAX - 1;
const EFD_SEMAPHORE: u32 = 1;
const EPOLL_READ: u32 = 1;
const EPOLL_WRITE: u32 = 4;
const EPOLL_ALWAYS: u32 = 0x18; // EPOLLERR and EPOLLHUP
const EPOLL_ONESHOT: u32 = 1 << 30;
const EPOLL_OPTIONS: u32 = 0xf000_0000;
// The AArch64 epoll_event aligns its 64-bit data field to an 8-byte boundary.
const EPOLL_EVENT_SIZE: usize = 16;

pub(super) struct EventFd {
    count: Cell<u64>,
    nonblocking: Cell<bool>,
    semaphore: bool,
}

impl EventFd {
    fn poll(&self) -> u32 {
        let count = self.count.get();
        u32::from(count != 0) * EPOLL_READ | u32::from(count < EVENTFD_MAX) * EPOLL_WRITE
    }
}

#[derive(Clone)]
pub(super) enum EventFile<'image> {
    Counter(Rc<EventFd>),
    Poll(Rc<Epoll<'image>>),
}

impl EventFile<'_> {
    pub(super) fn nonblocking(&self) -> Option<&Cell<bool>> {
        match self {
            Self::Counter(counter) => Some(&counter.nonblocking),
            Self::Poll(_) => None,
        }
    }

    pub(super) fn poll(&self) -> u32 {
        match self {
            Self::Counter(counter) => counter.poll(),
            Self::Poll(epoll) => u32::from(epoll.has_ready()) * EPOLL_READ,
        }
    }
}

enum WatchTarget<'image> {
    Pipe(Weak<PipeEnd>),
    Socket(Weak<Socket<'image>>),
    Counter(Weak<EventFd>),
}

impl WatchTarget<'_> {
    fn same_file(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Pipe(a), Self::Pipe(b)) => a.ptr_eq(b),
            (Self::Socket(a), Self::Socket(b)) => a.ptr_eq(b),
            (Self::Counter(a), Self::Counter(b)) => a.ptr_eq(b),
            _ => false,
        }
    }

    fn is_open(&self) -> bool {
        match self {
            Self::Pipe(pipe) => pipe.strong_count() != 0,
            Self::Socket(socket) => socket.strong_count() != 0,
            Self::Counter(counter) => counter.strong_count() != 0,
        }
    }

    fn poll(&self) -> u32 {
        match self {
            Self::Pipe(pipe) => pipe.upgrade().map_or(0, |pipe| pipe.poll() as u32),
            Self::Socket(socket) => socket
                .upgrade()
                .map_or(0, |socket| socket.poll_events() as u32),
            Self::Counter(counter) => counter.upgrade().map_or(0, |counter| counter.poll()),
        }
    }
}

struct Watch<'image> {
    fd: u32,
    target: WatchTarget<'image>,
    events: u32,
    data: u64,
    enabled: bool,
}

impl Watch<'_> {
    fn ready(&self) -> u32 {
        if self.enabled {
            self.target.poll() & (self.events | EPOLL_ALWAYS) & !EPOLL_OPTIONS
        } else {
            0
        }
    }
}

#[derive(Default)]
pub(super) struct Epoll<'image> {
    watches: RefCell<VecDeque<Watch<'image>>>,
}

impl Epoll<'_> {
    fn has_ready(&self) -> bool {
        self.watches.borrow().iter().any(|watch| watch.ready() != 0)
    }

    fn scan(
        &self,
        max_events: usize,
        mut write_event: impl FnMut(usize, &[u8]) -> anyhow::Result<bool>,
    ) -> anyhow::Result<u64> {
        let mut watches = self.watches.borrow_mut();
        let mut written = 0;
        for _ in 0..watches.len() {
            let Some(mut watch) = watches.pop_front() else {
                break;
            };
            if !watch.target.is_open() {
                continue;
            }
            let ready = watch.ready();
            if ready != 0 {
                let mut event = [0; EPOLL_EVENT_SIZE];
                event[..4].copy_from_slice(&ready.to_le_bytes());
                event[8..].copy_from_slice(&watch.data.to_le_bytes());
                if !write_event(written, &event)? {
                    watches.push_front(watch);
                    return Ok(if written == 0 {
                        errno(14)
                    } else {
                        written as u64
                    });
                }
                watch.enabled = watch.events & EPOLL_ONESHOT == 0;
                written += 1;
            }
            watches.push_back(watch);
            if written == max_events {
                break;
            }
        }
        Ok(written as u64)
    }
}

impl<'image> SyscallContext<'_, 'image> {
    pub(super) fn event_syscall(
        &mut self,
        memory: &mut [u8],
        call: u64,
        regs: u64,
    ) -> anyhow::Result<u64> {
        let first = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        match call {
            SYS_EVENTFD2 => {
                let flags = read_u32(memory, regs + 8)? as u32;
                if flags & !(EFD_SEMAPHORE | O_NONBLOCK | O_CLOEXEC as u32) != 0 {
                    return Ok(errno(22));
                }
                let counter = EventFd {
                    count: Cell::new(u64::from(first)),
                    nonblocking: Cell::new(flags & O_NONBLOCK != 0),
                    semaphore: flags & EFD_SEMAPHORE != 0,
                };
                self.install_event_file(memory, flags, EventFile::Counter(Rc::new(counter)))
            }
            SYS_EPOLL_CREATE1 => {
                if first & !(O_CLOEXEC as u32) != 0 {
                    return Ok(errno(22));
                }
                self.install_event_file(memory, first, EventFile::Poll(Rc::new(Epoll::default())))
            }
            _ => {
                let Some(file) = self.descriptor_file(first) else {
                    return Ok(errno(9));
                };
                let Some(EventFile::Poll(epoll)) = self.event_files.get(&file).cloned() else {
                    return Ok(errno(22));
                };
                if call == SYS_EPOLL_CTL {
                    self.epoll_control(memory, regs, file, &epoll)
                } else {
                    self.epoll_wait(memory, regs, call == SYS_EPOLL_PWAIT2, &epoll)
                }
            }
        }
    }

    fn install_event_file(
        &mut self,
        memory: &mut [u8],
        flags: u32,
        event: EventFile<'image>,
    ) -> anyhow::Result<u64> {
        let Some(fd) = (0..FILE_TABLE_SIZE).find(|fd| !self.files.contains_key(fd)) else {
            return Ok(errno(24));
        };
        let file = self.task.open(memory, FileData::Bytes(b""))?;
        let mode = FMODE_STREAM | FMODE_READ | FMODE_CAN_READ | FMODE_WRITE | FMODE_CAN_WRITE;
        write_u32(memory, file + io::FILE_FIELD_1 as u64, mode)?;
        write_u32(
            memory,
            file + io::FILE_FIELD_6 as u64,
            2 | (flags & O_NONBLOCK),
        )?;
        write_u64(
            memory,
            file + io::FILE_FIELD_2 as u64,
            self.stream_operations,
        )?;
        self.files.insert(
            fd,
            Descriptor {
                file: Some(file),
                close_on_exec: flags & O_CLOEXEC as u32 != 0,
            },
        );
        self.event_files.insert(file, event);
        Ok(u64::from(fd))
    }

    pub(super) fn read_event_file(
        &mut self,
        file: &EventFile<'image>,
        address: u64,
        count: u64,
    ) -> anyhow::Result<u64> {
        let EventFile::Counter(counter) = file else {
            return Ok(errno(22));
        };
        if count < 8 {
            return Ok(errno(22));
        }
        let value = counter.count.get();
        if value == 0 {
            self.waiting = !counter.nonblocking.get();
            return Ok(errno(11));
        }
        let taken = if counter.semaphore { 1 } else { value };
        counter.count.set(value - taken);
        Ok(if self.store_user(address, &taken.to_le_bytes())? == 0 {
            8
        } else {
            errno(14)
        })
    }

    pub(super) fn write_event_file(
        &mut self,
        file: &EventFile<'image>,
        address: u64,
        count: u64,
    ) -> anyhow::Result<u64> {
        let EventFile::Counter(counter) = file else {
            return Ok(errno(22));
        };
        if count != 8 {
            return Ok(errno(22));
        }
        let Some(bytes) = self.cpu.user_read(&self.task.user, address, 8)? else {
            return Ok(errno(14));
        };
        let value = read_u64(&bytes, 0)?;
        if value == u64::MAX {
            return Ok(errno(22));
        }
        let Some(next) = counter
            .count
            .get()
            .checked_add(value)
            .filter(|&sum| sum <= EVENTFD_MAX)
        else {
            self.waiting = !counter.nonblocking.get();
            return Ok(errno(11));
        };
        counter.count.set(next);
        Ok(8)
    }

    fn epoll_control(
        &mut self,
        memory: &[u8],
        regs: u64,
        epoll_file: u64,
        epoll: &Epoll<'image>,
    ) -> anyhow::Result<u64> {
        let op = read_u32(memory, regs + 8)?;
        if !matches!(op, 1..=3) {
            return Ok(errno(22));
        }
        let fd = read_u32(memory, regs + 16)? as u32;
        let Some(file) = self.descriptor_file(fd) else {
            return Ok(errno(9));
        };
        if file == epoll_file {
            return Ok(errno(22));
        }
        let target = if let Some(pipe) = self.pipes.get(&file) {
            WatchTarget::Pipe(Rc::downgrade(pipe))
        } else if let Some(socket) = self.sockets.get(&file) {
            WatchTarget::Socket(Rc::downgrade(socket))
        } else if let Some(EventFile::Counter(counter)) = self.event_files.get(&file) {
            WatchTarget::Counter(Rc::downgrade(counter))
        } else {
            return Ok(errno(1)); // EPERM
        };
        let mut watches = epoll.watches.borrow_mut();
        watches.retain(|watch| watch.target.is_open());
        let existing = watches
            .iter()
            .position(|watch| watch.fd == fd && watch.target.same_file(&target));
        if op == 2 {
            return Ok(if let Some(index) = existing {
                watches.remove(index);
                0
            } else {
                errno(2)
            });
        }
        let address = read_u64(memory, regs + 24)?;
        let Some(event) = self
            .cpu
            .user_read(&self.task.user, address, EPOLL_EVENT_SIZE)?
        else {
            return Ok(errno(14));
        };
        let events = read_u32(&event, 0)? as u32;
        if events & (EPOLL_OPTIONS ^ EPOLL_ONESHOT) != 0 {
            return Ok(errno(95)); // EOPNOTSUPP
        }
        let watch = Watch {
            fd,
            target,
            events,
            data: read_u64(&event, 8)?,
            enabled: true,
        };
        match (op, existing) {
            (1, Some(_)) => return Ok(errno(17)),
            (1, None) if watches.len() >= FILE_TABLE_SIZE as usize => return Ok(errno(28)),
            (1, None) => watches.push_back(watch),
            (3, Some(index)) => watches[index] = watch,
            _ => return Ok(errno(2)),
        }
        Ok(0)
    }

    fn epoll_wait(
        &mut self,
        memory: &[u8],
        regs: u64,
        timespec: bool,
        epoll: &Epoll<'image>,
    ) -> anyhow::Result<u64> {
        let address = read_u64(memory, regs + 8)?;
        let max_events = read_u32(memory, regs + 16)? as i32;
        if !(1..=i32::MAX / EPOLL_EVENT_SIZE as i32).contains(&max_events) {
            return Ok(errno(22));
        }
        let mask = read_u64(memory, regs + 32)?;
        if mask != 0 {
            if read_u64(memory, regs + 40)? != 8 {
                return Ok(errno(22));
            }
            if self.cpu.user_read(&self.task.user, mask, 8)?.is_none() {
                return Ok(errno(14));
            }
        }
        if self.poll_wait.deadline.is_none() {
            let timeout = if timespec {
                let pointer = read_u64(memory, regs + 24)?;
                if pointer == 0 {
                    None
                } else {
                    let Some(bytes) = self.cpu.user_read(&self.task.user, pointer, 16)? else {
                        return Ok(errno(14));
                    };
                    let seconds = read_u64(&bytes, 0)? as i64;
                    let nanos = read_u64(&bytes, 8)?;
                    if seconds < 0 || nanos >= 1_000_000_000 {
                        return Ok(errno(22));
                    }
                    Some(
                        Duration::new(seconds as u64, nanos as u32)
                            .min(Duration::from_nanos(i64::MAX as u64)),
                    )
                }
            } else {
                let millis = read_u32(memory, regs + 24)? as i32;
                (millis >= 0).then(|| Duration::from_millis(millis as u64))
            };
            self.poll_wait.deadline =
                timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        }
        let result = epoll.scan(max_events as usize, |index, event| {
            let Some(start) = address.checked_add((index * EPOLL_EVENT_SIZE) as u64) else {
                return Ok(false);
            };
            Ok(self.store_user(start, event)? == 0)
        })?;
        self.waiting = result == 0
            && self
                .poll_wait
                .deadline
                .is_none_or(|deadline| Instant::now() < deadline);
        Ok(result)
    }
}
