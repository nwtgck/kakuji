use super::Iovec;
use super::tmpfs_syscalls::ReadPathError;
use crate::kernel::FileSlotError;
use crate::kernel::{KernelError, KernelResult};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};

use rustix::event::PollFlags;

#[path = "nested_epoll.rs"]
mod nesting;
pub(in super::super) use nesting::EpollSet;

use super::super::tun::Tun;
use super::async_io::StreamWatch;
use super::generated::numbers::{SYS_INOTIFY_INIT1, SYS_INOTIFY_RM_WATCH};
use super::pidfd::PidFd;
use super::{PollWait, timerfd::TimerFd};
use crate::guest::io::stdin_poll_flags;
use crate::image::FileData;
use crate::kernel::credentials::READ;
use crate::kernel::initramfs::{FileMetadata, GuestPath};
use crate::kernel::inotify::{self, Inotify};
use crate::kernel::job_control::{
    PendingSignals, SIGKILL, SIGSTOP, SignalNotifications, SignalOrigin, signal_bit,
};
use crate::kernel::pty::Endpoint;

use super::generated::numbers::{
    SYS_EPOLL_CREATE1, SYS_EPOLL_CTL, SYS_EPOLL_PWAIT2, SYS_EVENTFD2, SYS_SIGNALFD4,
};
use super::{
    Descriptor, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_READ, FMODE_STREAM, FMODE_WRITE, O_CLOEXEC,
    O_NONBLOCK, Stream, SyscallContext, entry, io, read_u32, read_u64, socket_syscalls::errno,
    write_u16, write_u32, write_u64,
};

// Linux shares one anonymous inode across these event descriptors. Its stat
// mode contains the owner's permission bits and no file type bits.
const MAX_EPOLL_WATCHES: usize = 1024;
const ANONYMOUS_INODE: u64 = 1 << 62;
const EVENTFD_MAX: u64 = u64::MAX - 1;
const EFD_SEMAPHORE: u32 = 1;
const EPOLL_READ: u32 = 1;
const EPOLL_INPUT: u32 = EPOLL_READ | 0x40; // EPOLLIN | EPOLLRDNORM
const EPOLL_EXCLUSIVE: u32 = 1 << 28;
const EPOLL_WRITE: u32 = 4;
const EPOLL_WRNORM: u32 = 0x100;
const EPOLL_ALWAYS: u32 = 0x18; // EPOLLERR and EPOLLHUP
const EPOLL_ONESHOT: u32 = 1 << 30;
const EPOLL_EDGE: u32 = 1 << 31;
const EPOLL_OPTIONS: u32 = 0xf000_0000;
// The AArch64 epoll_event aligns its 64-bit data field to an 8-byte boundary.
const EPOLL_EVENT_SIZE: usize = 16;
const SIGNALFD_INFO_SIZE: usize = 128;

pub(super) struct EventFd {
    count: Cell<u64>,
    read_revision: Cell<u64>,
    write_revision: Cell<u64>,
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
    Timer(Rc<TimerFd>),
    Counter(Rc<EventFd>),
    Inotify(Rc<Inotify>),
    Poll(Rc<Epoll<'image>>),
    Signals(Rc<SignalFd>),
    Process(Rc<PidFd>),
    Tun(Rc<Tun>),
    Pty(Rc<Endpoint>),
}

pub(super) struct SignalFd {
    mask: Cell<u64>,
    nonblocking: Cell<bool>,
}

impl SignalFd {
    fn poll(&self, pending: PendingSignals<'_>) -> u32 {
        u32::from(pending.has(self.mask.get())) * EPOLL_READ
    }
}

impl EventFile<'_> {
    pub(super) fn proc_link(&self) -> Vec<u8> {
        let name: &[u8] = match self {
            Self::Tun(_) => b"/dev/net/tun",
            Self::Pty(end) => return end.path(),
            Self::Timer(_) => b"anon_inode:[timerfd]",
            Self::Counter(_) => b"anon_inode:[eventfd]",
            Self::Inotify(_) => b"anon_inode:inotify",
            Self::Poll(_) => b"anon_inode:[eventpoll]",
            Self::Signals(_) => b"anon_inode:[signalfd]",
            Self::Process(_) => b"anon_inode:[pidfd]",
        };
        name.to_vec()
    }

    pub(super) fn nonblocking(&self) -> Option<&Cell<bool>> {
        match self {
            Self::Timer(timer) => Some(&timer.nonblocking),
            Self::Counter(counter) => Some(&counter.nonblocking),
            Self::Inotify(instance) => Some(&instance.nonblocking),
            Self::Poll(_) => None,
            Self::Signals(signals) => Some(&signals.nonblocking),
            Self::Process(fd) => Some(&fd.nonblocking),
            Self::Tun(tun) => Some(&tun.nonblocking),
            Self::Pty(end) => Some(&end.nonblocking),
        }
    }

    pub(super) fn input_interest(&self, wait: &mut PollWait) -> PollFlags {
        match self {
            Self::Timer(timer) => {
                wait.watch_timer(timer.deadline());
                PollFlags::empty()
            }
            Self::Poll(epoll) => epoll.input_interest(wait),
            _ => PollFlags::empty(),
        }
    }

    pub(super) fn poll(&self, pending: PendingSignals<'_>, input_ready: u32) -> u32 {
        match self {
            Self::Timer(timer) => u32::from(timer.ready()) * EPOLL_READ,
            Self::Counter(counter) => counter.poll(),
            Self::Inotify(instance) => u32::from(instance.bytes() > 0) * EPOLL_READ,
            Self::Poll(epoll) => {
                u32::from(epoll.has_ready(pending, input_ready, &mut Samples::new())) * EPOLL_INPUT
            }
            Self::Signals(signals) => signals.poll(pending),
            Self::Process(fd) => fd.poll(),
            Self::Tun(tun) => tun.poll().0,
            Self::Pty(end) => end.poll(),
        }
    }
}

enum WatchTarget<'image> {
    Stream(StreamWatch<'image>),
    Timer(Weak<TimerFd>),
    Poll(Weak<Epoll<'image>>),
    Counter(Weak<EventFd>),
    Inotify(Weak<Inotify>),
    Signals(Weak<SignalFd>, SignalNotifications),
    Stdio(Weak<Stream>),
    Process(Weak<PidFd>),
    Tun(Weak<Tun>),
    Pty(Weak<Endpoint>),
}

impl WatchTarget<'_> {
    fn same_file(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Stream(a), Self::Stream(b)) => a.same_file(b),
            (Self::Timer(a), Self::Timer(b)) => a.ptr_eq(b),
            (Self::Poll(a), Self::Poll(b)) => a.ptr_eq(b),
            (Self::Counter(a), Self::Counter(b)) => a.ptr_eq(b),
            (Self::Inotify(a), Self::Inotify(b)) => a.ptr_eq(b),
            (Self::Signals(a, _), Self::Signals(b, _)) => a.ptr_eq(b),
            (Self::Stdio(a), Self::Stdio(b)) => a.ptr_eq(b),
            (Self::Process(a), Self::Process(b)) => a.ptr_eq(b),
            (Self::Tun(a), Self::Tun(b)) => a.ptr_eq(b),
            (Self::Pty(a), Self::Pty(b)) => a.ptr_eq(b),
            _ => false,
        }
    }

    fn is_open(&self) -> bool {
        match self {
            Self::Stream(stream) => stream.is_open(),
            Self::Timer(timer) => timer.strong_count() != 0,
            Self::Poll(epoll) => epoll.strong_count() != 0,
            Self::Counter(counter) => counter.strong_count() != 0,
            Self::Inotify(instance) => instance.strong_count() != 0,
            Self::Signals(signals, _) => signals.strong_count() != 0,
            Self::Stdio(stream) => stream.strong_count() != 0,
            Self::Process(fd) => fd.strong_count() != 0,
            Self::Tun(tun) => tun.strong_count() != 0,
            Self::Pty(end) => end.strong_count() != 0,
        }
    }

    fn poll(
        &self,
        pending: PendingSignals<'_>,
        edge: bool,
        input_ready: u32,
        samples: &mut Samples,
    ) -> (u32, [u64; 2]) {
        match self {
            Self::Poll(epoll) => {
                let id = epoll.as_ptr().cast();
                if let Some(sample) = samples.get(&id) {
                    return *sample;
                }
                let Some(epoll) = epoll.upgrade() else {
                    return (0, [0; 2]);
                };
                let ready = epoll.has_ready(pending, input_ready, samples);
                let sample = (u32::from(ready) * EPOLL_INPUT, [epoll.revision.get(), 0]);
                samples.insert(id, sample);
                sample
            }
            Self::Stream(stream) => stream.poll(edge),
            Self::Inotify(instance) => instance.upgrade().map_or((0, [0; 2]), |instance| {
                (
                    u32::from(instance.bytes() > 0) * EPOLL_READ,
                    [instance.revision(), 0],
                )
            }),
            Self::Timer(timer) => timer.upgrade().map_or((0, [0; 2]), |timer| {
                (u32::from(timer.ready()) * EPOLL_READ, [timer.revision(), 0])
            }),
            Self::Counter(counter) => counter.upgrade().map_or((0, [0; 2]), |counter| {
                (
                    counter.poll(),
                    [counter.read_revision.get(), counter.write_revision.get()],
                )
            }),
            Self::Signals(signals, notifications) => {
                signals.upgrade().map_or((0, [0; 2]), |signals| {
                    (signals.poll(pending), [notifications.revision(), 0])
                })
            }
            Self::Tun(tun) => tun.upgrade().map_or((0, [0; 2]), |tun| tun.poll()),
            Self::Pty(end) => end
                .upgrade()
                .map_or((0, [0; 2]), |end| (end.poll(), end.revisions())),
            Self::Process(fd) => (fd.upgrade().map_or(0, |fd| fd.poll()), [0; 2]),
            Self::Stdio(stream) => {
                let ready = match stream.upgrade().as_deref() {
                    Some(Stream::Input) => input_ready,
                    Some(Stream::Terminal) => input_ready | EPOLL_WRITE | EPOLL_WRNORM,
                    Some(_) => EPOLL_WRITE | EPOLL_WRNORM,
                    None => 0,
                };
                (ready, [0; 2])
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct EdgeState {
    events: u32,
    pending: u32,
    revisions: [u64; 2],
}

struct Watch<'image> {
    fd: u32,
    target: WatchTarget<'image>,
    events: u32,
    data: u64,
    enabled: bool,
    edges: Cell<EdgeState>,
}

impl Watch<'_> {
    fn ready(
        &self,
        pending: PendingSignals<'_>,
        input_ready: u32,
        owner: &Epoll<'_>,
        samples: &mut Samples,
    ) -> u32 {
        if !self.enabled {
            return 0;
        }
        let edge = self.events & EPOLL_EDGE != 0;
        let (events, revisions) = self.target.poll(pending, edge, input_ready, samples);
        let ready = events & (self.events | EPOLL_ALWAYS) & !EPOLL_OPTIONS;
        let previous = self.edges.get();
        if matches!(self.target, WatchTarget::Signals(..)) {
            // epoll has one ready list even when several threads share it.
            // A waiter without a matching signal can remove the notification
            // without consuming the recipient's private pending signal.
            if previous.events == 0 && previous.pending == 0 && previous.revisions == revisions {
                return 0;
            }
            if !edge {
                self.edges.set(EdgeState {
                    events: ready,
                    pending: 0,
                    revisions,
                });
            }
        }
        if !edge && !owner.watched.get() {
            return ready;
        }
        let mut raised = ready & !previous.events;
        // A new readiness notification can arrive while a buffer is still
        // readable or writable, without a sampled transition to zero.
        // A consumed socket error can recur without an intervening poll.
        for (index, mask) in [0x2043 | 0x0008, 0x0104].into_iter().enumerate() {
            if revisions[index] != previous.revisions[index] {
                raised |= ready & mask;
            }
        }
        // Propagate fresh input to an edge-triggered parent even if a
        // level-triggered inner descriptor remained readable throughout.
        if raised != 0 {
            owner.revision.set(owner.revision.get().wrapping_add(1));
        }
        let pending = if edge {
            (previous.pending | raised) & ready
        } else {
            ready
        };
        self.edges.set(EdgeState {
            events: ready,
            pending,
            revisions,
        });
        pending
    }
}

// One readiness sample per nested epoll during a single poll/scan. Weak
// references in the watches keep allocation identities distinct until then.
type Samples = BTreeMap<*const (), (u32, [u64; 2])>;

#[derive(Default)]
pub(super) struct Epoll<'image> {
    watched: Cell<bool>,
    revision: Cell<u64>,
    watches: RefCell<VecDeque<Watch<'image>>>,
}

impl Epoll<'_> {
    fn input_interest(&self, wait: &mut PollWait) -> PollFlags {
        self.collect_interest(wait, &mut BTreeSet::new())
    }

    fn collect_interest(&self, wait: &mut PollWait, seen: &mut BTreeSet<*const ()>) -> PollFlags {
        let mut interest = PollFlags::empty();
        for watch in self.watches.borrow().iter().filter(|watch| watch.enabled) {
            if let WatchTarget::Poll(child) = &watch.target
                && watch.events & EPOLL_INPUT != 0
                && seen.insert(child.as_ptr().cast())
                && let Some(inner) = child.upgrade()
            {
                interest |= inner.collect_interest(wait, seen);
            }
            if let WatchTarget::Stream(StreamWatch::Socket(socket)) = &watch.target
                && let Some(socket) = socket.upgrade()
            {
                wait.watch_socket(&socket, u64::from(watch.events));
            }
            if let WatchTarget::Timer(timer) = &watch.target
                && watch.events & EPOLL_READ != 0
                && let Some(timer) = timer.upgrade()
            {
                wait.watch_timer(timer.deadline());
            }
            if let WatchTarget::Stdio(stream) = &watch.target
                && matches!(
                    stream.upgrade().as_deref(),
                    Some(Stream::Input | Stream::Terminal)
                )
            {
                interest |= PollFlags::HUP | stdin_poll_flags(u64::from(watch.events));
            }
        }
        interest
    }

    fn has_ready(
        &self,
        pending: PendingSignals<'_>,
        input_ready: u32,
        samples: &mut Samples,
    ) -> bool {
        // Observing a nested epoll never drains its ready list or disables
        // one-shot entries. Sample all sources to pick up new edge revisions.
        let mut ready = false;
        for watch in self.watches.borrow().iter() {
            ready |= watch.ready(pending, input_ready, self, samples) != 0;
            if ready && !self.watched.get() {
                break;
            }
        }
        ready
    }

    fn scan<E>(
        &self,
        pending: PendingSignals<'_>,
        input_ready: u32,
        max_events: usize,
        mut write_event: impl FnMut(usize, &[u8]) -> Result<bool, E>,
    ) -> Result<u64, E> {
        let mut samples = Samples::new();
        let mut watches = self.watches.borrow_mut();
        let mut written = 0;
        for _ in 0..watches.len() {
            // Keep this watch at the front until its event was delivered.
            // Both a guest EFAULT and a failed copier must leave it armed.
            let Some(watch) = watches.front_mut() else {
                break;
            };
            if !watch.target.is_open() {
                watches.pop_front();
                continue;
            }
            let ready = watch.ready(pending, input_ready, self, &mut samples);
            if ready != 0 {
                let mut event = [0; EPOLL_EVENT_SIZE];
                event[..4].copy_from_slice(&ready.to_le_bytes());
                event[8..].copy_from_slice(&watch.data.to_le_bytes());
                if !write_event(written, &event)? {
                    return Ok(if written == 0 {
                        errno(14)
                    } else {
                        written as u64
                    });
                }
                watch.enabled = watch.events & EPOLL_ONESHOT == 0;
                watch.edges.set(EdgeState {
                    pending: 0,
                    ..watch.edges.get()
                });
                written += 1;
            }
            watches.rotate_left(1);
            if written == max_events {
                break;
            }
        }
        Ok(written as u64)
    }
}

#[test]
fn epoll_keeps_an_undelivered_one_shot_event_on_copy_failure() {
    use std::convert::Infallible;
    let jobs = crate::kernel::job_control::JobControl::default();
    let pending = jobs.signals(1, 1);
    let counter = Rc::new(EventFd {
        count: Cell::new(1),
        read_revision: Cell::default(),
        write_revision: Cell::default(),
        nonblocking: Cell::new(false),
        semaphore: false,
    });
    let epoll = Epoll::default();
    for fd in 1..=2 {
        epoll.watches.borrow_mut().push_back(Watch {
            fd,
            target: WatchTarget::Counter(Rc::downgrade(&counter)),
            events: EPOLL_READ | EPOLL_EDGE | EPOLL_ONESHOT,
            data: fd.into(),
            enabled: true,
            edges: Cell::default(),
        });
    }
    let result = epoll.scan(pending, 0, 2, |index, _| {
        if index == 0 {
            Ok(true)
        } else {
            Err(std::io::ErrorKind::BrokenPipe)
        }
    });
    assert_eq!(result, Err(std::io::ErrorKind::BrokenPipe));
    // A bad guest pointer also leaves the same event pending.
    assert_eq!(
        epoll.scan::<Infallible>(pending, 0, 2, |_, _| Ok(false)),
        Ok(errno(14))
    );
    let retry = epoll.scan::<Infallible>(pending, 0, 2, |_, event| {
        assert_eq!(event[8..], 2u64.to_le_bytes());
        Ok(true)
    });
    assert_eq!(retry, Ok(1));
    assert_eq!(
        epoll.scan::<Infallible>(pending, 0, 2, |_, _| unreachable!()),
        Ok(0)
    );
}

impl<'image> SyscallContext<'_, 'image> {
    pub(super) fn inotify_call(
        &mut self,
        memory: &mut [u8],
        call: u64,
        regs: u64,
    ) -> KernelResult<u64> {
        let first = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        if call == SYS_INOTIFY_INIT1 {
            if first & !(O_NONBLOCK | O_CLOEXEC as u32) != 0 {
                return Ok(errno(22));
            }
            let instance = self
                .task
                .rootfs
                .temporary
                .borrow()
                .notifications()
                .create(first & O_NONBLOCK != 0);
            return match instance {
                Ok(instance) => {
                    self.install_event_file(memory, first, EventFile::Inotify(instance))
                }
                Err(error) => Ok(errno(error)),
            };
        }

        let Some(file) = self.descriptor_file(first) else {
            return Ok(errno(9));
        };
        let Some(EventFile::Inotify(instance)) = self.event_files.get(&file).cloned() else {
            return Ok(errno(22));
        };
        if call == SYS_INOTIFY_RM_WATCH {
            let wd = read_u32(memory, regs + 8)? as u32;
            return Ok(instance.remove(wd).map_or_else(errno, |()| 0));
        }
        let mask = read_u32(memory, regs + 16)? as u32;
        if let Err(error) = Inotify::validate(mask) {
            return Ok(errno(error));
        }
        let name = match self.load_at_path(super::AT_FDCWD, read_u64(memory, regs + 8)?) {
            Ok(name) => name,
            Err(ReadPathError::Guest(error)) => return Ok(errno(error)),
            Err(ReadPathError::InvalidState(error)) => return Err(KernelError::Diagnostic(error)),
            Err(ReadPathError::Cpu(error)) => return Err(error),
        };
        let identity = self.task.credentials.file_identity(false);
        let metadata = match self.task.rootfs.resolve_at(
            &name.name,
            mask & inotify::DONT_FOLLOW == 0,
            identity,
            name.start,
        ) {
            Ok(GuestPath::Temporary(path)) => {
                let Some(node) = path.node else {
                    return Ok(errno(2));
                };
                node.metadata()
            }
            Ok(GuestPath::Image(image)) => image.metadata(),
            Err(error) => return Ok(errno(error)),
        };
        if mask & inotify::ONLYDIR != 0 && metadata.mode & super::S_IFMT != super::S_IFDIR {
            return Ok(errno(20));
        }
        if !identity.permits(metadata.mode, metadata.owner, READ) {
            return Ok(errno(13));
        }
        Ok(instance
            .add(metadata.inode, mask)
            .map_or_else(errno, u64::from))
    }

    pub(super) fn event_syscall(
        &mut self,
        memory: &mut [u8],
        call: u64,
        regs: u64,
    ) -> KernelResult<u64> {
        let first = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        match call {
            SYS_SIGNALFD4 => self.signal_fd(memory, regs, first),
            SYS_EVENTFD2 => {
                let flags = read_u32(memory, regs + 8)? as u32;
                if flags & !(EFD_SEMAPHORE | O_NONBLOCK | O_CLOEXEC as u32) != 0 {
                    return Ok(errno(22));
                }
                let counter = EventFd {
                    count: Cell::new(u64::from(first)),
                    read_revision: Cell::default(),
                    write_revision: Cell::default(),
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

    fn signal_fd(&mut self, memory: &mut [u8], regs: u64, fd: u32) -> KernelResult<u64> {
        let address = read_u64(memory, regs + 8)?;
        let size = read_u64(memory, regs + 16)?;
        let flags = read_u32(memory, regs + 24)? as u32;
        if size != 8 || flags & !(O_CLOEXEC as u32 | O_NONBLOCK) != 0 {
            return Ok(errno(22));
        }
        let Some(bytes) = self.cpu.user_read(&self.task.user, address, 8)? else {
            return Ok(errno(14));
        };
        let mask = read_u64(&bytes, 0)? & !(signal_bit(SIGKILL) | signal_bit(SIGSTOP));
        if fd == u32::MAX {
            let signals = SignalFd {
                mask: Cell::new(mask),
                nonblocking: Cell::new(flags & O_NONBLOCK != 0),
            };
            return self.install_event_file(memory, flags, EventFile::Signals(Rc::new(signals)));
        }
        let Some(file) = self.descriptor_file(fd) else {
            return Ok(errno(9));
        };
        let Some(EventFile::Signals(signals)) = self.event_files.get(&file) else {
            return Ok(errno(22));
        };
        signals.mask.set(mask);
        self.task
            .rootfs
            .jobs
            .borrow()
            .signals(self.task.pid, self.threads.tid())
            .notifications()
            .wake();
        Ok(u64::from(fd))
    }

    pub(super) fn install_event_file(
        &mut self,
        memory: &mut [u8],
        flags: u32,
        event: EventFile<'image>,
    ) -> KernelResult<u64> {
        let Some(fd) = self.free_fd(memory)? else {
            return Ok(errno(24));
        };
        let (file, handle) = match self.task.open(memory, FileData::Bytes(b"")) {
            Ok(pair) => pair,
            Err(FileSlotError::Full) => return Ok(-23i64 as u64),
            Err(FileSlotError::Occupied(error)) => return Err(KernelError::Diagnostic(error)),
            Err(FileSlotError::Memory(error)) => return Err(KernelError::Memory(error)),
        };
        let metadata = FileMetadata {
            inode: match &event {
                EventFile::Process(fd) => ANONYMOUS_INODE + fd.pid,
                _ => ANONYMOUS_INODE,
            },
            mode: if matches!(event, EventFile::Process(_)) {
                0o700
            } else {
                0o600
            },
            links: 1,
            filesystem: crate::kernel::initramfs::Filesystem::Anonymous,
            ..FileMetadata::default()
        };
        write_u16(memory, handle.inode, metadata.mode)?;
        handle.metadata = Some(metadata);
        let writable = !matches!(event, EventFile::Inotify(_));
        let mode = FMODE_STREAM
            | FMODE_READ
            | FMODE_CAN_READ
            | if writable {
                FMODE_WRITE | FMODE_CAN_WRITE
            } else {
                0
            };
        write_u32(memory, file + io::FILE_FIELD_1 as u64, mode)?;
        write_u32(
            memory,
            file + io::FILE_FIELD_6 as u64,
            (if writable { 2 } else { 0 }) | (flags & O_NONBLOCK),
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
        buffers: &[Iovec],
        count: u64,
    ) -> KernelResult<u64> {
        if let EventFile::Tun(tun) = file {
            return self.read_tun(tun, buffers, count);
        }
        if let EventFile::Pty(end) = file {
            return self.read_pty_into(end, count as usize, |this, bytes| {
                this.store_vectors(buffers, 0, bytes)
            });
        }
        if let EventFile::Timer(timer) = file {
            return self.read_timerfd(timer, buffers, count);
        }
        if let EventFile::Inotify(instance) = file {
            return match instance.read(count) {
                Ok(bytes) => Ok(if self.store_vectors(buffers, 0, &bytes)? == bytes.len() {
                    bytes.len() as u64
                } else {
                    errno(14)
                }),
                Err(error) => {
                    self.waiting = error == 11 && !instance.nonblocking.get();
                    Ok(errno(error))
                }
            };
        }
        if let EventFile::Signals(signals) = file {
            return self.read_signal_fd(signals, buffers, count);
        }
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
        if value == EVENTFD_MAX {
            counter
                .write_revision
                .set(counter.write_revision.get().wrapping_add(1));
        }
        Ok(
            if self.store_vectors(buffers, 0, &taken.to_le_bytes())? == 8 {
                8
            } else {
                errno(14)
            },
        )
    }

    fn read_signal_fd(
        &mut self,
        signals: &SignalFd,
        buffers: &[Iovec],
        count: u64,
    ) -> KernelResult<u64> {
        if count < SIGNALFD_INFO_SIZE as u64 {
            return Ok(errno(22));
        }
        let pid = self.task.pid;
        let rootfs = self.task.rootfs;
        let mut written = 0;
        for _ in 0..count / SIGNALFD_INFO_SIZE as u64 {
            let Some(info) = rootfs.jobs.borrow_mut().take_pending_signal(
                pid,
                self.threads.tid(),
                signals.mask.get(),
                &mut self.alarm,
            ) else {
                break;
            };
            let mut record = [0; SIGNALFD_INFO_SIZE];
            record[..4].copy_from_slice(&u32::from(info.number).to_le_bytes());
            record[8..12].copy_from_slice(&info.code.to_le_bytes());
            match info.origin {
                SignalOrigin::Sender { pid, uid } => {
                    record[12..16].copy_from_slice(&pid.to_le_bytes());
                    record[16..20].copy_from_slice(&uid.to_le_bytes());
                }
                SignalOrigin::Child {
                    pid,
                    uid,
                    status,
                    user_ticks,
                    system_ticks,
                } => {
                    record[12..16].copy_from_slice(&pid.to_le_bytes());
                    record[16..20].copy_from_slice(&uid.to_le_bytes());
                    record[40..44].copy_from_slice(&status.to_le_bytes());
                    record[56..64].copy_from_slice(&user_ticks.to_le_bytes());
                    record[64..72].copy_from_slice(&system_ticks.to_le_bytes());
                }
                SignalOrigin::Timer { id, overrun, value } => {
                    record[24..28].copy_from_slice(&id.to_le_bytes());
                    record[32..36].copy_from_slice(&overrun.to_le_bytes());
                    record[44..48].copy_from_slice(&(value as u32).to_le_bytes());
                    record[48..56].copy_from_slice(&value.to_le_bytes());
                }
            }
            if self.store_vectors(buffers, written as usize, &record)? != SIGNALFD_INFO_SIZE {
                return Ok(if written == 0 { errno(14) } else { written });
            }
            written += SIGNALFD_INFO_SIZE as u64;
        }
        if written == 0 {
            self.waiting = !signals.nonblocking.get();
            return Ok(errno(11));
        }
        Ok(written)
    }

    pub(super) fn write_event_file(
        &mut self,
        file: &EventFile<'image>,
        address: u64,
        count: u64,
    ) -> KernelResult<u64> {
        if let EventFile::Tun(tun) = file {
            return self.write_tun(
                tun,
                &[Iovec {
                    address,
                    len: count,
                }],
                count,
            );
        }
        if let EventFile::Pty(end) = file {
            return self.write_pty(end, address, count);
        }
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
        if value != 0 {
            counter
                .read_revision
                .set(counter.read_revision.get().wrapping_add(1));
        }
        Ok(8)
    }

    fn epoll_control(
        &mut self,
        memory: &[u8],
        regs: u64,
        epoll_file: u64,
        epoll: &Rc<Epoll<'image>>,
    ) -> KernelResult<u64> {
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
        let mut target = if let Some(stream) = self.stream_watch(file) {
            WatchTarget::Stream(stream)
        } else if let Some(EventFile::Poll(inner)) = self.event_files.get(&file) {
            if Rc::ptr_eq(inner, epoll) {
                return Ok(errno(22));
            }
            WatchTarget::Poll(Rc::downgrade(inner))
        } else if let Some(EventFile::Inotify(instance)) = self.event_files.get(&file) {
            WatchTarget::Inotify(Rc::downgrade(instance))
        } else if let Some(EventFile::Timer(timer)) = self.event_files.get(&file) {
            WatchTarget::Timer(Rc::downgrade(timer))
        } else if let Some(EventFile::Counter(counter)) = self.event_files.get(&file) {
            WatchTarget::Counter(Rc::downgrade(counter))
        } else if let Some(EventFile::Signals(signals)) = self.event_files.get(&file) {
            WatchTarget::Signals(
                Rc::downgrade(signals),
                self.task
                    .rootfs
                    .jobs
                    .borrow()
                    .signals(self.task.pid, self.threads.tid())
                    .notifications(),
            )
        } else if let Some(EventFile::Tun(tun)) = self.event_files.get(&file) {
            WatchTarget::Tun(Rc::downgrade(tun))
        } else if let Some(EventFile::Pty(end)) = self.event_files.get(&file) {
            WatchTarget::Pty(Rc::downgrade(end))
        } else if let Some(EventFile::Process(pidfd)) = self.event_files.get(&file) {
            WatchTarget::Process(Rc::downgrade(pidfd))
        } else if let Some(stream) = self.stream_files.get(&file)
            && self.stdin.as_ref().is_some_and(|input| {
                if **stream == Stream::Input {
                    input.supports_epoll()
                } else {
                    input.tty
                }
            })
        {
            WatchTarget::Stdio(Rc::downgrade(stream))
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
        if events & EPOLL_EXCLUSIVE != 0 && matches!(target, WatchTarget::Poll(_)) {
            return Ok(errno(22));
        }
        if events & (EPOLL_OPTIONS & !(EPOLL_ONESHOT | EPOLL_EDGE)) != 0 {
            return Ok(errno(95)); // EOPNOTSUPP
        }
        let mut edges = EdgeState::default();
        if let WatchTarget::Signals(signals, notifications) = &mut target {
            // MOD rechecks the caller's pending signals immediately, but
            // only DEL followed by ADD installs a different wait queue.
            if let Some(index) = existing
                && let WatchTarget::Signals(_, original) = &watches[index].target
            {
                *notifications = original.clone();
            }
            edges.revisions[0] = notifications.revision();
            if let Some(signals) = signals.upgrade() {
                let jobs = self.task.rootfs.jobs.borrow();
                edges.pending =
                    signals.poll(jobs.signals(self.task.pid, self.threads.tid())) & events;
            }
        }
        let watch = Watch {
            fd,
            target,
            events,
            data: read_u64(&event, 8)?,
            enabled: true,
            edges: Cell::new(edges),
        };
        match (op, existing) {
            (1, Some(_)) => return Ok(errno(17)),
            (1, None) if watches.len() >= MAX_EPOLL_WATCHES => return Ok(errno(28)),
            (1, None) => {
                watches.push_back(watch);
                drop(watches);
                if let Err(error) = self.epolls.validate_add(epoll) {
                    epoll.watches.borrow_mut().pop_back();
                    return Ok(errno(error));
                }
            }
            (3, Some(index)) => watches[index] = watch,
            _ => return Ok(errno(2)),
        }
        Ok(0)
    }

    fn epoll_wait(
        &mut self,
        memory: &mut [u8],
        regs: u64,
        timespec: bool,
        epoll: &Epoll<'image>,
    ) -> KernelResult<u64> {
        let address = read_u64(memory, regs + 8)?;
        let max_events = read_u32(memory, regs + 16)? as i32;
        if !(1..=i32::MAX / EPOLL_EVENT_SIZE as i32).contains(&max_events) {
            return Ok(errno(22));
        }
        let mask = read_u64(memory, regs + 32)?;
        if mask != 0 {
            let size = read_u64(memory, regs + 40)?;
            let result = self.install_wait_mask(memory, mask, size)?;
            if result != 0 {
                return Ok(result);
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
        let interest = epoll.input_interest(&mut self.poll_wait);
        self.poll_wait.stdin |= interest;
        let input_ready = self.stdin_ready(interest) as u32;
        let rootfs = self.task.rootfs;
        let result = epoll.scan(
            rootfs
                .jobs
                .borrow()
                .signals(self.task.pid, self.threads.tid()),
            input_ready,
            max_events as usize,
            |index, event| -> KernelResult<bool> {
                let Some(start) = address.checked_add((index * EPOLL_EVENT_SIZE) as u64) else {
                    return Ok(false);
                };
                Ok(self.store_user(start, event)? == 0)
            },
        )?;
        self.waiting = result == 0
            && self
                .poll_wait
                .deadline
                .is_none_or(|deadline| Instant::now() < deadline);
        Ok(result)
    }
}
