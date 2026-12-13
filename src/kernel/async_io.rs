//! Guest signal-driven I/O. The owner and O_ASYNC belong to an open file
//! description, including when another process holds the last reference.

use crate::kernel::KernelResult;
use std::cell::RefCell;
use std::rc::{Rc, Weak};

use super::{PipeEnd, Socket, SyscallContext, read_u32, socket_syscalls::errno};
use crate::kernel::credentials::Ids;
use crate::kernel::job_control::JobControl;

pub(super) enum StreamWatch<'image> {
    Pipe(Weak<PipeEnd>),
    Socket(Weak<Socket<'image>>),
}

impl StreamWatch<'_> {
    pub(super) fn same_file(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Pipe(a), Self::Pipe(b)) => a.ptr_eq(b),
            (Self::Socket(a), Self::Socket(b)) => a.ptr_eq(b),
            _ => false,
        }
    }

    pub(super) fn is_open(&self) -> bool {
        match self {
            Self::Pipe(pipe) => pipe.strong_count() != 0,
            Self::Socket(socket) => socket.strong_count() != 0,
        }
    }

    pub(super) fn poll(&self, edge: bool) -> (u32, [u64; 2]) {
        match self {
            Self::Pipe(pipe) => pipe.upgrade().map_or((0, [0; 2]), |pipe| {
                (pipe.poll() as u32, pipe.poll_revisions())
            }),
            Self::Socket(socket) => socket.upgrade().map_or((0, [0; 2]), |socket| {
                let (events, revisions) = socket.poll_state(edge);
                (events as u32, revisions)
            }),
        }
    }
}

struct Subscription<'image> {
    target: StreamWatch<'image>,
    owner: i32,
    user: Ids,
    previous: Option<(u32, [u64; 2])>,
}

// One small list per guest. Weak targets do not keep endpoints alive and
// cannot be confused with a newly opened file that reused a descriptor.
#[derive(Default)]
pub(in super::super) struct AsyncIo<'image> {
    subscriptions: RefCell<Vec<Subscription<'image>>>,
}

impl<'image> AsyncIo<'image> {
    fn update(&self, target: StreamWatch<'image>, change: impl FnOnce(&mut Subscription<'image>)) {
        let mut list = self.subscriptions.borrow_mut();
        if let Some(item) = list.iter_mut().find(|item| item.target.same_file(&target)) {
            change(item);
            return;
        }
        let mut item = Subscription {
            target,
            owner: 0,
            user: Ids::default(),
            previous: None,
        };
        change(&mut item);
        if item.owner != 0 || item.previous.is_some() {
            list.push(item);
        }
    }
}

impl<'image> SyscallContext<'_, 'image> {
    pub(super) fn stream_watch(&self, file: u64) -> Option<StreamWatch<'image>> {
        if let Some(pipe) = self.pipes.get(&file) {
            Some(StreamWatch::Pipe(Rc::downgrade(pipe)))
        } else {
            self.sockets
                .get(&file)
                .map(|socket| StreamWatch::Socket(Rc::downgrade(socket)))
        }
    }

    pub(super) fn async_enabled(&self, file: u64) -> bool {
        let list = self.async_io.subscriptions.borrow();
        !list.is_empty()
            && self.stream_watch(file).is_some_and(|target| {
                list.iter()
                    .any(|item| item.previous.is_some() && item.target.same_file(&target))
            })
    }

    pub(super) fn set_async(&self, file: u64, enabled: bool) -> u64 {
        if !enabled && self.async_io.subscriptions.borrow().is_empty() {
            return 0;
        }
        let Some(target) = self.stream_watch(file) else {
            return if enabled { -25i64 as u64 } else { 0 }; // ENOTTY
        };
        self.async_io.update(target, |item| {
            // Enabling notifications does not signal data already available.
            item.previous = enabled.then(|| item.target.poll(true));
        });
        0
    }

    pub(super) fn set_io_owner(&self, file: u64, owner: i32) -> u64 {
        let Some(target) = self.stream_watch(file) else {
            return -22i64 as u64;
        };
        if owner == i32::MIN {
            return -22i64 as u64;
        }
        if owner != 0 && !owner_exists(&self.task.rootfs.jobs.borrow(), owner) {
            return -3i64 as u64; // ESRCH
        }
        self.async_io.update(target, |item| {
            item.owner = owner;
            item.user = self.task.credentials.user;
        });
        0
    }

    pub(super) fn set_io_owner_ex(&mut self, file: u64, address: u64) -> KernelResult<u64> {
        let Some(data) = self.cpu.user_read(&self.task.user, address, 8)? else {
            return Ok(errno(14));
        };
        let pid = read_u32(&data, 4)? as i32;
        if pid < 0 {
            return Ok(errno(3));
        }
        let owner = match read_u32(&data, 0)? {
            1 => pid,  // F_OWNER_PID
            2 => -pid, // F_OWNER_PGRP
            _ => return Ok(errno(22)),
        };
        Ok(self.set_io_owner(file, owner))
    }

    pub(super) fn io_owner(&mut self, file: u64, output: Option<u64>) -> KernelResult<u64> {
        let Some(target) = self.stream_watch(file) else {
            return Ok(errno(22));
        };
        let owner = self
            .async_io
            .subscriptions
            .borrow()
            .iter()
            .find(|item| item.target.same_file(&target))
            .map_or(0, |item| item.owner);
        let live = owner_exists(&self.task.rootfs.jobs.borrow(), owner);
        let value = if live { owner } else { 0 };
        let Some(address) = output else {
            return Ok(i64::from(value) as u64);
        };
        // libc uses F_GETOWN_EX to distinguish a negative process group
        // from a syscall error.
        let kind: u32 = if owner < 0 { 2 } else { u32::from(owner != 0) };
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&kind.to_le_bytes());
        bytes[4..].copy_from_slice(&value.unsigned_abs().to_le_bytes());
        Ok(if self.store_user(address, &bytes)? == 0 {
            0
        } else {
            errno(14)
        })
    }

    pub(in super::super) fn notify_async_io(&self) {
        let mut watches = self.async_io.subscriptions.borrow_mut();
        watches.retain_mut(|item| {
            if !item.target.is_open() {
                return false;
            }
            let Some(previous) = &mut item.previous else {
                return item.owner != 0;
            };
            let (events, revisions) = item.target.poll(true);
            let (old, old_revisions) = std::mem::replace(previous, (events, revisions));
            // Multiple writes can arrive without an intervening read. For
            // output signal the transition from blocked to writable.
            let new_input = events & 1 != 0 && revisions[0] != old_revisions[0];
            if item.owner != 0 && (events & !old != 0 || new_input) {
                self.task
                    .rootfs
                    .jobs
                    .borrow_mut()
                    .signal_io(item.owner, item.user);
            }
            true
        });
    }
}

fn owner_exists(jobs: &JobControl, owner: i32) -> bool {
    let id = u64::from(owner.unsigned_abs());
    if owner < 0 {
        jobs.group_exists(id)
    } else {
        jobs.is_live(id)
    }
}
