//! Process descriptors refer to a guest job, independently of its CPU slot.
use std::cell::Cell;
use std::rc::{Rc, Weak};

use anyhow::ensure;

use super::{
    EventFile, O_CLOEXEC, O_NONBLOCK, SyscallContext, entry, read_u32, read_u64,
    socket_syscalls::errno,
};

pub(super) struct PidFd {
    pub(super) pid: u64,
    pub(super) nonblocking: Cell<bool>,
    exited: Weak<Cell<bool>>,
}

impl PidFd {
    pub(super) fn poll(&self) -> u32 {
        const READABLE: u32 = 0x41; // POLLIN | POLLRDNORM
        const HUP: u32 = 0x10;
        match self.exited.upgrade() {
            Some(state) if !state.get() => 0,
            Some(_) => READABLE,
            None => READABLE | HUP,
        }
    }

    pub(super) fn attached(&self) -> bool {
        self.exited.strong_count() != 0
    }
}

impl SyscallContext<'_, '_> {
    pub(super) fn pidfd(&self, fd: u32) -> Option<&PidFd> {
        let file = self.descriptor_file(fd)?;
        match self.event_files.get(&file)? {
            EventFile::Process(handle) => Some(handle),
            _ => None,
        }
    }

    fn install_pidfd(&mut self, memory: &mut [u8], pid: u64, flags: u32) -> anyhow::Result<u64> {
        let Some(exited) = self.task.rootfs.jobs.borrow().exit_state(pid) else {
            return Ok(errno(3)); // ESRCH
        };
        let handle = PidFd {
            pid,
            exited,
            nonblocking: Cell::new(flags & O_NONBLOCK != 0),
        };
        self.install_event_file(
            memory,
            flags | O_CLOEXEC as u32,
            EventFile::Process(Rc::new(handle)),
        )
    }

    pub(super) fn pidfd_open(&mut self, memory: &mut [u8], regs: u64) -> anyhow::Result<u64> {
        let pid = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as i32;
        let flags = read_u32(memory, regs + 8)? as u32;
        if pid <= 0 || flags & !O_NONBLOCK != 0 {
            return Ok(errno(22));
        }
        self.install_pidfd(memory, pid as u64, flags)
    }

    // The calling process receives the new descriptor after the fork snapshot.
    // No other guest syscall can consume its reserved number in between.
    pub(in super::super) fn finish_clone_pidfd(
        &mut self,
        memory: &mut [u8],
        pid: u64,
        expected: u32,
    ) -> anyhow::Result<()> {
        let fd = self.install_pidfd(memory, pid, 0)?;
        ensure!(
            fd == u64::from(expected),
            "Guest clone lost its reserved process descriptor"
        );
        Ok(())
    }

    pub(super) fn pidfd_send_signal(&self, memory: &[u8], regs: u64) -> anyhow::Result<u64> {
        let fd = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let signal = read_u32(memory, regs + 8)?;
        let info = read_u64(memory, regs + 16)?;
        let flags = read_u32(memory, regs + 24)?;
        if flags != 0 || signal > 64 {
            return Ok(errno(22));
        }
        let Some(handle) = self.pidfd(fd) else {
            return Ok(errno(9));
        };
        if !handle.attached() {
            return Ok(errno(3));
        }
        if info != 0 {
            return Ok(errno(95)); // No caller-provided siginfo yet.
        }
        let mut jobs = self.task.rootfs.jobs.borrow_mut();
        let sender = &self.task.credentials;
        let Some(uid) = jobs.real_uid(handle.pid) else {
            return Ok(errno(3));
        };
        if !sender.root() && uid != sender.user.real && uid != sender.user.effective {
            return Ok(errno(1)); // EPERM
        }
        let result = jobs.signal(
            self.task.pid,
            sender.user.real,
            handle.pid as i32,
            signal as u8,
        );
        Ok(result.map_or_else(errno, |()| 0))
    }
}
