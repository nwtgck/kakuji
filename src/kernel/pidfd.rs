//! Process descriptors refer to a guest job, independently of its CPU slot.
use crate::diagnostic::ensure;
use crate::kernel::KernelResult;
use std::cell::Cell;
use std::rc::Rc;

use crate::kernel::job_control::JobState;

use super::{
    EventFile, O_CLOEXEC, O_NONBLOCK, SyscallContext, entry, read_u32, read_u64,
    socket_syscalls::errno, write_u32, write_u64,
};

pub(super) struct PidFd {
    pub(super) pid: u64,
    pub(super) nonblocking: Cell<bool>,
    state: Rc<Cell<JobState>>,
}

impl PidFd {
    pub(super) fn poll(&self) -> u32 {
        const READABLE: u32 = 0x41; // POLLIN | POLLRDNORM
        const HUP: u32 = 0x10;
        match self.state.get() {
            JobState::Running => 0,
            JobState::Zombie(_) => READABLE,
            JobState::Reaped(_) => READABLE | HUP,
        }
    }

    pub(super) fn attached(&self) -> bool {
        !matches!(self.state.get(), JobState::Reaped(_))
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

    fn install_pidfd(&mut self, memory: &mut [u8], pid: u64, flags: u32) -> KernelResult<u64> {
        let Some(state) = self.task.rootfs.jobs.borrow().exit_state(pid) else {
            return Ok(errno(3)); // ESRCH
        };
        let handle = PidFd {
            pid,
            state,
            nonblocking: Cell::new(flags & O_NONBLOCK != 0),
        };
        self.install_event_file(
            memory,
            flags | O_CLOEXEC as u32,
            EventFile::Process(Rc::new(handle)),
        )
    }

    pub(super) fn pidfd_open(&mut self, memory: &mut [u8], regs: u64) -> KernelResult<u64> {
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
    ) -> KernelResult<()> {
        let fd = self.install_pidfd(memory, pid, 0)?;
        ensure!(
            fd == u64::from(expected),
            "Guest clone lost its reserved process descriptor"
        );
        Ok(())
    }

    pub(super) fn pidfd_send_signal(&self, memory: &[u8], regs: u64) -> KernelResult<u64> {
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

    pub(super) fn pidfd_info(&mut self, fd: u32, cmd: u32, address: u64) -> KernelResult<u64> {
        // Linux PIDFD_GET_INFO is extensible. The first published version
        // was 64 bytes. Never allocate a buffer sized by the guest.
        const PID: u64 = 1;
        const CREDS: u64 = 2;
        const EXIT: u64 = 8;
        const SUPPORTED: u64 = 32;
        const CURRENT: usize = 88;
        let size = ((cmd >> 16) & 0x3fff) as usize;
        if cmd & 0xc000_ffff != 0xc000_ff0b || size < 64 {
            return Ok(errno(25)); // ENOTTY
        }
        if address == 0 {
            return Ok(errno(22));
        }
        let Some(input) = self.cpu.user_read(&self.task.user, address, 8)? else {
            return Ok(errno(14));
        };
        let requested = read_u64(&input, 0)?;
        let Some(handle) = self.pidfd(fd) else {
            return Ok(errno(25));
        };
        let mut info = [0u8; CURRENT];
        let mut mask = 0;
        if requested & EXIT != 0
            && let Some(status) = handle.state.get().status()
        {
            mask |= EXIT;
            write_u32(&mut info, 60, status)?;
        }
        if handle.attached() {
            let jobs = self.task.rootfs.jobs.borrow();
            let Some((user, group)) = jobs.ids(handle.pid) else {
                return Ok(errno(3));
            };
            mask |= PID | CREDS;
            write_u32(&mut info, 16, handle.pid as u32)?;
            write_u32(&mut info, 20, handle.pid as u32)?;
            write_u32(&mut info, 24, jobs.parent(handle.pid) as u32)?;
            // Filesystem checks in the guest use the effective ids.
            for (offset, uid, gid) in [
                (28, user.real, group.real),
                (36, user.effective, group.effective),
                (44, user.saved, group.saved),
                (52, user.effective, group.effective),
            ] {
                write_u32(&mut info, offset, uid)?;
                write_u32(&mut info, offset + 4, gid)?;
            }
        } else if requested & EXIT == 0 {
            return Ok(errno(3)); // ESRCH
        }
        if requested & SUPPORTED != 0 && size >= CURRENT {
            mask |= SUPPORTED;
            write_u64(&mut info, 80, PID | CREDS | EXIT | SUPPORTED)?;
        }
        write_u64(&mut info, 0, mask)?;
        if self.store_user(address, &info[..size.min(CURRENT)])? != 0 {
            return Ok(errno(14));
        }
        // A caller with a newer struct expects zeroes in the unknown tail.
        let mut offset = CURRENT;
        while offset < size {
            let Some(next) = address.checked_add(offset as u64) else {
                return Ok(errno(14));
            };
            let count = (size - offset).min(256);
            if self.store_user(next, &[0; 256][..count])? != 0 {
                return Ok(errno(14));
            }
            offset += count;
        }
        Ok(0)
    }
}
