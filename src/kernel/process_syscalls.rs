use super::tmpfs_syscalls::DirectoryError;
use crate::diagnostic::Required as _;
use crate::diagnostic::{DiagnosticError, bail, ensure};
use crate::guest::memory::KernelMemoryError;
use crate::kernel::{KernelError, KernelResult};
use std::num::ParseIntError;
use std::str::Utf8Error;
use std::time::Duration;

use crate::guest::memory::{read_c_string, read_u32, read_u64, write_u32, write_u64};

use super::generated::numbers::{
    SYS_SCHED_SETAFFINITY, SYS_SETGID, SYS_SETREGID, SYS_SETRESGID, SYS_SETRESUID, SYS_SETREUID,
    SYS_SETUID,
};
use super::{
    AT_FDCWD, O_NONBLOCK, PAGE, SYS_GETPGID, SYS_GETSID, SYS_SCHED_GETAFFINITY, SYS_SCHED_GETPARAM,
    SYS_SCHED_GETSCHEDULER, SYS_SETPGID, SYS_SETSID, SyscallContext, UserString, destination,
    entry, exit, fork, time,
};
use crate::kernel::credentials::Ids;
use crate::kernel::job_control::{ExitStatus, SIGCHLD, SIGCONT, SignalInfo, SignalOrigin};
use crate::kernel::{GUEST_CPU_ID, GUEST_CPU_MASK};

const CLONE_VM: u64 = 0x100;
const CLONE_FS: u64 = 0x200;
pub(super) const CLONE_FILES: u64 = 0x400;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_PIDFD: u64 = 0x1000;
const CLONE_VFORK: u64 = 0x4000;
const CLONE_THREAD: u64 = 0x10000;
const CLONE_NEWNS: u64 = 0x20000;
pub(super) const CLONE_SYSVSEM: u64 = 0x40000;
pub(super) const CLONE_SETTLS: u64 = 0x80000;
const CLONE_PARENT_SETTID: u64 = 0x100000;
pub(super) const CLONE_CHILD_CLEARTID: u64 = 0x200000;
const CLONE_DETACHED: u64 = 0x400000;
pub(super) const CLONE_CHILD_SETTID: u64 = 0x1000000;
const CLONE_NEWUSER: u64 = 0x10000000;
const CLONE_NEWPID: u64 = 0x20000000;
const CLONE_CLEAR_SIGHAND: u64 = 1 << 32;

enum CloneKind {
    Process,
    Vfork,
    Thread,
}

#[derive(Debug, thiserror::Error)]
enum CloneError {
    #[error("Conflicting clone flags")]
    Invalid,
    #[error("Unsupported clone options")]
    Unsupported,
}

// The translated clone entry points call this adapter in place of
// copy_process. Reject invalid combinations before allocating a PID.
fn clone_kind(flags: u64, signal: u64) -> Result<CloneKind, CloneError> {
    if flags & CLONE_THREAD != 0 && flags & CLONE_SIGHAND == 0
        || flags & CLONE_SIGHAND != 0 && flags & CLONE_VM == 0
        || flags & CLONE_FS != 0 && flags & (CLONE_NEWNS | CLONE_NEWUSER) != 0
        || flags & CLONE_THREAD != 0 && flags & (CLONE_NEWUSER | CLONE_NEWPID) != 0
        || flags & CLONE_PIDFD != 0 && flags & CLONE_DETACHED != 0
    {
        return Err(CloneError::Invalid);
    }
    const COMMON: u64 =
        CLONE_SYSVSEM | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
    if flags & CLONE_THREAD != 0 {
        const SHARED: u64 = CLONE_VM | CLONE_FS | CLONE_SIGHAND | CLONE_THREAD;
        if flags & !(COMMON | CLONE_SETTLS | CLONE_DETACHED | CLONE_FILES) == SHARED && signal == 0
        {
            return Ok(CloneKind::Thread);
        }
        return Err(CloneError::Unsupported);
    }
    if signal > 64 {
        return Err(CloneError::Unsupported);
    }
    match flags & !(COMMON | CLONE_PIDFD | CLONE_CLEAR_SIGHAND | CLONE_FILES | CLONE_VM) {
        0 => Ok(CloneKind::Process),
        CLONE_VFORK => Ok(CloneKind::Vfork),
        _ => Err(CloneError::Unsupported),
    }
}

const WNOWAIT: u64 = 0x01000000;
const WNOTHREAD: u64 = 0x20000000;
const WEXITED: u64 = 4;
const WNOHANG: u64 = 1;
const WUNTRACED: u64 = 2;
const WCONTINUED: u64 = 8;
const PIDTYPE_PID: u64 = 0;
const PIDTYPE_PGID: u64 = 2;
const PIDTYPE_MAX: u64 = 4;
// Exclusive upper bound for the guest's shared PID and TID namespace.
pub(in crate::kernel::run) const PID_MAX: u64 = 1 << 22;
const MAX_ARG_STRLEN: usize = 32 * PAGE;

#[derive(Debug, thiserror::Error)]
pub(in super::super) enum InitReportError {
    #[error(transparent)]
    Encoding(#[from] Utf8Error),
    #[error(transparent)]
    Status(#[from] ParseIntError),
    #[error(transparent)]
    Mismatch(#[from] DiagnosticError),
}

#[derive(Clone, Copy)]
pub(in super::super) struct ChildStart {
    pub pid: u64,
    pub task: u64,
    pub stack: u64,
    pub vfork: bool,
    pub share_vm: bool,
    pub clear_sighand: bool,
    pub share_undo: bool,
    pub share_files: bool,
    pub pidfd: Option<(u64, u32)>,
    pub exit_signal: u8,
    set_child_tid: u64,
    clear_child_tid: u64,
}

enum ChildState {
    Created,
    Runnable,
    Running,
    Zombie(ExitStatus),
}

struct ChildEvent {
    pid: u64,
    uid: u32,
    status: u32,
    exited: Option<ExitStatus>,
    usage: ResourceUsage,
}

impl ChildEvent {
    fn info(&self) -> (u32, u32) {
        match self.exited {
            Some(ExitStatus::Exited(code)) => (1, u32::from(code)), // CLD_EXITED
            Some(ExitStatus::Signaled(signal)) => (2, u32::from(signal)), // CLD_KILLED
            None if self.status == 0xffff => (6, u32::from(crate::kernel::job_control::SIGCONT)),
            None => (5, self.status >> 8), // CLD_STOPPED
        }
    }
}

pub(in super::super) struct ChildProcess {
    start: ChildStart,
    // wait without __WNOTHREAD searches all threads in the parent group.
    pub(in super::super) parent_tid: u64,
    state: ChildState,
    job_event: Option<u32>,
    usage: ResourceUsage,
}

#[derive(Clone, Copy, Default)]
pub(in super::super) struct ResourceUsage {
    pub(super) user_time: Duration,
    pub(super) system_time: Duration,
    peak_pages: usize,
}

impl ResourceUsage {
    fn combined(self, other: Self) -> Self {
        Self {
            user_time: self.user_time + other.user_time,
            system_time: self.system_time + other.system_time,
            peak_pages: self.peak_pages.max(other.peak_pages),
        }
    }

    fn encode(self) -> Result<[u8; exit::RUSAGE_SIZE], KernelMemoryError> {
        let mut bytes = [0; exit::RUSAGE_SIZE];
        for (offset, elapsed) in [
            (exit::RUSAGE_FIELD_0, self.user_time),
            (exit::RUSAGE_FIELD_1, self.system_time),
        ] {
            write_u64(
                &mut bytes,
                (offset + time::__KERNEL_OLD_TIMEVAL_FIELD_0) as u64,
                elapsed.as_secs(),
            )?;
            write_u64(
                &mut bytes,
                (offset + time::__KERNEL_OLD_TIMEVAL_FIELD_1) as u64,
                u64::from(elapsed.subsec_micros()),
            )?;
        }
        write_u64(
            &mut bytes,
            exit::RUSAGE_FIELD_2 as u64,
            (self.peak_pages * (PAGE / 1024)) as u64,
        )?;
        Ok(bytes)
    }
}

pub(in super::super) struct ExecRequest {
    pub path: Vec<u8>,
    pub retained: Option<std::rc::Rc<crate::kernel::GuestProgram>>,
    pub argv: Vec<Vec<u8>>,
    pub env: Vec<Vec<u8>>,
}

#[derive(Debug, thiserror::Error)]
enum ExecStringsError {
    #[error("Invalid guest argument or environment pointer")]
    Fault,
    #[error("Guest arguments or environment too large")]
    TooLarge,
    #[error(transparent)]
    Internal(KernelError),
}

impl SyscallContext<'_, '_> {
    fn process_usage(&self) -> ResourceUsage {
        ResourceUsage {
            user_time: self.threads.process_user_time,
            system_time: self.threads.process_system_time,
            peak_pages: self.cpu.peak_resident_pages,
        }
    }

    pub(in super::super) fn usage_for_parent(&self) -> ResourceUsage {
        self.process_usage().combined(self.reaped_usage)
    }

    // Linux times(2) samples this thread group, then reads the counters
    // for reaped children from the task's signal_struct. Linux performs
    // the clock_t conversions and the copy to guest userspace.
    pub(super) fn thread_group_cputime(
        &self,
        memory: &mut [u8],
        task: u64,
        user: u64,
        system: u64,
    ) -> KernelResult<()> {
        use super::limit;
        ensure!(task == self.task.current_task, "Unexpected task for times");
        let signal = read_u64(memory, task + limit::TASK_STRUCT_FIELD_93 as u64)?;
        let current = self.process_usage();
        for (address, elapsed) in [
            (user, current.user_time),
            (system, current.system_time),
            (
                signal + limit::SIGNAL_STRUCT_FIELD_33 as u64,
                self.reaped_usage.user_time,
            ),
            (
                signal + limit::SIGNAL_STRUCT_FIELD_34 as u64,
                self.reaped_usage.system_time,
            ),
        ] {
            write_u64(memory, address, elapsed.as_nanos() as u64)?;
        }
        Ok(())
    }

    // Linux validates the selector and copies the result to userspace.
    // Fill the kernel buffer from this guest's scheduler and memory accounting.
    pub(super) fn getrusage(
        &self,
        memory: &mut [u8],
        task: u64,
        who: u64,
        result: u64,
    ) -> KernelResult<()> {
        const RUSAGE_CHILDREN: i32 = -1;
        const RUSAGE_SELF: i32 = 0;
        const RUSAGE_THREAD: i32 = 1;
        const _: () = assert!(super::limit::RUSAGE_SIZE == exit::RUSAGE_SIZE);
        ensure!(
            task == self.task.current_task,
            "Unexpected task for getrusage"
        );
        let usage = match who as i32 {
            RUSAGE_SELF => self.process_usage(),
            RUSAGE_THREAD => ResourceUsage {
                user_time: self.threads.user_time,
                system_time: self.threads.system_time,
                ..self.process_usage()
            },
            RUSAGE_CHILDREN => self.reaped_usage,
            _ => bail!("Unexpected resource usage selector"),
        };
        destination(memory, result, exit::RUSAGE_SIZE)?.copy_from_slice(&usage.encode()?);
        Ok(())
    }

    pub(super) fn set_ids(
        &mut self,
        memory: &mut [u8],
        regs: u64,
        call: u64,
    ) -> Result<u64, KernelMemoryError> {
        const UNCHANGED: u32 = u32::MAX;
        const EPERM: u64 = -1i64 as u64;
        let cred = &mut self.task.credentials;
        let root = cred.root();
        let ids = if matches!(call, SYS_SETGID | SYS_SETREGID | SYS_SETRESGID) {
            &mut cred.group
        } else {
            &mut cred.user
        };
        let old_effective = ids.effective;
        let first = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let second = read_u32(memory, regs + 8)? as u32;
        let third = read_u32(memory, regs + 16)? as u32;
        match call {
            SYS_SETUID | SYS_SETGID => {
                if first == UNCHANGED {
                    return Ok(-22i64 as u64);
                }
                if root {
                    *ids = Ids::all(first);
                } else if first == ids.real || first == ids.saved {
                    ids.effective = first;
                } else {
                    return Ok(EPERM);
                }
            }
            SYS_SETRESUID | SYS_SETRESGID => {
                if !root
                    && [first, second, third]
                        .into_iter()
                        .any(|id| id != UNCHANGED && !ids.contains(id))
                {
                    return Ok(EPERM);
                }
                for (id, target) in [
                    (first, &mut ids.real),
                    (second, &mut ids.effective),
                    (third, &mut ids.saved),
                ] {
                    if id != UNCHANGED {
                        *target = id;
                    }
                }
            }
            SYS_SETREUID | SYS_SETREGID => {
                if !root
                    && (first != UNCHANGED && first != ids.real && first != ids.effective
                        || second != UNCHANGED && !ids.contains(second))
                {
                    return Ok(EPERM);
                }
                let old_real = ids.real;
                if first != UNCHANGED {
                    ids.real = first;
                }
                if second != UNCHANGED {
                    ids.effective = second;
                }
                if first != UNCHANGED || second != UNCHANGED && second != old_real {
                    ids.saved = ids.effective;
                }
            }
            _ => unreachable!("Not a guest credential setter"),
        }
        if old_effective != ids.effective {
            // Use Linux's default suid_dumpable=0 for guest ID transitions.
            self.task.user.dump_restricted = true;
        }
        cred.instance = Default::default();
        self.publish_proc_links();
        self.task.write_credentials(memory)?;
        self.update_signal_limits(memory)?;
        Ok(0)
    }

    pub(super) fn group_list(&mut self, memory: &[u8], regs: u64, set: bool) -> KernelResult<u64> {
        const MAX_GROUPS: usize = 65_536;
        let count = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as i32;
        let address = read_u64(memory, regs + 8)?;
        if set && !self.task.credentials.root() {
            return Ok(-1i64 as u64);
        }
        let Ok(count) = usize::try_from(count) else {
            return Ok(-22i64 as u64);
        };
        if set {
            if count > MAX_GROUPS {
                return Ok(-22i64 as u64);
            }
            let Some(bytes) = self.cpu.user_read(&self.task.user, address, 4 * count)? else {
                return Ok(-14i64 as u64);
            };
            let mut groups = bytes
                .chunks_exact(4)
                .map(|gid| read_u32(gid, 0).map(|gid| gid as u32))
                .collect::<Result<Vec<_>, _>>()?;
            if groups.contains(&u32::MAX) {
                return Ok(-22i64 as u64);
            }
            groups.sort_unstable();
            self.task.credentials.supplementary = groups;
            self.task.credentials.instance = Default::default();
            return Ok(0);
        }
        let groups = &self.task.credentials.supplementary;
        let length = groups.len();
        if count != 0 {
            if count < length {
                return Ok(-22i64 as u64);
            }
            let bytes: Vec<_> = groups
                .iter()
                .flat_map(|group| group.to_le_bytes())
                .collect();
            if self.store_user(address, &bytes)? != 0 {
                return Ok(-14i64 as u64);
            }
        }
        Ok(length as u64)
    }

    pub(super) fn get_cpu(&mut self, memory: &[u8], regs: u64) -> KernelResult<u64> {
        for (offset, id) in [(entry::PT_REGS_FIELD_1 as u64, GUEST_CPU_ID), (8, 0)] {
            let address = read_u64(memory, regs + offset)?;
            if address != 0 && self.store_user(address, &id.to_le_bytes())? != 0 {
                return Ok(-14i64 as u64);
            }
        }
        Ok(0)
    }

    pub(super) fn kill(&self, memory: &[u8], regs: u64) -> Result<u64, KernelMemoryError> {
        let pid = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as i32;
        let signal = read_u32(memory, regs + 8)?;
        if signal > 64 {
            return Ok(-22i64 as u64);
        }
        let result = self.task.rootfs.jobs.borrow_mut().signal(
            self.task.pid,
            self.task.credentials.user.real,
            pid,
            signal as u8,
        );
        Ok(result.map_or_else(|errno| (-i64::from(errno)) as u64, |()| 0))
    }

    pub(super) fn process_group_call(
        &mut self,
        memory: &[u8],
        regs: u64,
        syscall: u64,
    ) -> Result<u64, KernelMemoryError> {
        let caller = self.task.pid;
        let target = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let mut jobs = self.task.rootfs.jobs.borrow_mut();
        let result = match syscall {
            SYS_GETPGID | SYS_GETSID => {
                let target = if target == 0 || self.threads.ids().any(|tid| tid == target) {
                    caller
                } else {
                    target
                };
                if syscall == SYS_GETPGID {
                    jobs.group(target)
                } else {
                    jobs.session(target)
                }
            }
            SYS_SETPGID => {
                let target = if target == 0 { caller } else { target };
                let group = read_u32(memory, regs + 8)?;
                if (group as i32) < 0
                    || (target != caller && self.threads.ids().any(|tid| tid == target))
                {
                    return Ok(-22i64 as u64);
                }
                let group = if group == 0 { target } else { group };
                jobs.set_group(caller, target, self.children.contains_key(&target), group)
            }
            SYS_SETSID => jobs.set_session(caller),
            _ => unreachable!("Not a guest process group operation"),
        };
        Ok(result.unwrap_or_else(|errno| (-i64::from(errno)) as u64))
    }

    pub(super) fn capability_call(
        &mut self,
        memory: &[u8],
        regs: u64,
        set: bool,
    ) -> KernelResult<u64> {
        const VERSION_1: u32 = 0x1998_0330;
        const VERSION_2: u32 = 0x2007_1026;
        const VERSION_3: u32 = 0x2008_0522;
        const EFAULT: u64 = -14i64 as u64;
        const EINVAL: u64 = -22i64 as u64;
        const EPERM: u64 = -1i64 as u64;
        const ESRCH: u64 = -3i64 as u64;

        let header = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let data = read_u64(memory, regs + 8)?;
        let Some(version) = self.cpu.user_read(&self.task.user, header, 4)? else {
            return Ok(EFAULT);
        };
        let len = match read_u32(&version, 0)? as u32 {
            VERSION_1 => 12,
            VERSION_2 | VERSION_3 => 24,
            _ => {
                if self.store_user(header, &VERSION_3.to_le_bytes())? != 0 {
                    return Ok(EFAULT);
                }
                return Ok(if !set && data == 0 { 0 } else { EINVAL });
            }
        };
        if !set && data == 0 {
            return Ok(0);
        }
        let Some(pid) = self.cpu.user_read(&self.task.user, header + 4, 4)? else {
            return Ok(EFAULT);
        };
        let pid = read_u32(&pid, 0)?;
        if set {
            if pid != 0 && pid != self.threads.tid() {
                return Ok(EPERM);
            }
            let Some(caps) = self.cpu.user_read(&self.task.user, data, len)? else {
                return Ok(EFAULT);
            };
            // Guest tasks start with empty capability sets.
            return Ok(if caps.iter().any(|&byte| byte != 0) {
                EPERM
            } else {
                0
            });
        }
        if (pid as i32) < 0 {
            return Ok(EINVAL);
        }
        if !self.known_guest_task(pid) {
            return Ok(ESRCH);
        }
        Ok(if self.store_user(data, &[0; 24][..len])? == 0 {
            0
        } else {
            EFAULT
        })
    }

    fn known_guest_task(&self, pid: u64) -> bool {
        pid == 0 || self.threads.ids().any(|tid| tid == pid) || self.children.contains_key(&pid)
    }

    pub(super) fn scheduler_call(
        &mut self,
        memory: &[u8],
        regs: u64,
        syscall: u64,
    ) -> KernelResult<u64> {
        let pid = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let arg = read_u64(memory, regs + 8)?;
        if (pid as i32) < 0 {
            return Ok(-22i64 as u64); // EINVAL
        }
        if syscall == SYS_SCHED_GETPARAM && arg == 0 {
            return Ok(-22i64 as u64); // EINVAL
        }
        if syscall == SYS_SCHED_GETAFFINITY {
            let len = arg as u32;
            if len < 8 || len % 8 != 0 {
                return Ok(-22i64 as u64); // EINVAL
            }
        }
        // Queries can name another process in this guest, including a
        // parent or an exited task that has not been reaped yet.
        if !self.known_guest_task(pid)
            && (syscall == SYS_SCHED_SETAFFINITY
                || self.task.rootfs.jobs.borrow().ids(pid).is_none())
        {
            return Ok(-3i64 as u64); // ESRCH
        }

        // Guest tasks are scheduled cooperatively on one virtual CPU.
        let (address, value, result): (u64, &[u8], u64) = match syscall {
            SYS_SCHED_GETSCHEDULER => return Ok(0), // SCHED_OTHER
            SYS_SCHED_GETPARAM => (arg, &[0; 4], 0),
            SYS_SCHED_GETAFFINITY => (
                read_u64(memory, regs + 16)?,
                &GUEST_CPU_MASK.to_le_bytes(),
                8,
            ),
            SYS_SCHED_SETAFFINITY => {
                let len = (arg as u32).min(8) as usize;
                if len == 0 {
                    return Ok(-22i64 as u64); // EINVAL
                }
                let address = read_u64(memory, regs + 16)?;
                let Some(mask) = self.cpu.user_read(&self.task.user, address, len)? else {
                    return Ok(-14i64 as u64); // EFAULT
                };
                let mut word = [0; 8];
                word[..len].copy_from_slice(&mask);
                return Ok(if u64::from_le_bytes(word) & GUEST_CPU_MASK != 0 {
                    0
                } else {
                    -22i64 as u64 // EINVAL
                });
            }
            _ => unreachable!("Not a scheduler syscall"),
        };
        Ok(if self.store_user(address, value)? == 0 {
            result
        } else {
            -14i64 as u64 // EFAULT
        })
    }

    pub(super) fn process_control(&mut self, memory: &[u8], regs: u64) -> KernelResult<u64> {
        const PR_SET_PDEATHSIG: u64 = 1;
        const PR_GET_PDEATHSIG: u64 = 2;
        const PR_GET_DUMPABLE: u64 = 3;
        const PR_SET_DUMPABLE: u64 = 4;
        const PR_GET_KEEPCAPS: u64 = 7;
        const PR_SET_KEEPCAPS: u64 = 8;
        const PR_SET_NAME: u64 = 15;
        const PR_GET_NAME: u64 = 16;
        const PR_SET_NO_NEW_PRIVS: u64 = 38;
        const PR_GET_NO_NEW_PRIVS: u64 = 39;
        let option = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let arg = read_u64(memory, regs + 8)?;
        let reserved = read_u64(memory, regs + 16)?
            | read_u64(memory, regs + 24)?
            | read_u64(memory, regs + 32)?;
        let controls = &mut self.threads.controls;
        match (option, arg, reserved) {
            (PR_SET_PDEATHSIG, 0..=64, _) => {
                controls.parent_death_signal = arg as u8;
                Ok(0)
            }
            (PR_SET_PDEATHSIG, _, _) => Ok(-22i64 as u64),
            (PR_GET_PDEATHSIG, address, _) => {
                let signal = u32::from(controls.parent_death_signal).to_le_bytes();
                Ok(if self.store_user(address, &signal)? == 0 {
                    0
                } else {
                    -14i64 as u64
                })
            }
            (PR_GET_DUMPABLE, _, _) => Ok(u64::from(!self.task.user.dump_restricted)),
            (PR_SET_DUMPABLE, 0 | 1, _) => {
                self.task.user.dump_restricted = arg == 0;
                self.publish_proc_links();
                Ok(0)
            }
            (PR_SET_DUMPABLE, _, _) => Ok(-22i64 as u64),
            // Guest capabilities are empty. The flag still follows Linux's
            // per-thread inheritance and is cleared on exec.
            (PR_GET_KEEPCAPS, _, _) => Ok(u64::from(controls.keep_capabilities)),
            (PR_SET_KEEPCAPS, 0 | 1, _) => {
                controls.keep_capabilities = arg == 1;
                Ok(0)
            }
            (PR_SET_NAME, address, _) => {
                let Some(name) = self.cpu.user_string_prefix(
                    &self.task.user,
                    address,
                    super::threads::TASK_COMM_LEN - 1,
                )?
                else {
                    return Ok(-14i64 as u64);
                };
                controls.set_name(&name);
                Ok(0)
            }
            (PR_GET_NAME, address, _) => {
                let name = controls.name;
                Ok(if self.store_user(address, &name)? == 0 {
                    0
                } else {
                    -14i64 as u64
                })
            }
            (PR_SET_NO_NEW_PRIVS, 1, 0) => {
                controls.no_new_privileges = true;
                Ok(0)
            }
            (PR_GET_NO_NEW_PRIVS, 0, 0) => Ok(u64::from(controls.no_new_privileges)),
            (PR_SET_NO_NEW_PRIVS | PR_GET_NO_NEW_PRIVS | PR_SET_KEEPCAPS, _, _) => {
                Ok(-22i64 as u64)
            }
            _ => {
                // Linux returns EINVAL for unrecognized prctl operations,
                // including PR_SET_VMA when anonymous naming is disabled.
                // Report this here so invalid arguments to known operations
                // are not mistaken for missing functionality.
                if self.task.rootfs.event_log.is_some() {
                    self.events()
                        .unsupported_prctl(super::SYS_PRCTL as u32, option as u32);
                }
                Ok(-22i64 as u64)
            }
        }
    }

    pub(in super::super) fn set_child_task(&mut self, task: Option<u64>) {
        self.child_task = task;
    }

    pub(in super::super) fn take_runnable_child(
        &mut self,
    ) -> Result<Option<ChildStart>, DiagnosticError> {
        let Some(pid) = self.pending_child else {
            return Ok(None);
        };
        let child = self
            .children
            .get_mut(&pid)
            .or_invariant("Missing pending guest child")?;
        ensure!(
            matches!(child.state, ChildState::Runnable),
            "Guest child was not made runnable"
        );
        self.pending_child = None;
        child.state = ChildState::Running;
        Ok(Some(child.start))
    }

    pub(in super::super) fn install_child_tid(
        &mut self,
        memory: &mut [u8],
        child: ChildStart,
    ) -> KernelResult<()> {
        write_u64(
            memory,
            self.task.current_task + fork::TASK_STRUCT_FIELD_70 as u64,
            child.clear_child_tid,
        )?;
        if child.set_child_tid != 0 {
            self.store_user(child.set_child_tid, &(child.pid as u32).to_le_bytes())?;
        }
        Ok(())
    }

    pub(in super::super) fn child_exited(
        &mut self,
        memory: &[u8],
        pid: u64,
        status: ExitStatus,
        uid: u32,
        usage: ResourceUsage,
        zombie: crate::kernel::job_control::Zombie,
    ) -> KernelResult<()> {
        let policy = self.child_signal_policy(memory)?;
        let child = self
            .children
            .get_mut(&pid)
            .or_invariant("No guest child to exit")?;
        ensure!(
            matches!(child.state, ChildState::Running),
            "Invalid guest child exit"
        );
        // The CPU slot and its task_struct storage can be reused before wait4.
        child.state = ChildState::Zombie(status);
        child.usage = usage;
        let mut jobs = self.task.rootfs.jobs.borrow_mut();
        // SIGCHLD reports the child's own time. wait4 also includes the
        // child's reaped descendants, so its usage can be larger.
        let [user_ticks, system_ticks, ..] = zombie.ticks;
        jobs.mark_exited(pid, status, zombie)?;
        let (code, status) = match status {
            ExitStatus::Exited(status) => (1, status),   // CLD_EXITED
            ExitStatus::Signaled(status) => (2, status), // CLD_KILLED
        };
        let number = jobs
            .exit_signal(pid)
            .or_invariant("Missing child exit signal")?;
        if number == SIGCHLD && policy.auto_reap {
            self.children.remove(&pid);
            jobs.reap(pid);
        }
        if number == 0 || (number == SIGCHLD && !policy.notify_exit) {
            return Ok(());
        }
        jobs.queue_process_signal(
            self.task.pid,
            SignalInfo {
                number,
                code,
                origin: SignalOrigin::Child {
                    pid: pid as u32,
                    uid,
                    status: u32::from(status),
                    user_ticks,
                    system_ticks,
                },
            },
        );
        Ok(())
    }

    pub(in super::super) fn child_job_event(
        &mut self,
        memory: &[u8],
        process: &SyscallContext<'_, '_>,
        signal: Option<u8>,
    ) -> KernelResult<()> {
        let pid = process.task.pid;
        let policy = self.child_signal_policy(memory)?;
        let child = self
            .children
            .get_mut(&pid)
            .or_invariant("Missing child for job notification")?;
        child.job_event = Some(signal.map_or(0xffff, |signal| (u32::from(signal) << 8) | 0x7f));
        child.usage = process.usage_for_parent();
        if policy.notify_job {
            let (code, status) = match signal {
                Some(stop) => (5, stop), // CLD_STOPPED
                None => (6, SIGCONT),    // CLD_CONTINUED
            };
            self.task.rootfs.jobs.borrow_mut().queue_process_signal(
                self.task.pid,
                SignalInfo {
                    number: SIGCHLD,
                    code,
                    origin: SignalOrigin::Child {
                        pid: pid as u32,
                        uid: process.task.credentials.user.real,
                        status: u32::from(status),
                        user_ticks: (process.threads.user_time.as_millis() / 10) as u64,
                        system_ticks: (process.threads.system_time.as_millis() / 10) as u64,
                    },
                },
            );
        }
        Ok(())
    }

    pub(in super::super) fn reap_zombie_children(&self) {
        let mut jobs = self.task.rootfs.jobs.borrow_mut();
        for child in self.children.values() {
            if matches!(child.state, ChildState::Zombie(_)) {
                jobs.reap(child.start.pid);
            }
        }
    }

    pub(in super::super) fn take_exec(&mut self) -> Option<ExecRequest> {
        self.pending_exec.take()
    }

    pub(in super::super) fn reported_status(&self) -> Result<Option<u8>, InitReportError> {
        let Some(line) = self.control.strip_suffix(b"\n") else {
            return Ok(None);
        };
        let code: u8 = std::str::from_utf8(line)?.parse()?;
        ensure!(
            self.reaped_status == Some(code),
            "Guest init reported a status different from its reaped child"
        );
        Ok(Some(code))
    }

    pub(super) fn request_exec(
        &mut self,
        memory: &[u8],
        fd: u64,
        name: u64,
        argv: u64,
        env: u64,
        flags: u64,
    ) -> KernelResult<u64> {
        if name > (-4096i64) as u64 {
            return Ok(name);
        }
        ensure!(
            fd as i32 == AT_FDCWD && flags == 0 && name == self.scratch.filename && self.name_live,
            "Unexpected guest exec filename"
        );
        let name = read_c_string(memory, self.scratch.bytes)?;
        let path = match self.path_at(fd as i32, name) {
            Ok(path) => path,
            Err(DirectoryError::Guest(error)) => return Ok(-i64::from(error) as u64),
            Err(DirectoryError::InvalidState(error)) => return Err(KernelError::Diagnostic(error)),
        };
        let program = match self.proc_executable(&path) {
            Ok(program) => program,
            Err(error) => return Ok(-i64::from(error) as u64),
        };
        let alias = program.as_ref().filter(|p| p.text.is_none());
        let path = alias.map_or(path.as_ref(), |p| p.path.as_slice());
        if program.as_ref().is_none_or(|p| p.text.is_none())
            && let Err(error) = self
                .task
                .rootfs
                .executable(path, self.task.credentials.file_identity(false))
        {
            return Ok(-i64::from(error) as u64);
        }
        let mut request = ExecRequest {
            path: path.to_vec(),
            retained: program.filter(|p| p.text.is_some()),
            argv: Vec::new(),
            env: Vec::new(),
        };
        let mut remaining = MAX_ARG_STRLEN;
        for (address, values) in [(argv, &mut request.argv), (env, &mut request.env)] {
            match self.exec_strings(address, &mut remaining) {
                Ok(strings) => *values = strings,
                Err(ExecStringsError::Fault) => return Ok(-14i64 as u64), // EFAULT
                Err(ExecStringsError::TooLarge) => return Ok(-7i64 as u64), // E2BIG
                Err(ExecStringsError::Internal(error)) => return Err(error),
            }
        }
        self.pending_exec = Some(request);
        Ok(0)
    }

    fn exec_strings(
        &mut self,
        address: u64,
        remaining: &mut usize,
    ) -> Result<Vec<Vec<u8>>, ExecStringsError> {
        use ExecStringsError::{Fault, Internal, TooLarge};
        let mut result = Vec::new();
        if address == 0 {
            return Ok(result);
        }
        for index in 0..1024 {
            let Some(pointer) = address.checked_add(index * 8) else {
                return Err(Fault);
            };
            let slot = match self.cpu.user_read(&self.task.user, pointer, 8) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => return Err(Fault),
                Err(error) => return Err(Internal(error)),
            };
            let value = match read_u64(&slot, 0) {
                Ok(value) => value,
                Err(fault) => return Err(Internal(fault.into())),
            };
            if value == 0 {
                return Ok(result);
            }
            match self.cpu.user_string(&self.task.user, value, *remaining) {
                Ok(UserString::Value(bytes)) => {
                    *remaining -= bytes.len() + 1;
                    result.push(bytes);
                }
                Ok(UserString::Fault) => return Err(Fault),
                Ok(UserString::TooLong) => return Err(TooLarge),
                Err(error) => return Err(Internal(error)),
            }
        }
        Err(TooLarge)
    }

    pub(super) fn check_zeroed_user(&mut self, address: u64, count: u64) -> KernelResult<u64> {
        let Ok(count) = usize::try_from(count) else {
            return Ok(-14i64 as u64); // EFAULT
        };
        let bytes = self.cpu.user_read(&self.task.user, address, count)?;
        Ok(bytes.map_or(-14i64 as u64, |bytes| {
            u64::from(bytes.iter().all(|&byte| byte == 0))
        }))
    }

    pub(super) fn process_call(
        &mut self,
        memory: &mut [u8],
        call: &str,
        args: &[u64],
    ) -> KernelResult<u64> {
        match (call, args) {
            ("copy_process", &[0, 0, node, request]) if node as i32 == -1 => {
                self.copy_process(memory, request)
            }
            ("add_device_randomness", &[0, 0]) => Ok(0),
            ("get_task_pid", &[task, 0]) if self.threads.pending_token(task) => Ok(task),
            ("get_task_pid", &[task, PIDTYPE_PGID]) if task == self.task.current_task => Ok(self
                .task
                .rootfs
                .jobs
                .borrow()
                .group(self.task.pid)
                .unwrap_or(0)),
            ("pid_vnr", &[pid]) if self.threads.pending_token(pid) => {
                self.threads.starting_tid().map_err(KernelError::Diagnostic)
            }
            ("wake_up_new_task", &[task]) if self.threads.pending_token(task) => {
                self.threads.start()?;
                Ok(0)
            }
            ("get_task_pid", &[task, 0]) => {
                let child = self.pending_child()?;
                ensure!(task == child.start.task, "Invalid guest child task pointer");
                // PID handles only pass through translated code to the callbacks below.
                Ok(child.start.pid)
            }
            ("pid_vnr", &[pid]) => {
                ensure!(
                    pid == self.pending_child()?.start.pid,
                    "Invalid guest child PID handle"
                );
                Ok(pid)
            }
            ("task_active_pid_ns", &[task]) => {
                let parent = read_u64(
                    memory,
                    self.task.current_task + fork::TASK_STRUCT_FIELD_59 as u64,
                )?;
                ensure!(
                    task != 0 && task == parent,
                    "Invalid guest PID namespace lookup"
                );
                Ok(self.pid_namespace)
            }
            ("pid_nr_ns", &[pid, namespace]) => {
                ensure!(
                    pid == self.pending_child()?.start.pid && namespace == self.pid_namespace,
                    "Invalid guest namespaced PID lookup"
                );
                Ok(pid)
            }
            ("wake_up_new_task", &[task]) => {
                let pid = self
                    .pending_child
                    .or_invariant("Missing guest child to wake")?;
                let child = self
                    .children
                    .get_mut(&pid)
                    .or_invariant("Missing guest child to wake")?;
                ensure!(
                    task == child.start.task && matches!(child.state, ChildState::Created),
                    "Invalid new guest task"
                );
                child.state = ChildState::Runnable;
                Ok(0)
            }
            ("__init_swait_queue_head", &[_, _, _]) => Ok(0),
            ("wait_for_completion_state", &[completion, 8450]) => {
                let child = self.pending_child()?;
                ensure!(
                    child.start.vfork
                        && matches!(child.state, ChildState::Runnable)
                        && read_u64(memory, child.start.task + fork::TASK_STRUCT_FIELD_68 as u64)?
                            == completion,
                    "Unexpected guest vfork completion"
                );
                // The CPU driver runs the queued child before resuming the guest parent.
                Ok(0)
            }
            ("pidfd_get_pid", &[fd, flags]) => {
                let Some(handle) = self.pidfd(fd as u32) else {
                    return Ok(-9i64 as u64); // EBADF
                };
                // A reaped job must never match a later job with the same PID.
                if !handle.attached() {
                    return Ok(-10i64 as u64); // ECHILD
                }
                write_u32(
                    memory,
                    flags,
                    if handle.nonblocking.get() {
                        O_NONBLOCK
                    } else {
                        0
                    },
                )?;
                Ok(handle.pid)
            }
            ("find_get_pid", &[pid]) => Ok(
                if self.children.contains_key(&pid)
                    || self.task.rootfs.jobs.borrow().group_exists(pid)
                {
                    pid
                } else {
                    0
                },
            ),
            ("put_pid", &[_]) => Ok(0),
            ("do_wait", &[options]) => self.wait_for_child(memory, options),
            _ => bail!("Unsupported guest process operation {call}({args:?})"),
        }
    }

    fn pending_child(&self) -> Result<&ChildProcess, DiagnosticError> {
        self.pending_child
            .and_then(|pid| self.children.get(&pid))
            .or_invariant("Missing pending guest child")
    }

    fn copy_process(&mut self, memory: &mut [u8], request: u64) -> KernelResult<u64> {
        let flags = read_u64(memory, request)?;
        let signal = read_u32(memory, request + fork::KERNEL_CLONE_ARGS_FIELD_5 as u64)?;
        let kind = match clone_kind(flags, signal) {
            Ok(kind) => kind,
            Err(CloneError::Invalid) => return Ok(-22i64 as u64), // EINVAL
            Err(CloneError::Unsupported) => return Ok(-95i64 as u64), // EOPNOTSUPP
        };
        // IDs remain monotonic until the guest can recycle them without
        // confusing outstanding references to exited tasks.
        if self.next_pid.get() >= PID_MAX {
            return Ok(-11i64 as u64); // EAGAIN
        }
        let vfork = match kind {
            CloneKind::Thread => return self.copy_thread(memory, request, flags),
            CloneKind::Process => false,
            CloneKind::Vfork => true,
        };
        // Only the Rust CPU can transfer a live address space. The
        // diagnostic engine can still snapshot a suspended vfork parent.
        let share_vm = flags & CLONE_VM != 0;
        if share_vm && !vfork && !self.cpu.supports_shared_vm() {
            return Ok(-95i64 as u64);
        }
        let Some(task) = self.child_task else {
            return Ok(-11i64 as u64);
        };
        ensure!(
            self.pending_child.is_none(),
            "Guest process creation already in progress"
        );
        let stack = read_u64(memory, request + fork::KERNEL_CLONE_ARGS_FIELD_7 as u64)?;
        let child_tid = read_u64(memory, request + fork::KERNEL_CLONE_ARGS_FIELD_2 as u64)?;
        let pidfd = if flags & CLONE_PIDFD != 0 {
            let address = read_u64(memory, request + fork::KERNEL_CLONE_ARGS_FIELD_1 as u64)?;
            let Some(fd) = self.free_fd(memory)? else {
                return Ok(-24i64 as u64); // EMFILE
            };
            Some((address, fd))
        } else {
            None
        };
        let pid = self.next_pid.get();
        self.next_pid.set(pid + 1);
        write_u32(memory, task + fork::TASK_STRUCT_FIELD_4 as u64, 1)?;
        self.children.insert(
            pid,
            ChildProcess {
                parent_tid: self.threads.tid(),
                start: ChildStart {
                    pid,
                    task,
                    stack,
                    vfork,
                    share_vm,
                    clear_sighand: flags & CLONE_CLEAR_SIGHAND != 0,
                    share_undo: flags & CLONE_SYSVSEM != 0,
                    share_files: flags & CLONE_FILES != 0,
                    pidfd,
                    exit_signal: signal as u8,
                    set_child_tid: if flags & CLONE_CHILD_SETTID != 0 {
                        child_tid
                    } else {
                        0
                    },
                    clear_child_tid: if flags & CLONE_CHILD_CLEARTID != 0 {
                        child_tid
                    } else {
                        0
                    },
                },
                state: ChildState::Created,
                job_event: None,
                usage: ResourceUsage::default(),
            },
        );
        self.pending_child = Some(pid);
        Ok(task)
    }

    fn wait_for_child(&mut self, memory: &mut [u8], options: u64) -> KernelResult<u64> {
        let kind = read_u32(memory, options + exit::WAIT_OPTS_FIELD_0 as u64)?;
        let flags = read_u32(memory, options + exit::WAIT_OPTS_FIELD_1 as u64)?;
        let pid = read_u64(memory, options + exit::WAIT_OPTS_FIELD_2 as u64)?;
        ensure!(
            flags & (WEXITED | WUNTRACED | WCONTINUED) != 0
                && matches!(kind, PIDTYPE_PID | PIDTYPE_PGID | PIDTYPE_MAX),
            "Unsupported guest child wait options"
        );

        let event = match self.child_event(kind, pid, flags) {
            Ok(Some(event)) => event,
            Ok(None) => {
                self.waiting = flags & WNOHANG == 0;
                return Ok(0);
            }
            Err(e) => return Ok(-i64::from(e) as u64),
        };
        let info = read_u64(memory, options + exit::WAIT_OPTS_FIELD_3 as u64)?;
        if info == 0 {
            write_u32(
                memory,
                options + exit::WAIT_OPTS_FIELD_4 as u64,
                event.status,
            )?;
        } else {
            let (code, status) = event.info();
            write_u32(
                memory,
                info + exit::WAITID_INFO_FIELD_0 as u64,
                event.pid as u32,
            )?;
            write_u32(memory, info + exit::WAITID_INFO_FIELD_1 as u64, event.uid)?;
            write_u32(memory, info + exit::WAITID_INFO_FIELD_2 as u64, status)?;
            write_u32(memory, info + exit::WAITID_INFO_FIELD_3 as u64, code)?;
        }
        let ru = read_u64(memory, options + exit::WAIT_OPTS_FIELD_5 as u64)?;
        if ru != 0 {
            destination(memory, ru, exit::RUSAGE_SIZE)?.copy_from_slice(&event.usage.encode()?);
        }
        if flags & WNOWAIT == 0 {
            self.consume_child_event(&event)?;
        }
        Ok(event.pid)
    }

    // Use the same selection and accounting for Linux's translated wait4
    // and waitid. A peek must not consume a notification or child usage.
    fn child_event(&self, kind: u64, pid: u64, flags: u64) -> Result<Option<ChildEvent>, i32> {
        const WCLONE: u64 = 0x80000000;
        const WALL: u64 = 0x40000000;
        let jobs = self.task.rootfs.jobs.borrow();
        let mut matching = self
            .children
            .values()
            .filter(|child| flags & WNOTHREAD == 0 || child.parent_tid == self.threads.tid())
            .filter(|child| {
                // A clone without SIGCHLD needs __WCLONE until a successful exec.
                flags & WALL != 0
                    || (jobs.exit_signal(child.start.pid) != Some(SIGCHLD)) == (flags & WCLONE != 0)
            })
            .filter(|child| flags & WEXITED != 0 || !matches!(child.state, ChildState::Zombie(_)))
            .filter(|child| match kind {
                PIDTYPE_MAX => true,
                PIDTYPE_PGID => jobs.group(child.start.pid) == Ok(pid),
                _ => pid == child.start.pid,
            })
            .peekable();
        if matching.peek().is_none() {
            return Err(10); // ECHILD
        }
        Ok(matching.find_map(|child| {
            let pid = child.start.pid;
            let (status, exited) = match child.state {
                ChildState::Zombie(exit) if flags & WEXITED != 0 => {
                    (exit.wait_status(), Some(exit))
                }
                _ => {
                    let status = child.job_event?;
                    let flag = if status == 0xffff {
                        WCONTINUED
                    } else {
                        WUNTRACED
                    };
                    if flags & flag == 0 {
                        return None;
                    }
                    (status, None)
                }
            };
            Some(ChildEvent {
                pid,
                uid: jobs.real_uid(pid).unwrap_or(0),
                status,
                exited,
                usage: child.usage,
            })
        }))
    }

    fn consume_child_event(&mut self, event: &ChildEvent) -> Result<(), DiagnosticError> {
        if let Some(exited) = event.exited {
            self.reaped_usage = self.reaped_usage.combined(event.usage);
            self.reaped_status = Some(exited.shell_status());
            self.children.remove(&event.pid);
            self.task.rootfs.jobs.borrow_mut().reap(event.pid);
        } else {
            self.children
                .get_mut(&event.pid)
                .or_invariant("Missing notified child")?
                .job_event = None;
        }
        Ok(())
    }
}

#[test]
fn clone_validation_separates_invalid_and_unsupported_flags() {
    let thread = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD;
    for invalid in [
        CLONE_THREAD,
        CLONE_SIGHAND,
        CLONE_PIDFD | CLONE_DETACHED,
        CLONE_FS | CLONE_NEWNS,
        CLONE_FS | CLONE_NEWUSER,
        thread | CLONE_NEWUSER,
        thread | CLONE_NEWPID,
    ] {
        assert!(matches!(clone_kind(invalid, 0), Err(CloneError::Invalid)));
    }
    // File tables can be private, but separate cwd and umask are not supported yet.
    assert!(matches!(
        clone_kind(thread, 0),
        Err(CloneError::Unsupported)
    ));
    assert!(matches!(
        clone_kind(thread | CLONE_FS, 0),
        Ok(CloneKind::Thread)
    ));
    assert!(matches!(
        clone_kind(thread | CLONE_FS | CLONE_FILES, 0),
        Ok(CloneKind::Thread)
    ));
    assert!(matches!(
        clone_kind(CLONE_VM | CLONE_VFORK, u64::from(SIGCHLD)),
        Ok(CloneKind::Vfork)
    ));
    assert!(matches!(clone_kind(0, 0), Ok(CloneKind::Process)));
}
