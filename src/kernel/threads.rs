use crate::diagnostic::Required as _;
use crate::diagnostic::{DiagnosticError, ensure};
use crate::guest::memory::KernelMemoryError;
use crate::kernel::KernelResult;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::super::{CpuEvent, Registers};
use super::{
    PollWait, SyscallContext, arch, fork, futex, read_u32, read_u64, signal, write_u32, write_u64,
};
use crate::kernel::futex_wait::FutexWait;

use super::process_syscalls::{
    CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES, CLONE_SETTLS, CLONE_SYSVSEM,
};

const SS_DISABLE: u32 = 2;

#[derive(Default)]
struct ThreadAttributes {
    personality: u32,
    clear_child_tid: u64,
    robust_list: u64,
    blocked: u64,
    alt_stack_pointer: u64,
    alt_stack_size: u64,
    alt_stack_flags: u32,
}

impl ThreadAttributes {
    // Translated syscalls use a task_struct in the process's kernel workspace.
    // Swap the per-thread fields that these syscalls access.
    fn read(memory: &[u8], task: u64) -> Result<Self, KernelMemoryError> {
        Ok(Self {
            personality: read_u32(memory, task + arch::TASK_STRUCT_FIELD_50 as u64)? as u32,
            clear_child_tid: read_u64(memory, task + fork::TASK_STRUCT_FIELD_70 as u64)?,
            robust_list: read_u64(memory, task + futex::TASK_STRUCT_FIELD_124 as u64)?,
            blocked: read_u64(memory, task + signal::TASK_STRUCT_FIELD_95 as u64)?,
            alt_stack_pointer: read_u64(memory, task + signal::TASK_STRUCT_FIELD_99 as u64)?,
            alt_stack_size: read_u64(memory, task + signal::TASK_STRUCT_FIELD_100 as u64)?,
            alt_stack_flags: read_u32(memory, task + signal::TASK_STRUCT_FIELD_101 as u64)? as u32,
        })
    }

    fn write(self, memory: &mut [u8], task: u64) -> Result<(), KernelMemoryError> {
        write_u32(
            memory,
            task + arch::TASK_STRUCT_FIELD_50 as u64,
            self.personality,
        )?;
        write_u64(
            memory,
            task + fork::TASK_STRUCT_FIELD_70 as u64,
            self.clear_child_tid,
        )?;
        write_u64(
            memory,
            task + futex::TASK_STRUCT_FIELD_124 as u64,
            self.robust_list,
        )?;
        write_u64(
            memory,
            task + signal::TASK_STRUCT_FIELD_95 as u64,
            self.blocked,
        )?;
        write_u64(
            memory,
            task + signal::TASK_STRUCT_FIELD_99 as u64,
            self.alt_stack_pointer,
        )?;
        write_u64(
            memory,
            task + signal::TASK_STRUCT_FIELD_100 as u64,
            self.alt_stack_size,
        )?;
        write_u32(
            memory,
            task + signal::TASK_STRUCT_FIELD_101 as u64,
            self.alt_stack_flags,
        )?;
        Ok(())
    }
}

struct ThreadStart {
    file_table: u32,
    share_undo: bool,
    tid: u64,
    stack: u64,
    tls: Option<u64>,
    set_child_tid: u64,
    attributes: ThreadAttributes,
    runnable: bool,
}

pub(in super::super) enum ThreadStop {
    // A preempted thread rotates immediately instead of continuing its syscall run.
    Ready { preempted: bool },
    Retry(Box<CpuEvent>, PollWait),
    Futex(FutexWait),
    Vfork(u64),
    Linger(super::LingerWait),
    Complete(u64),
}

impl ThreadStop {
    pub(in super::super) fn parked(&self) -> bool {
        matches!(self, Self::Futex(_) | Self::Vfork(_))
    }

    pub(super) fn state(&self) -> ThreadState {
        match self {
            Self::Retry(..) | Self::Linger(_) | Self::Vfork(_) => ThreadState::Sleeping,
            Self::Futex(_) => ThreadState::Futex,
            Self::Ready { .. } | Self::Complete(_) => ThreadState::Running,
        }
    }

    pub(in super::super) fn wait(&self) -> PollWait {
        match self {
            Self::Futex(wait) => PollWait {
                deadline: wait.deadline(),
                ..PollWait::default()
            },
            Self::Retry(_, wait) => *wait,
            Self::Linger(wait) => PollWait {
                deadline: Some(wait.deadline),
                ..PollWait::default()
            },
            _ => PollWait::default(),
        }
    }

    pub(in super::super) fn expire(&mut self, now: Instant) {
        if let Self::Futex(wait) = self {
            if let Some(index) = wait.woken_index() {
                *self = Self::Complete(u64::from(index));
            } else if wait.deadline().is_some_and(|deadline| now >= deadline) {
                *self = Self::Complete(-110i64 as u64);
            }
        }
    }
}

struct SuspendedThread {
    tid: u64,
    registers: Registers,
    attributes: ThreadAttributes,
    stop: ThreadStop,
    controls: ThreadControls,
    user_time: Duration,
    system_time: Duration,
}

pub(super) const TASK_COMM_LEN: usize = 16;

#[derive(Clone, Copy, Default)]
pub(in super::super) struct ThreadControls {
    pub(super) file_table: u32,
    pub(super) name: [u8; TASK_COMM_LEN],
    pub(in super::super) started: Duration,
    pub(in super::super) no_new_privileges: bool,
    pub(in super::super) keep_capabilities: bool,
    pub(in super::super) parent_death_signal: u8,
}

#[derive(Clone, Copy)]
pub(super) enum ThreadState {
    Running,
    Sleeping,
    Futex,
    Stopped,
    Zombie,
}

#[derive(Clone, Copy)]
pub(super) struct ThreadInfo {
    pub(super) tid: u64,
    pub(super) controls: ThreadControls,
    pub(super) state: ThreadState,
    pub(super) user_time: Duration,
    pub(super) system_time: Duration,
}

impl ThreadControls {
    pub(in super::super) fn set_name(&mut self, name: &[u8]) {
        let len = name.len().min(TASK_COMM_LEN - 1);
        self.name[..len].copy_from_slice(&name[..len]);
        self.name[len..].fill(0);
    }
}

pub(in super::super) struct Threads {
    tid: u64,
    token: u64,
    starting: Option<ThreadStart>,
    suspended: VecDeque<SuspendedThread>,
    exited_leader: Option<Box<ThreadInfo>>,
    pub(super) waiting: Option<FutexWait>,
    pub(in super::super) controls: ThreadControls,
    // Keep user and system time separate across thread switches. CPU clocks
    // need their sum, while resource usage and procfs report both values.
    pub(in super::super) user_time: Duration,
    pub(in super::super) system_time: Duration,
    pub(in super::super) process_user_time: Duration,
    pub(in super::super) process_system_time: Duration,
}

impl Threads {
    pub(super) fn new(tid: u64, token: u64) -> Self {
        Self {
            tid,
            token,
            starting: None,
            suspended: VecDeque::new(),
            exited_leader: None,
            waiting: None,
            controls: ThreadControls::default(),
            user_time: Duration::ZERO,
            system_time: Duration::ZERO,
            process_user_time: Duration::ZERO,
            process_system_time: Duration::ZERO,
        }
    }

    // Account for each slice once. Only clock queries and finite CPU
    // limits need the sum of time in user and kernel code.
    pub(super) fn process_cpu_time(&self) -> Duration {
        self.process_user_time + self.process_system_time
    }

    pub(in super::super) fn tid(&self) -> u64 {
        self.tid
    }

    pub(super) fn shares_files(&self) -> bool {
        self.suspended
            .iter()
            .any(|thread| thread.controls.file_table == self.controls.file_table)
    }

    pub(super) fn file_table(&self, tid: u64) -> Option<u32> {
        if tid == self.tid {
            return Some(self.controls.file_table);
        }
        self.suspended
            .iter()
            .find(|t| t.tid == tid)
            .map(|t| t.controls.file_table)
    }

    pub(in super::super) fn finish_vfork(&mut self, active: &mut ThreadStop, pid: u64) {
        // A sibling may have exec'd while the child was running. In that
        // case the original caller no longer exists and nobody is waiting.
        for stop in std::iter::once(active).chain(self.suspended.iter_mut().map(|t| &mut t.stop)) {
            if matches!(stop, ThreadStop::Vfork(child) if *child == pid) {
                *stop = ThreadStop::Complete(pid);
                break;
            }
        }
    }

    pub(super) fn recipient(
        &self,
        active: &ThreadStop,
        owner: u64,
        blocked: u64,
        bit: u64,
    ) -> Option<u64> {
        if !matches!(active, ThreadStop::Vfork(_))
            && (owner == 0 || owner == self.tid)
            && blocked & bit == 0
        {
            return Some(self.tid);
        }
        self.suspended
            .iter()
            .find(|t| {
                !matches!(t.stop, ThreadStop::Vfork(_))
                    && (owner == 0 || owner == t.tid)
                    && t.attributes.blocked & bit == 0
            })
            .map(|t| t.tid)
    }

    pub(super) fn pending_token(&self, token: u64) -> bool {
        self.starting.is_some() && self.token == token
    }

    pub(super) fn starting_tid(&self) -> Result<u64, DiagnosticError> {
        self.starting
            .as_ref()
            .map(|thread| thread.tid)
            .or_invariant("Missing guest thread")
    }

    pub(super) fn start(&mut self) -> Result<(), DiagnosticError> {
        let thread = self
            .starting
            .as_mut()
            .or_invariant("Missing guest thread")?;
        ensure!(!thread.runnable, "Guest thread already started");
        thread.runnable = true;
        Ok(())
    }

    pub(in super::super) fn count(&self) -> usize {
        self.suspended.len() + 1
    }

    pub(in super::super) fn running_siblings(&self) -> usize {
        self.suspended
            .iter()
            .filter(|thread| matches!(thread.stop.state(), ThreadState::Running))
            .count()
    }

    pub(in super::super) fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        std::iter::once(self.tid).chain(self.suspended.iter().map(|thread| thread.tid))
    }

    pub(super) fn suspended_robust_lists(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.suspended
            .iter()
            .map(|thread| (thread.tid, thread.attributes.robust_list))
    }

    pub(super) fn info(&self, tid: u64) -> Option<ThreadInfo> {
        if tid == self.tid {
            return Some(ThreadInfo {
                tid,
                controls: self.controls,
                state: ThreadState::Running,
                user_time: self.user_time,
                system_time: self.system_time,
            });
        }
        self.suspended
            .iter()
            .find(|thread| thread.tid == tid)
            .map(|thread| ThreadInfo {
                tid,
                controls: thread.controls,
                state: thread.stop.state(),
                user_time: thread.user_time,
                system_time: thread.system_time,
            })
            .or_else(|| {
                self.exited_leader
                    .as_deref()
                    .filter(|leader| leader.tid == tid)
                    .copied()
            })
    }

    pub(in super::super) fn parent_death_signals(&self) -> impl Iterator<Item = u8> + '_ {
        std::iter::once(self.controls.parent_death_signal)
            .chain(
                self.suspended
                    .iter()
                    .map(|thread| thread.controls.parent_death_signal),
            )
            .filter(|&number| number != 0)
    }

    pub(in super::super) fn has_runnable(&self) -> bool {
        self.suspended.iter().any(|thread| !thread.stop.parked())
    }

    pub(in super::super) fn take_wait(&mut self) -> Option<FutexWait> {
        self.waiting.take()
    }

    pub(in super::super) fn collect_waits(&self, wait: &mut PollWait) {
        for thread in &self.suspended {
            wait.include(thread.stop.wait());
        }
    }

    pub(in super::super) fn expire_and_count_runnable(&mut self, now: Instant) -> usize {
        let mut count = 0;
        for thread in &mut self.suspended {
            thread.stop.expire(now);
            count += usize::from(!thread.stop.parked());
        }
        count
    }
}

impl SyscallContext<'_, '_> {
    pub(super) fn copy_thread(
        &mut self,
        memory: &[u8],
        request: u64,
        flags: u64,
    ) -> KernelResult<u64> {
        ensure!(
            self.threads.starting.is_none(),
            "Guest thread creation already in progress"
        );
        let stack = read_u64(memory, request + fork::KERNEL_CLONE_ARGS_FIELD_7 as u64)?;
        let tls = if flags & CLONE_SETTLS != 0 {
            Some(read_u64(
                memory,
                request + fork::KERNEL_CLONE_ARGS_FIELD_9 as u64,
            )?)
        } else {
            None
        };
        let child_tid = read_u64(memory, request + fork::KERNEL_CLONE_ARGS_FIELD_2 as u64)?;
        let attributes = ThreadAttributes {
            personality: read_u32(
                memory,
                self.task.current_task + arch::TASK_STRUCT_FIELD_50 as u64,
            )? as u32,
            blocked: read_u64(
                memory,
                self.task.current_task + signal::TASK_STRUCT_FIELD_95 as u64,
            )?,
            clear_child_tid: if flags & CLONE_CHILD_CLEARTID != 0 {
                child_tid
            } else {
                0
            },
            alt_stack_flags: SS_DISABLE,
            ..ThreadAttributes::default()
        };
        let file_table = if flags & CLONE_FILES != 0 {
            self.threads.controls.file_table
        } else {
            match self.copy_file_table(None) {
                Ok(id) => id,
                Err(super::descriptors::CopyTableError::Guest(code)) => {
                    return Ok(-i64::from(code) as u64);
                }
                Err(super::descriptors::CopyTableError::Invalid(error)) => return Err(error.into()),
            }
        };
        let tid = self.next_pid.get();
        self.next_pid.set(tid + 1);
        self.threads.starting = Some(ThreadStart {
            file_table,
            share_undo: flags & CLONE_SYSVSEM != 0,
            tid,
            stack,
            tls,
            attributes,
            set_child_tid: if flags & CLONE_CHILD_SETTID != 0 {
                child_tid
            } else {
                0
            },
            runnable: false,
        });
        Ok(self.threads.token)
    }

    pub(in super::super) fn install_thread(&mut self, result: u64) -> KernelResult<()> {
        let Some(thread) = self.threads.starting.take() else {
            return Ok(());
        };
        ensure!(
            thread.runnable && thread.tid == result,
            "Linux did not return the scheduled TID"
        );
        let mut registers = self.cpu.save_registers()?;
        registers.x[0] = 0;
        if thread.stack != 0 {
            registers.sp = thread.stack;
        }
        if let Some(tls) = thread.tls {
            registers.tpidr_el0 = tls;
        }
        if thread.set_child_tid != 0 {
            self.cpu.user_write(
                &mut self.task.user,
                thread.set_child_tid,
                &(thread.tid as u32).to_le_bytes(),
            )?;
        }
        if thread.share_undo {
            self.share_thread_undo(thread.tid);
        }
        self.threads.suspended.push_back(SuspendedThread {
            tid: thread.tid,
            registers,
            attributes: thread.attributes,
            stop: ThreadStop::Ready { preempted: false },
            controls: ThreadControls {
                file_table: thread.file_table,
                parent_death_signal: 0,
                started: self.clocks.elapsed(),
                ..self.threads.controls
            },
            user_time: Duration::ZERO,
            system_time: Duration::ZERO,
        });
        self.task
            .rootfs
            .jobs
            .borrow_mut()
            .start_thread(self.task.pid, thread.tid);
        Ok(())
    }

    pub(in super::super) fn switch_thread(
        &mut self,
        memory: &mut [u8],
        stop: &mut ThreadStop,
        exiting: bool,
    ) -> KernelResult<bool> {
        let next = self
            .threads
            .suspended
            .iter()
            .position(|thread| !thread.stop.parked());
        let next = if exiting { next.or(Some(0)) } else { next };
        let Some(index) = next else { return Ok(false) };
        self.activate_thread(memory, stop, index, exiting)?;
        Ok(true)
    }

    // A signal can interrupt a futex wait. Preserve the original stop until
    // enter_signal constructs the interrupted thread's return context.
    pub(super) fn activate_recipient(
        &mut self,
        memory: &mut [u8],
        stop: &mut ThreadStop,
        tid: u64,
    ) -> KernelResult<()> {
        if self.threads.tid != tid {
            let index = self
                .threads
                .suspended
                .iter()
                .position(|t| t.tid == tid)
                .or_invariant("Missing signal recipient")?;
            self.activate_thread(memory, stop, index, false)?;
        }
        Ok(())
    }

    fn activate_thread(
        &mut self,
        memory: &mut [u8],
        stop: &mut ThreadStop,
        index: usize,
        exiting: bool,
    ) -> KernelResult<()> {
        let thread = self
            .threads
            .suspended
            .remove(index)
            .or_invariant("Missing suspended guest thread")?;
        if exiting {
            self.semaphores.exit(self.threads.tid);
            self.task
                .rootfs
                .jobs
                .borrow_mut()
                .exit_thread(self.task.pid, self.threads.tid);
        }
        let task = self.task.current_task;
        let previous = std::mem::replace(stop, thread.stop);
        let attributes = ThreadAttributes::read(memory, task)?;
        if exiting && self.threads.tid == self.task.pid {
            // The group is still alive even though its leader is no longer scheduled.
            self.threads.exited_leader = Some(Box::new(ThreadInfo {
                tid: self.task.pid,
                controls: self.threads.controls,
                state: ThreadState::Zombie,
                user_time: self.threads.user_time,
                system_time: self.threads.system_time,
            }));
        } else if !exiting {
            self.threads.suspended.push_back(SuspendedThread {
                tid: self.threads.tid,
                registers: self.cpu.save_registers()?,
                attributes,
                stop: previous,
                controls: self.threads.controls,
                user_time: self.threads.user_time,
                system_time: self.threads.system_time,
            });
        }
        thread.attributes.write(memory, task)?;
        if thread.controls.file_table != self.threads.controls.file_table {
            self.switch_file_table(
                thread.controls.file_table,
                exiting && !self.threads.shares_files(),
            )?;
        }
        self.threads.tid = thread.tid;
        self.threads.controls = thread.controls;
        self.threads.user_time = thread.user_time;
        self.threads.system_time = thread.system_time;
        self.cpu.restore_registers(
            &thread.registers,
            !matches!(*stop, ThreadStop::Ready { .. }),
        )?;
        Ok(())
    }

    pub(in super::super) fn clear_thread_tid(&mut self, memory: &[u8]) -> KernelResult<()> {
        let address = read_u64(
            memory,
            self.task.current_task + fork::TASK_STRUCT_FIELD_70 as u64,
        )?;
        self.clear_tid(address)
    }

    pub(in super::super) fn clear_sibling_tids(&mut self) -> KernelResult<()> {
        // During exec the caller still holds the old mm while its siblings
        // exit. Their clear_child_tid words can be shared with other processes.
        for index in 0..self.threads.suspended.len() {
            self.clear_tid(self.threads.suspended[index].attributes.clear_child_tid)?;
        }
        Ok(())
    }

    fn clear_tid(&mut self, address: u64) -> KernelResult<()> {
        if address != 0 {
            self.cpu
                .user_write(&mut self.task.user, address, &0u32.to_le_bytes())?;
            self.wake_futex(address, 1);
        }
        Ok(())
    }
}

#[test]
fn a_scheduler_scan_only_counts_ready_threads_and_due_futexes() -> anyhow::Result<()> {
    use super::CpuProbe;

    let table = std::rc::Rc::new(crate::kernel::futex_wait::Futexes::default());
    let key = crate::kernel::futex_wait::FutexKey::Private {
        space: 1,
        address: 16,
    };
    let mut cpu = CpuProbe::rust_with_limit(64 * 1024 * 1024);
    cpu.boot(0, 0)?;
    let mut threads = Threads::new(1, 0);
    let now = Instant::now();
    for (tid, deadline) in [
        (2, None),
        (3, Some(now)),
        (4, Some(now + Duration::from_secs(1))),
    ] {
        threads.suspended.push_back(SuspendedThread {
            tid,
            registers: cpu.save_registers()?,
            attributes: ThreadAttributes::default(),
            stop: ThreadStop::Futex(table.register(key, u32::MAX, deadline)),
            controls: ThreadControls::default(),
            user_time: Duration::ZERO,
            system_time: Duration::ZERO,
        });
    }
    assert_eq!(threads.expire_and_count_runnable(now), 1);
    threads.suspended[0].stop = ThreadStop::Ready { preempted: false };
    assert_eq!(threads.expire_and_count_runnable(now), 2);
    assert_eq!(
        threads.expire_and_count_runnable(now + Duration::from_secs(1)),
        3
    );
    Ok(())
}
