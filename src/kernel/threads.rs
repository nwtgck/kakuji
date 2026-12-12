use std::collections::VecDeque;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, ensure};

use super::super::{CpuEvent, Registers};
use super::{
    PollWait, SyscallContext, fork, futex, read_u32, read_u64, signal, write_u32, write_u64,
};
use crate::kernel::futex_wait::{SharedFutexKey, SharedFutexWait};

const CLONE_VM: u64 = 0x100;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_SIGHAND: u64 = 0x800;
pub(super) const CLONE_THREAD: u64 = 0x10000;
const CLONE_SYSVSEM: u64 = 0x40000;
const CLONE_SETTLS: u64 = 0x80000;
pub(super) const CLONE_PARENT_SETTID: u64 = 0x100000;
pub(super) const CLONE_CHILD_CLEARTID: u64 = 0x200000;
const CLONE_DETACHED: u64 = 0x400000;
pub(super) const CLONE_CHILD_SETTID: u64 = 0x1000000;
const SS_DISABLE: u32 = 2;

#[derive(Default)]
struct ThreadAttributes {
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
    fn read(memory: &[u8], task: u64) -> anyhow::Result<Self> {
        Ok(Self {
            clear_child_tid: read_u64(memory, task + fork::TASK_STRUCT_FIELD_70 as u64)?,
            robust_list: read_u64(memory, task + futex::TASK_STRUCT_FIELD_124 as u64)?,
            blocked: read_u64(memory, task + signal::TASK_STRUCT_FIELD_95 as u64)?,
            alt_stack_pointer: read_u64(memory, task + signal::TASK_STRUCT_FIELD_99 as u64)?,
            alt_stack_size: read_u64(memory, task + signal::TASK_STRUCT_FIELD_100 as u64)?,
            alt_stack_flags: read_u32(memory, task + signal::TASK_STRUCT_FIELD_101 as u64)? as u32,
        })
    }

    fn write(self, memory: &mut [u8], task: u64) -> anyhow::Result<()> {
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
    tid: u64,
    stack: u64,
    tls: Option<u64>,
    set_child_tid: u64,
    attributes: ThreadAttributes,
    runnable: bool,
}

pub(in super::super) struct FutexWait {
    address: u64,
    bitset: u32,
    deadline: Option<Instant>,
    shared: Option<SharedFutexWait>,
}

pub(in super::super) enum ThreadStop {
    // A preempted thread rotates immediately instead of continuing its syscall run.
    Ready { preempted: bool },
    Retry(Box<CpuEvent>, PollWait),
    Futex(FutexWait),
    Complete(u64),
}

impl ThreadStop {
    pub(super) fn state(&self) -> ThreadState {
        match self {
            Self::Retry(..) | Self::Futex(_) => ThreadState::Sleeping,
            Self::Ready { .. } | Self::Complete(_) => ThreadState::Running,
        }
    }

    pub(in super::super) fn wait(&self) -> PollWait {
        match self {
            Self::Futex(wait) => PollWait {
                deadline: wait.deadline,
                ..PollWait::default()
            },
            Self::Retry(_, wait) => *wait,
            _ => PollWait::default(),
        }
    }

    pub(in super::super) fn expire(&mut self, now: Instant) {
        if let Self::Futex(wait) = self {
            if wait.shared.as_ref().is_some_and(SharedFutexWait::woken) {
                *self = Self::Complete(0);
            } else if wait.deadline.is_some_and(|deadline| now >= deadline) {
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
    cpu_time: Duration,
    system_time: Duration,
}

pub(super) const TASK_COMM_LEN: usize = 16;

#[derive(Clone, Copy, Default)]
pub(in super::super) struct ThreadControls {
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
    Stopped,
    Zombie,
}

#[derive(Clone, Copy)]
pub(super) struct ThreadInfo {
    pub(super) tid: u64,
    pub(super) controls: ThreadControls,
    pub(super) state: ThreadState,
    pub(super) cpu_time: Duration,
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
    waiting: Option<FutexWait>,
    pub(in super::super) controls: ThreadControls,
    // CPU clocks hold totals. Keep the measured syscall portion separate
    // for resource usage and procfs, including across thread switches.
    pub(in super::super) cpu_time: Duration,
    pub(in super::super) system_time: Duration,
    pub(in super::super) process_cpu_time: Duration,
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
            cpu_time: Duration::ZERO,
            system_time: Duration::ZERO,
            process_cpu_time: Duration::ZERO,
            process_system_time: Duration::ZERO,
        }
    }

    pub(in super::super) fn tid(&self) -> u64 {
        self.tid
    }

    pub(super) fn recipient(&self, owner: u64, blocked: u64, bit: u64) -> Option<u64> {
        if (owner == 0 || owner == self.tid) && blocked & bit == 0 {
            return Some(self.tid);
        }
        self.suspended
            .iter()
            .find(|t| (owner == 0 || owner == t.tid) && t.attributes.blocked & bit == 0)
            .map(|t| t.tid)
    }

    pub(super) fn pending_token(&self, token: u64) -> bool {
        self.starting.is_some() && self.token == token
    }

    pub(super) fn starting_tid(&self) -> anyhow::Result<u64> {
        Ok(self.starting.as_ref().context("Missing guest thread")?.tid)
    }

    pub(super) fn start(&mut self) -> anyhow::Result<()> {
        let thread = self.starting.as_mut().context("Missing guest thread")?;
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

    pub(super) fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        std::iter::once(self.tid).chain(self.suspended.iter().map(|thread| thread.tid))
    }

    pub(super) fn info(&self, tid: u64) -> Option<ThreadInfo> {
        if tid == self.tid {
            return Some(ThreadInfo {
                tid,
                controls: self.controls,
                state: ThreadState::Running,
                cpu_time: self.cpu_time,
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
                cpu_time: thread.cpu_time,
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
        self.suspended
            .iter()
            .any(|thread| !matches!(thread.stop, ThreadStop::Futex(_)))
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
            count += usize::from(!matches!(thread.stop, ThreadStop::Futex(_)));
        }
        count
    }

    pub(super) fn wake(&mut self, address: u64, bitset: u32, count: usize) -> u64 {
        self.expire_and_count_runnable(Instant::now());
        let mut woken = 0;
        for thread in &mut self.suspended {
            if woken == count {
                break;
            }
            if let ThreadStop::Futex(wait) = &thread.stop
                && wait.shared.is_none()
                && wait.address == address
                && wait.bitset & bitset != 0
            {
                thread.stop = ThreadStop::Complete(0);
                woken += 1;
            }
        }
        woken as u64
    }
}

impl SyscallContext<'_, '_> {
    pub(super) fn copy_thread(
        &mut self,
        memory: &[u8],
        request: u64,
        flags: u64,
        signal: u64,
    ) -> anyhow::Result<u64> {
        const SHARED: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
        const OPTIONAL: u64 = CLONE_SYSVSEM
            | CLONE_SETTLS
            | CLONE_PARENT_SETTID
            | CLONE_CHILD_CLEARTID
            | CLONE_DETACHED
            | CLONE_CHILD_SETTID;
        ensure!(
            flags & !OPTIONAL == SHARED && signal == 0,
            "Unsupported guest thread clone flags {flags:#x} or exit signal {signal}"
        );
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
        let tid = self.next_pid.get();
        self.next_pid.set(tid + 1);
        self.threads.starting = Some(ThreadStart {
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

    pub(in super::super) fn install_thread(&mut self, result: u64) -> anyhow::Result<()> {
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
        self.threads.suspended.push_back(SuspendedThread {
            tid: thread.tid,
            registers,
            attributes: thread.attributes,
            stop: ThreadStop::Ready { preempted: false },
            controls: ThreadControls {
                parent_death_signal: 0,
                started: self.clocks.elapsed(),
                ..self.threads.controls
            },
            cpu_time: Duration::ZERO,
            system_time: Duration::ZERO,
        });
        Ok(())
    }

    pub(in super::super) fn switch_thread(
        &mut self,
        memory: &mut [u8],
        stop: &mut ThreadStop,
        exiting: bool,
    ) -> anyhow::Result<bool> {
        let next = self
            .threads
            .suspended
            .iter()
            .position(|thread| !matches!(thread.stop, ThreadStop::Futex(_)));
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
    ) -> anyhow::Result<()> {
        if self.threads.tid != tid {
            let index = self
                .threads
                .suspended
                .iter()
                .position(|t| t.tid == tid)
                .context("Missing signal recipient")?;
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
    ) -> anyhow::Result<()> {
        let thread = self
            .threads
            .suspended
            .remove(index)
            .context("Missing suspended guest thread")?;
        if exiting {
            self.task
                .rootfs
                .jobs
                .borrow_mut()
                .drop_thread_signals(self.task.pid, self.threads.tid);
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
                cpu_time: self.threads.cpu_time,
                system_time: self.threads.system_time,
            }));
        } else if !exiting {
            self.threads.suspended.push_back(SuspendedThread {
                tid: self.threads.tid,
                registers: self.cpu.save_registers()?,
                attributes,
                stop: previous,
                controls: self.threads.controls,
                cpu_time: self.threads.cpu_time,
                system_time: self.threads.system_time,
            });
        }
        thread.attributes.write(memory, task)?;
        self.threads.tid = thread.tid;
        self.threads.controls = thread.controls;
        self.threads.cpu_time = thread.cpu_time;
        self.threads.system_time = thread.system_time;
        self.cpu.restore_registers(
            &thread.registers,
            !matches!(*stop, ThreadStop::Ready { .. }),
        )?;
        Ok(())
    }

    pub(in super::super) fn clear_thread_tid(&mut self, memory: &[u8]) -> anyhow::Result<()> {
        let address = read_u64(
            memory,
            self.task.current_task + fork::TASK_STRUCT_FIELD_70 as u64,
        )?;
        if address != 0 {
            self.cpu
                .user_write(&mut self.task.user, address, &0u32.to_le_bytes())?;
            self.wake_futex_waiters(address, u32::MAX, 1, true);
        }
        Ok(())
    }

    pub(super) fn wait_on_futex(
        &mut self,
        address: u64,
        expected: u32,
        bitset: u32,
        timeout: Option<u64>,
        realtime: bool,
        shared: bool,
    ) -> anyhow::Result<u64> {
        if address % 4 != 0 || bitset == 0 {
            return Ok(-22i64 as u64);
        }
        let Some(data) = self.cpu.user_read(&self.task.user, address, 4)? else {
            return Ok(-14i64 as u64);
        };
        if data != expected.to_le_bytes() {
            return Ok(-11i64 as u64);
        }
        let deadline = if let Some(nanos) = timeout {
            let now = Instant::now();
            let clock = if realtime {
                SystemTime::now().duration_since(UNIX_EPOCH)?
            } else {
                self.clocks.elapsed()
            };
            let remaining = Duration::from_nanos(nanos).saturating_sub(clock);
            if remaining.is_zero() {
                return Ok(-110i64 as u64);
            }
            now.checked_add(remaining)
        } else {
            None
        };
        let shared = self.shared_futex_key(address, shared).map(|key| {
            self.task
                .rootfs
                .shared_futexes
                .register(key, bitset, deadline)
        });
        self.threads.waiting = Some(FutexWait {
            address,
            bitset,
            deadline,
            shared,
        });
        Ok(0)
    }

    pub(super) fn wake_futex_waiters(
        &mut self,
        address: u64,
        bitset: u32,
        count: usize,
        shared: bool,
    ) -> u64 {
        if let Some(key) = self.shared_futex_key(address, shared) {
            self.task.rootfs.shared_futexes.wake(key, bitset, count)
        } else {
            self.threads.wake(address, bitset, count)
        }
    }

    fn shared_futex_key(&self, address: u64, shared: bool) -> Option<SharedFutexKey> {
        if !shared {
            return None;
        }
        let (node, offset) = self.task.user.shared_mapping(address)?;
        Some((node.metadata().inode, offset))
    }
}

#[test]
fn a_scheduler_scan_only_counts_ready_threads_and_due_futexes() -> anyhow::Result<()> {
    use super::CpuProbe;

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
            stop: ThreadStop::Futex(FutexWait {
                address: 16,
                bitset: u32::MAX,
                deadline,
                shared: None,
            }),
            controls: ThreadControls::default(),
            cpu_time: Duration::ZERO,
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
