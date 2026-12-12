use crate::image::FileData;
use crate::kernel::FileSource;
use crate::kernel::address_space::{EXECUTE, PAGE, READ, USER_END, VM_MAY_ACCESS};
use crate::kernel::cpu::{CpuFault, Registers};
use crate::kernel::job_control::{
    SIGCHLD, SIGCONT, SIGILL, SIGKILL, SIGSEGV, SIGSTOP, SignalInfo, SignalOrigin, signal_bit,
};
use anyhow::Context as _;

use super::generated::{numbers, signal};
use super::{SyscallContext, ThreadStop, read_u32, read_u64, write_u32, write_u64};

const SA_SIGINFO: u64 = 4;
const SA_RESTORER: u64 = 0x0400_0000;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;
const SS_ONSTACK: u32 = 1;
const SS_DISABLE: u32 = 2;
const SS_AUTODISARM: u32 = 1 << 31;
const UNBLOCKABLE: u64 = signal_bit(SIGKILL) | signal_bit(SIGSTOP);

// Native AArch64 rt_sigframe consists of siginfo_t and ucontext, with a
// 16-byte unwind record above it. The generated rt_sigaction uses the same ABI.
const UCONTEXT: u64 = 128;
const STACK: u64 = UCONTEXT + 16;
const MASK: u64 = UCONTEXT + 40;
const FAULT_ADDRESS: u64 = UCONTEXT + 176;
const GENERAL_REGS: u64 = FAULT_ADDRESS + 8;
const SP: u64 = GENERAL_REGS + 31 * 8;
const PC: u64 = SP + 8;
const PSTATE: u64 = PC + 8;
const FPSIMD: u64 = UCONTEXT + 176 + 288;
const FPSIMD_MAGIC: u32 = 0x4650_8001;
const FPSIMD_SIZE: u32 = 528;
const UNWIND: u64 = FPSIMD + 4096;
const FRAME_SIZE: usize = (UNWIND + 16) as usize;
const SIGRETURN: [u8; 8] = [0x68, 0x11, 0x80, 0xd2, 1, 0, 0, 0xd4]; // mov x8, #139; svc #0

pub(in super::super) enum Delivery {
    Default(u8),
    Handler(Signal, SignalAction),
}

pub(in super::super) enum Signal {
    Queued(SignalInfo),
    Fault(CpuFault),
}

impl Signal {
    fn number(&self) -> u8 {
        match self {
            Self::Queued(info) => info.number,
            Self::Fault(CpuFault::Illegal(_)) => SIGILL,
            Self::Fault(CpuFault::Memory { .. }) => SIGSEGV,
        }
    }
}

pub(in super::super) struct SignalAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

impl SignalAction {
    fn ignored(&self, number: u8) -> bool {
        self.handler == 1 || self.handler == 0 && matches!(number, SIGCHLD | SIGCONT | 23 | 28)
    }
}

pub(in super::super) struct ExecSignals {
    mask: u64,
    ignored: u64,
}

struct SignalStack {
    pointer: u64,
    flags: u32,
    size: u64,
}

impl SignalStack {
    fn contains(&self, sp: u64) -> bool {
        self.flags & SS_DISABLE == 0 && sp > self.pointer && sp - self.pointer <= self.size
    }

    fn read(memory: &[u8], task: u64) -> anyhow::Result<Self> {
        Ok(Self {
            pointer: read_u64(memory, task + signal::TASK_STRUCT_FIELD_99 as u64)?,
            size: read_u64(memory, task + signal::TASK_STRUCT_FIELD_100 as u64)?,
            flags: read_u32(memory, task + signal::TASK_STRUCT_FIELD_101 as u64)? as u32,
        })
    }

    fn write(self, memory: &mut [u8], task: u64) -> anyhow::Result<()> {
        write_u64(
            memory,
            task + signal::TASK_STRUCT_FIELD_99 as u64,
            self.pointer,
        )?;
        write_u64(
            memory,
            task + signal::TASK_STRUCT_FIELD_100 as u64,
            self.size,
        )?;
        write_u32(
            memory,
            task + signal::TASK_STRUCT_FIELD_101 as u64,
            self.flags,
        )?;
        Ok(())
    }
}

// Linux validates the signed IDs and constructs siginfo_t in do_tkill.
// Resolve the target against the scheduler's live guest tasks after dispatch.
pub(super) struct ThreadSignal {
    tgid: u64,
    tid: u64,
    number: u32,
    info: SignalInfo,
}

impl ThreadSignal {
    pub(super) fn read(
        memory: &[u8],
        tgid: u64,
        tid: u64,
        number: u64,
        info: u64,
    ) -> anyhow::Result<Self> {
        let fields = info + signal::ANON_12_FIELD_3 as u64;
        Ok(Self {
            tgid,
            tid,
            number: number as u32,
            info: SignalInfo {
                number: read_u32(memory, info)? as u8,
                code: read_u32(memory, info + signal::ANON_12_FIELD_2 as u64)? as i32,
                origin: SignalOrigin::Sender {
                    pid: read_u32(memory, fields)? as u32,
                    uid: read_u32(memory, fields + signal::ANON_16_FIELD_1 as u64)? as u32,
                    status: 0,
                },
            },
        })
    }
}

impl SyscallContext<'_, '_> {
    pub(super) fn signal_current_thread(&self, number: u8) {
        // Standard signals are never rejected on queue exhaustion.
        let _ = self.task.rootfs.jobs.borrow_mut().queue_thread_signal(
            self.task.pid,
            self.threads.tid(),
            SignalInfo {
                number,
                code: 0,
                origin: SignalOrigin::Sender {
                    pid: self.task.pid as u32,
                    uid: self.task.credentials.user.real,
                    status: 0,
                },
            },
        );
    }

    pub(in super::super) fn finish_thread_signal(
        &mut self,
        peers: &[Option<super::super::Process<'_, '_>>],
    ) -> anyhow::Result<u64> {
        let request = self
            .thread_signal
            .take()
            .context("Missing translated thread signal")?;
        let lookup = |ctx: &SyscallContext<'_, '_>| {
            let pid = ctx.task.pid;
            ((request.tgid == 0 || request.tgid == pid)
                && ctx.threads.ids().any(|tid| tid == request.tid))
            .then_some((pid, ctx.task.credentials.user))
        };
        let Some((pid, recipient)) =
            lookup(self).or_else(|| peers.iter().flatten().find_map(|p| lookup(&p.kernel)))
        else {
            return Ok(-3i64 as u64); // ESRCH
        };
        if request.number > 64 {
            return Ok(-22i64 as u64); // EINVAL
        }
        let caller = self.task.credentials.user;
        let mut jobs = self.task.rootfs.jobs.borrow_mut();
        if pid != self.task.pid
            && !self.task.credentials.root()
            && ![recipient.real, recipient.saved]
                .iter()
                .any(|&id| id == caller.real || id == caller.effective)
            && !(request.info.number == SIGCONT && jobs.session(pid) == jobs.session(self.task.pid))
        {
            return Ok(-1i64 as u64); // EPERM
        }
        // Signal zero performs the same lookup and permission checks.
        if request.number != 0
            && let Err(errno) = jobs.queue_thread_signal(pid, request.tid, request.info)
        {
            return Ok(-i64::from(errno) as u64);
        }
        Ok(0)
    }

    // Linux has validated the wait set and inverted it into a blocked mask.
    // Use the same pending queues as signalfd and normal signal delivery.
    pub(super) fn dequeue_signal(
        &mut self,
        memory: &mut [u8],
        blocked: u64,
        address: u64,
    ) -> anyhow::Result<u64> {
        let interested = !read_u64(memory, blocked)?;
        let Some(info) = self.task.rootfs.jobs.borrow_mut().take_pending_signal(
            self.task.pid,
            self.threads.tid(),
            interested,
        ) else {
            return Ok(0);
        };
        let target = super::destination(memory, address, signal::KERNEL_SIGINFO_SIZE)?;
        write_queued_signal(target, info)?;
        Ok(u64::from(info.number))
    }

    pub(super) fn signal_timeout(
        &mut self,
        memory: &mut [u8],
        timeout: u64,
    ) -> anyhow::Result<u64> {
        use std::time::{Duration, Instant};
        // Let the translated function restore the original mask, then
        // resume this syscall on the cooperative scheduler's next wakeup.
        // Its relative timeout must not restart on unrelated wakeups.
        write_u32(
            memory,
            self.task.current_task + signal::TASK_STRUCT_FIELD_1 as u64,
            0,
        )?;
        let now = Instant::now();
        if timeout != 0 && self.poll_wait.deadline.is_none() {
            self.poll_wait.deadline =
                now.checked_add(Duration::from_nanos(read_u64(memory, timeout)?));
        }
        self.waiting = self.poll_wait.deadline.is_none_or(|end| now < end);
        Ok(0)
    }

    pub(super) fn signal_pending(&mut self, memory: &[u8], regs: u64) -> anyhow::Result<u64> {
        let address = read_u64(memory, regs)?;
        let size = read_u64(memory, regs + 8)?;
        if size > 8 {
            return Ok(-22i64 as u64);
        }
        let pending = self
            .task
            .rootfs
            .jobs
            .borrow()
            .signals(self.task.pid, self.threads.tid())
            .mask();
        let mask = pending & read_u64(memory, self.blocked_offset())?;
        Ok(
            if size != 0 && self.store_user(address, &mask.to_le_bytes()[..size as usize])? != 0 {
                -14i64 as u64
            } else {
                0
            },
        )
    }

    fn action_offset(&self, number: u8) -> u64 {
        self.sighand
            + signal::SIGHAND_STRUCT_FIELD_3 as u64
            + u64::from(number - 1) * signal::K_SIGACTION_SIZE as u64
    }

    fn blocked_offset(&self) -> u64 {
        self.task.current_task + signal::TASK_STRUCT_FIELD_95 as u64
    }

    // The timeout and mask belong to a single syscall, including all of
    // its scheduler retries. Only the current guest thread changes masks.
    pub(super) fn install_wait_mask(
        &mut self,
        memory: &mut [u8],
        address: u64,
        size: u64,
    ) -> anyhow::Result<u64> {
        if self.poll_wait.restore_signal_mask.is_some() {
            return Ok(0);
        }
        if size != 8 {
            return Ok(-22i64 as u64); // EINVAL
        }
        let Some(bytes) = self.cpu.user_read(&self.task.user, address, 8)? else {
            return Ok(-14i64 as u64); // EFAULT
        };
        let offset = self.blocked_offset();
        self.poll_wait.restore_signal_mask = Some(read_u64(memory, offset)?);
        write_u64(memory, offset, read_u64(&bytes, 0)? & !UNBLOCKABLE)?;
        Ok(0)
    }

    pub(in super::super) fn has_unblocked_signal(&self, memory: &[u8]) -> anyhow::Result<bool> {
        let mask = read_u64(memory, self.blocked_offset())?;
        Ok(self
            .task
            .rootfs
            .jobs
            .borrow()
            .signals(self.task.pid, self.threads.tid())
            .has(!mask))
    }

    pub(in super::super) fn restore_wait_mask(
        &self,
        memory: &mut [u8],
        mask: u64,
    ) -> anyhow::Result<()> {
        write_u64(memory, self.blocked_offset(), mask)?;
        Ok(())
    }

    pub(super) fn suspend_for_signal(
        &mut self,
        memory: &mut [u8],
        regs: u64,
    ) -> anyhow::Result<u64> {
        let address = read_u64(memory, regs)?;
        let size = read_u64(memory, regs + 8)?;
        let result = self.install_wait_mask(memory, address, size)?;
        if result != 0 {
            return Ok(result);
        }
        self.waiting = true;
        Ok(-4i64 as u64) // EINTR once a signal runs its handler
    }

    fn signal_action(&self, memory: &[u8], number: u8) -> anyhow::Result<SignalAction> {
        let offset = self.action_offset(number);
        Ok(SignalAction {
            handler: read_u64(memory, offset)?,
            flags: read_u64(memory, offset + signal::SIGACTION_FIELD_1 as u64)?,
            restorer: read_u64(memory, offset + signal::SIGACTION_FIELD_2 as u64)?,
            mask: read_u64(memory, offset + signal::SIGACTION_FIELD_3 as u64)?,
        })
    }

    // A synchronous exception belongs to the faulting thread. Blocking or
    // ignoring it cannot resume the same instruction indefinitely.
    pub(in super::super) fn cpu_signal(
        &self,
        memory: &[u8],
        fault: CpuFault,
    ) -> anyhow::Result<Delivery> {
        let info = Signal::Fault(fault);
        let number = info.number();
        let action = self.signal_action(memory, number)?;
        if action.handler <= 1 || read_u64(memory, self.blocked_offset())? & signal_bit(number) != 0
        {
            return Ok(Delivery::Default(number));
        }
        Ok(Delivery::Handler(info, action))
    }

    pub(super) fn resume_timer_signals(&self, memory: &[u8], number: u8) -> anyhow::Result<()> {
        if !self.signal_action(memory, number)?.ignored(number) {
            self.task
                .rootfs
                .jobs
                .borrow_mut()
                .resume_timer_signals(self.task.pid, number);
        }
        Ok(())
    }

    pub(in super::super) fn next_job_signal(
        &mut self,
        memory: &mut [u8],
        stopped: bool,
        stop: &mut ThreadStop,
    ) -> anyhow::Result<Option<Delivery>> {
        let blocked = read_u64(memory, self.blocked_offset())?;
        loop {
            let pending = self.task.rootfs.jobs.borrow_mut().take_signal(
                self.task.pid,
                stopped,
                |owner, number| {
                    self.threads
                        .recipient(owner, blocked, signal_bit(number) & !UNBLOCKABLE)
                },
            );
            let Some((tid, mut info)) = pending else {
                return Ok(None);
            };
            let number = info.number;
            let action = self.signal_action(memory, number)?;
            if matches!(info.origin, SignalOrigin::Timer { .. }) {
                self.task.rootfs.jobs.borrow_mut().finish_timer_signal(
                    self.task.pid,
                    &mut info,
                    action.ignored(number),
                );
            }
            if matches!(number, SIGKILL | SIGSTOP) || number == SIGCONT && stopped {
                return Ok(Some(Delivery::Default(number)));
            }
            if action.handler > 1 {
                self.activate_recipient(memory, stop, tid)?;
                return Ok(Some(Delivery::Handler(Signal::Queued(info), action)));
            }
            if self.task.pid != 1 && !action.ignored(number) {
                return Ok(Some(Delivery::Default(number)));
            }
        }
    }

    pub(in super::super) fn inherit_signals(
        &self,
        parent: &Self,
        memory: &mut [u8],
    ) -> anyhow::Result<()> {
        let first = parent.action_offset(1) as usize;
        let last = first + 64 * signal::K_SIGACTION_SIZE;
        memory.copy_within(first..last, self.action_offset(1) as usize);
        let blocked = read_u64(memory, parent.blocked_offset())?;
        write_u64(memory, self.blocked_offset(), blocked)?;
        SignalStack::read(memory, parent.task.current_task)?.write(memory, self.task.current_task)
    }

    pub(in super::super) fn exec_signals(&self, memory: &[u8]) -> anyhow::Result<ExecSignals> {
        let mut ignored = 0;
        for number in 1..=64 {
            if read_u64(memory, self.action_offset(number))? == 1 {
                ignored |= signal_bit(number);
            }
        }
        Ok(ExecSignals {
            mask: read_u64(memory, self.blocked_offset())?,
            ignored,
        })
    }

    pub(in super::super) fn restore_exec_signals(
        &self,
        memory: &mut [u8],
        signals: ExecSignals,
    ) -> anyhow::Result<()> {
        write_u64(memory, self.blocked_offset(), signals.mask)?;
        for number in 1..=64 {
            if signal_bit(number) & signals.ignored != 0 {
                write_u64(memory, self.action_offset(number), 1)?;
            }
        }
        Ok(())
    }

    pub(in super::super) fn enter_signal(
        &mut self,
        memory: &mut [u8],
        stop: &mut ThreadStop,
        info: Signal,
        action: SignalAction,
    ) -> anyhow::Result<bool> {
        let number = info.number();
        let mut saved = self.cpu.save_registers()?;
        let restore_signal_mask = match stop {
            ThreadStop::Retry(_, wait) => wait.restore_signal_mask,
            _ => None,
        };
        match std::mem::replace(stop, ThreadStop::Ready { preempted: false }) {
            ThreadStop::Ready { .. } => {}
            ThreadStop::Complete(value) => saved.x[0] = value,
            // An interrupted MSG_WAITALL must return bytes already copied,
            // even with SA_RESTART. Restarting would lose the consumed prefix.
            ThreadStop::Retry(_, _) if let Some(result) = self.interrupt_receive(memory)? => {
                saved.x[0] = result;
            }
            ThreadStop::Retry(event, _)
                if action.flags & SA_RESTART != 0 && restartable(event.syscall()) =>
            {
                saved.pc = saved
                    .pc
                    .checked_sub(4)
                    .context("Invalid guest syscall PC")?;
            }
            ThreadStop::Retry(event, wait)
                if matches!(
                    event.syscall(),
                    numbers::SYS_NANOSLEEP | numbers::SYS_CLOCK_NANOSLEEP
                ) =>
            {
                // Relative sleeps write the remaining duration even when the
                // handler requests SA_RESTART. Absolute sleeps ignore rem.
                let rem = if event.syscall() == numbers::SYS_NANOSLEEP {
                    event.registers[1]
                } else if event.registers[1] as u32 == 0 {
                    event.registers[3]
                } else {
                    0
                };
                saved.x[0] = -4i64 as u64; // EINTR
                if rem != 0
                    && let Some(deadline) = wait.deadline
                {
                    let mut bytes = [0; 16];
                    super::clock_syscalls::write_timespec(
                        &mut bytes,
                        0,
                        deadline.saturating_duration_since(std::time::Instant::now()),
                    )?;
                    if self.store_user(rem, &bytes)? != 0 {
                        saved.x[0] = -14i64 as u64; // EFAULT
                    }
                }
            }
            ThreadStop::Retry(_, _) | ThreadStop::Futex(_) => {
                saved.x[0] = -4i64 as u64; // EINTR
                self.fifo_waiters.remove(&self.threads.tid());
            }
        }
        let task = self.task.current_task;
        let stack = SignalStack::read(memory, task)?;
        let alternate = action.flags & SA_ONSTACK != 0
            && stack.size != 0
            && stack.flags & SS_DISABLE == 0
            && !stack.contains(saved.sp);
        let top = if alternate {
            stack
                .pointer
                .checked_add(stack.size)
                .context("Invalid guest signal stack range")?
        } else {
            saved.sp
        };
        let Some(base) = top.checked_sub(FRAME_SIZE as u64).map(|base| base & !15) else {
            return Ok(false);
        };
        if alternate && base < stack.pointer {
            return Ok(false);
        }
        let blocked = read_u64(memory, self.blocked_offset())?;
        let frame = signal_frame(&saved, &stack, restore_signal_mask.unwrap_or(blocked), info)?;
        if self.store_user(base, &frame)? != 0 {
            return Ok(false);
        }
        let restorer = if action.flags & SA_RESTORER != 0 {
            action.restorer
        } else {
            self.signal_trampoline()?
        };
        if action.flags & SA_RESETHAND != 0 {
            write_u64(memory, self.action_offset(number), 0)?;
        }
        let defer = if action.flags & SA_NODEFER == 0 {
            signal_bit(number)
        } else {
            0
        };
        write_u64(
            memory,
            self.blocked_offset(),
            (blocked | action.mask | defer) & !UNBLOCKABLE,
        )?;
        if stack.flags & SS_AUTODISARM != 0 {
            SignalStack {
                pointer: 0,
                size: 0,
                flags: SS_DISABLE,
            }
            .write(memory, task)?;
        }
        saved.x[0] = u64::from(number);
        if action.flags & SA_SIGINFO != 0 {
            saved.x[1] = base;
            saved.x[2] = base + UCONTEXT;
        }
        saved.x[29] = base + UNWIND;
        saved.x[30] = restorer;
        saved.sp = base;
        saved.pc = action.handler;
        self.cpu.restore_registers(&saved, false)?;
        Ok(true)
    }

    fn signal_trampoline(&mut self) -> anyhow::Result<u64> {
        if let Some(address) = self.signal_trampoline {
            if self
                .task
                .user
                .permissions(address)
                .is_some_and(|flags| flags & EXECUTE != 0)
            {
                return Ok(address);
            }
        }
        let range = self.task.user.find_free(0, PAGE as u64)?;
        let address = self.task.user.install_mapping(
            range,
            READ | EXECUTE | VM_MAY_ACCESS,
            Some((FileSource::Image(FileData::Bytes(&SIGRETURN)), 0)),
        )?;
        self.signal_trampoline = Some(address);
        Ok(address)
    }

    pub(in super::super) fn return_from_signal(
        &mut self,
        memory: &mut [u8],
        frame: u64,
    ) -> anyhow::Result<bool> {
        if frame % 16 != 0 {
            return Ok(false);
        }
        let Some(bytes) = self.cpu.user_read(&self.task.user, frame, FRAME_SIZE)? else {
            return Ok(false);
        };
        if read_u32(&bytes, FPSIMD)? != u64::from(FPSIMD_MAGIC)
            || read_u32(&bytes, FPSIMD + 4)? != u64::from(FPSIMD_SIZE)
        {
            return Ok(false);
        }
        let mut regs = self.cpu.save_registers()?;
        regs.sp = read_u64(&bytes, SP)?;
        regs.pc = read_u64(&bytes, PC)?;
        if regs.pc >= USER_END || regs.pc % 4 != 0 || regs.sp >= USER_END {
            return Ok(false);
        }
        regs.nzcv = read_u32(&bytes, PSTATE)? as u32 & 0xf000_0000;
        regs.fpsr = read_u32(&bytes, FPSIMD + 8)? as u32;
        regs.fpcr = read_u32(&bytes, FPSIMD + 12)? as u32;
        for (index, reg) in regs.x.iter_mut().enumerate() {
            *reg = read_u64(&bytes, GENERAL_REGS + index as u64 * 8)?;
        }
        for (index, vector) in regs.simd.iter_mut().flatten().enumerate() {
            *vector = read_u64(&bytes, FPSIMD + 16 + index as u64 * 8)?;
        }
        let stack = SignalStack {
            pointer: read_u64(&bytes, STACK)?,
            flags: read_u32(&bytes, STACK + 8)? as u32 & !SS_ONSTACK,
            size: read_u64(&bytes, STACK + 16)?,
        };
        stack.write(memory, self.task.current_task)?;
        write_u64(
            memory,
            self.blocked_offset(),
            read_u64(&bytes, MASK)? & !UNBLOCKABLE,
        )?;
        self.cpu.restore_registers(&regs, false)?;
        Ok(true)
    }
}

fn write_queued_signal(bytes: &mut [u8], info: SignalInfo) -> anyhow::Result<()> {
    bytes.fill(0);
    write_u32(bytes, 0, u32::from(info.number))?;
    write_u32(bytes, 8, info.code as u32)?;
    match info.origin {
        SignalOrigin::Sender { pid, uid, status } => {
            write_u32(bytes, 16, pid)?;
            write_u32(bytes, 20, uid)?;
            write_u32(bytes, 24, status)?;
        }
        SignalOrigin::Timer { id, overrun, value } => {
            write_u32(bytes, 16, id)?;
            write_u32(bytes, 20, overrun)?;
            write_u64(bytes, 24, value)?;
        }
    }
    Ok(())
}

fn signal_frame(
    regs: &Registers,
    stack: &SignalStack,
    blocked: u64,
    info: Signal,
) -> anyhow::Result<[u8; FRAME_SIZE]> {
    let mut bytes = [0; FRAME_SIZE];
    write_u32(&mut bytes, 0, u32::from(info.number()))?;
    match info {
        Signal::Queued(info) => {
            write_queued_signal(&mut bytes[..signal::KERNEL_SIGINFO_SIZE], info)?
        }
        Signal::Fault(CpuFault::Illegal(_)) => {
            write_u32(&mut bytes, 8, 1)?; // ILL_ILLOPC
            write_u64(&mut bytes, 16, regs.pc)?; // si_addr
        }
        Signal::Fault(CpuFault::Memory {
            address, mapped, ..
        }) => {
            let code = if mapped { 2 } else { 1 }; // SEGV_ACCERR or SEGV_MAPERR
            write_u32(&mut bytes, 8, code)?;
            write_u64(&mut bytes, 16, address)?; // si_addr
            write_u64(&mut bytes, FAULT_ADDRESS, address)?;
        }
    }
    write_u64(&mut bytes, STACK, stack.pointer)?;
    let stack_flags = if stack.contains(regs.sp) {
        stack.flags | SS_ONSTACK
    } else {
        stack.flags
    };
    write_u32(&mut bytes, STACK + 8, stack_flags)?;
    write_u64(&mut bytes, STACK + 16, stack.size)?;
    write_u64(&mut bytes, MASK, blocked)?;
    for (index, &reg) in regs.x.iter().enumerate() {
        write_u64(&mut bytes, GENERAL_REGS + index as u64 * 8, reg)?;
    }
    write_u64(&mut bytes, SP, regs.sp)?;
    write_u64(&mut bytes, PC, regs.pc)?;
    write_u64(&mut bytes, PSTATE, u64::from(regs.nzcv))?;
    write_u32(&mut bytes, FPSIMD, FPSIMD_MAGIC)?;
    write_u32(&mut bytes, FPSIMD + 4, FPSIMD_SIZE)?;
    write_u32(&mut bytes, FPSIMD + 8, regs.fpsr)?;
    write_u32(&mut bytes, FPSIMD + 12, regs.fpcr)?;
    for (index, &value) in regs.simd.iter().flatten().enumerate() {
        write_u64(&mut bytes, FPSIMD + 16 + index as u64 * 8, value)?;
    }
    write_u64(&mut bytes, UNWIND, regs.x[29])?;
    write_u64(&mut bytes, UNWIND + 8, regs.x[30])?;
    Ok(bytes)
}

fn restartable(call: u64) -> bool {
    matches!(
        call,
        numbers::SYS_READ
            | numbers::SYS_WRITE
            | numbers::SYS_READV
            | numbers::SYS_WRITEV
            | numbers::SYS_WAIT4
            | numbers::SYS_WAITID
            | numbers::SYS_ACCEPT
            | numbers::SYS_ACCEPT4
            | numbers::SYS_SENDTO
            | numbers::SYS_RECVFROM
            | numbers::SYS_SENDMSG
            | numbers::SYS_RECVMSG
            | numbers::SYS_OPENAT
    )
}
