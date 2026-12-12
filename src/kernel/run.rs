use std::cell::RefCell;
use std::ops::Range;
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::guest::io::GuestInput;
use crate::guest::memory::read_u64;
#[cfg(test)]
use crate::guest::memory::{read_c_string, read_u16, read_u32};
use crate::guest::shared_memory::SharedMemory;
use crate::host::gui::bridge::GuiChannel;
use crate::host::{egress::Channel, process::WorkerCpu};
#[cfg(test)]
use crate::image::FileData;
use crate::image::ImageRootfs;
use crate::network::NetworkPolicy;
use anyhow::{Context as _, bail, ensure};

#[cfg(test)]
use super::address_space::{
    AddressSpace, EXECUTE, MAP_FIXED, MAP_PRIVATE, READ, VM_MAY_ACCESS, WRITE,
};
use super::address_space::{PAGE, PRIVATE_MEMORY_LIMIT};
#[cfg(test)]
use super::cpu::Access;
use super::cpu::{CpuEvent, CpuFault, CpuProbe, Registers, Stop, UserString};
use super::event_log::Events;
use super::job_control::{
    ExitStatus, SIGCONT, SIGINT, SIGKILL, SIGQUIT, SIGSEGV, SIGSTOP, SIGTSTP, SignalInfo,
    SignalOrigin,
};
use super::{
    ELF_HWCAP_BASE, ELF_HWCAP_SHA2, ElfLoader, KERNEL_MEMORY, PT_REGS_PC, PT_REGS_SP, Symbols,
    initramfs,
};
#[cfg(test)]
use super::{USER_STACK_BYTES, load_elf_binary};

#[path = "control.rs"]
mod control;
use control::Controller;
#[path = "dns.rs"]
mod dns;
#[path = "egress.rs"]
mod egress;
#[path = "gui_bridge.rs"]
mod gui_bridge;
#[path = "inet.rs"]
mod inet;
#[path = "port_bridge.rs"]
mod port_bridge;
#[path = "profile.rs"]
mod profile;
pub(crate) use profile::{Observer, Profile};
#[path = "syscall.rs"]
mod syscall;
#[path = "tcp_loopback.rs"]
mod tcp_loopback;
#[path = "udp.rs"]
mod udp;
#[path = "unix_socket.rs"]
mod unix_socket;
use super::exec::ExecEntry;
use gui_bridge::GuiBridge;
use port_bridge::PortBridge;
#[cfg(test)]
use syscall::SYS_BRK;
use syscall::{ChildStart, ExecRequest};
use syscall::{Delivery, GuestExit, SyscallContext};
pub(super) use syscall::{FileState, Pipe};
use syscall::{PollWait, SYS_EXIT, SYS_RT_SIGRETURN, SYS_SCHED_YIELD, SYS_SYSINFO, ThreadStop};
use tcp_loopback::Network;
use unix_socket::UnixSocketRegistry;

#[cfg(test)]
const MAP_ANONYMOUS: u64 = 0x20;
// Keep a runnable thread for a few syscall returns to avoid saving and restoring
// its registers on each one. Blocking calls and instruction limits still preempt.
const THREAD_SYSCALL_QUANTUM: u8 = 16;

pub(crate) fn run_command(
    image: ImageRootfs,
    cpu: WorkerCpu,
    argv: &[&[u8]],
    env: &crate::guest::Environments<'_>,
    working_dir: &[u8],
    user: &str,
    stdin: GuestInput,
    mounts: Vec<std::rc::Rc<crate::host::mount::Mount>>,
    gui: Option<GuiChannel>,
    outbound: Option<(Channel, NetworkPolicy)>,
    event_log: Option<crate::guest::diagnostic::JsonLines>,
    control: Option<crate::control::bridge::Worker>,
    observer: &mut impl Observer,
) -> anyhow::Result<u8> {
    let count = match &cpu {
        #[cfg(kakuji_kwemu)]
        WorkerCpu::Kwemu { pipes, .. } => pipes.len(),
        WorkerCpu::Rust { process_limit, .. } => *process_limit,
    };
    let initramfs::BootedRootfs {
        mut rootfs,
        mut memory,
        exec_workspace,
        init_task,
    } = initramfs::boot_rootfs(image, count * KERNEL_MEMORY)?;
    let (shared_memory, mut cpus, hwcap) = match cpu {
        #[cfg(kakuji_kwemu)]
        WorkerCpu::Kwemu {
            shared_memory,
            pipes,
            sha2,
        } => (
            SharedMemory::new(shared_memory),
            pipes
                .into_iter()
                .map(|pipe| Some(CpuProbe::new(pipe)))
                .collect::<Vec<_>>(),
            ELF_HWCAP_BASE | if sha2 { ELF_HWCAP_SHA2 } else { 0 },
        ),
        WorkerCpu::Rust { memory: bytes, .. } => {
            let budget = crate::guest::memory_budget::MemoryBudget::new(bytes);
            let shared = SharedMemory::with_budget(budget.clone());
            rootfs.memory_budget = Some(budget);
            rootfs.temporary.get_mut().use_budget(shared.clone(), bytes);
            (
                shared,
                (0..count).map(|_| None).collect::<Vec<_>>(),
                ELF_HWCAP_BASE,
            )
        }
    };
    rootfs.shared_memory = Some(shared_memory);
    rootfs.install_mounts(mounts)?;
    rootfs.event_log = event_log;
    if outbound
        .as_ref()
        .is_some_and(|(_, policy)| policy.egress_enabled())
    {
        rootfs.install_resolver()?;
    }
    let workspaces: Vec<_> = (exec_workspace.start..exec_workspace.end)
        .step_by(KERNEL_MEMORY)
        .map(|start| start..start + KERNEL_MEMORY)
        .collect();
    let mut symbols = Symbols::default();
    // Reserve stable task addresses for clone, but leave unused CPU caches
    // and translated task metadata untouched until a process needs them.
    let mut tasks: Vec<_> = (0..count).map(|_| None).collect();
    let mut spare: Vec<_> = tasks
        .iter_mut()
        .zip(&mut cpus)
        .map(|(task, cpu)| Some(Spare::Fresh(task, cpu)))
        .collect();
    let (task, cpu) = spare[0].take().context("Missing guest init CPU")?.start(
        &mut memory,
        &mut symbols,
        &rootfs,
        hwcap,
        workspaces[0].clone(),
    )?;
    task.credentials = super::credentials::TaskCredentials::for_image(&rootfs, user)?;
    task.write_credentials(&mut memory)?;
    let result = task.exec_command(
        &mut memory,
        &mut symbols,
        init_task,
        b"/init",
        argv,
        &env.primary,
        ExecEntry::Init,
    )?;
    ensure!(
        result == 0,
        "Linux could not load the guest init: {}",
        result as i32
    );

    let status = {
        let mut active: Vec<Option<Process<'_, '_>>> =
            std::iter::repeat_with(|| None).take(spare.len()).collect();
        boot_cpu(cpu, task, &memory)?;
        let mut init = SyscallContext::new(task, cpu, &mut memory, &mut symbols)?;
        init.threads.controls.set_name(b"init");
        init.working_directory = rootfs
            .working_directory(working_dir, init.task.credentials.file_identity(false))
            .map_err(std::io::Error::from_raw_os_error)
            .with_context(|| {
                format!(
                    "Opening guest working directory {}",
                    String::from_utf8_lossy(working_dir)
                )
            })?;
        let egress = outbound.map(|(channel, policy)| egress::Egress::new(channel, policy));
        let network = Rc::new(RefCell::new(Network::new(egress)));
        init.network = Some(network.clone());
        rootfs
            .jobs
            .borrow_mut()
            .start(init.task.pid, &init.task.credentials, stdin.tty);
        let unix_sockets = init.unix_sockets.clone();
        let stdio = control.as_ref().is_some_and(|worker| worker.stdio());
        let mut control = control.map(|worker| {
            Controller::new(
                worker,
                env,
                working_dir,
                init.task.credentials.clone(),
                spare.len(),
            )
        });
        if stdio && let Some(control) = &mut control {
            // The worker's own descriptors never carry guest output over
            // the launcher's stdio protocol.
            init.stdin = Some(stdin);
            control.attach_primary(&mut init, &mut memory)?;
        } else {
            init.attach_input(&mut memory, stdin)?;
        }
        active[0] = Some(Process::new(init, symbols, None));
        let mut ports = PortBridge::default();
        if let Some(profile) = observer.profile() {
            profile.ready();
        }
        let status = schedule(
            &mut active,
            &mut spare,
            &workspaces,
            &mut memory,
            &unix_sockets,
            gui.map(|channel| GuiBridge::new(channel, network.clone())),
            &mut ports,
            control,
            observer,
        )?;
        drop(active);
        drop(unix_sockets);
        ports
            .finish(&network)
            .context("Flushing published TCP connections")?;
        if let Some(egress) = network.borrow_mut().egress.as_mut() {
            egress.finish().context("Flushing the network broker")?;
        }
        status
    };
    for cpu in cpus.into_iter().flatten() {
        cpu.finish()?;
    }
    Ok(status)
}

fn boot_cpu(cpu: &mut CpuProbe, task: &ElfLoader<'_>, memory: &[u8]) -> anyhow::Result<()> {
    let pc = read_u64(memory, task.stack + PT_REGS_PC)?;
    let sp = read_u64(memory, task.stack + PT_REGS_SP)?;
    cpu.boot(pc, sp)
}

enum Step {
    Resume,
    Wait,
    Fork(ChildStart),
    Exec(ExecRequest),
    Exit(ExitStatus),
    JobEvent(Option<u8>),
}

// Once a slot has been lent to SyscallContext, exit returns the two
// references directly. The loader and CPU remain at stable addresses.
enum Spare<'a, 'image> {
    Fresh(&'a mut Option<ElfLoader<'image>>, &'a mut Option<CpuProbe>),
    Recycled(&'a mut ElfLoader<'image>, &'a mut CpuProbe),
}

impl<'a, 'image> Spare<'a, 'image> {
    fn start(
        self,
        memory: &mut [u8],
        symbols: &mut Symbols,
        rootfs: &'image super::Rootfs,
        hwcap: u64,
        workspace: Range<usize>,
    ) -> anyhow::Result<(&'a mut ElfLoader<'image>, &'a mut CpuProbe)> {
        // Even before the first fork, Linux clone may write the child task
        // header. A recycled slot may also contain the previous task's arena.
        let end = match &self {
            Self::Fresh(..) => workspace.start + super::TASK_STRUCT_SIZE,
            Self::Recycled(task, _) => task.arena.next,
        };
        memory[workspace.start..end].fill(0);
        let loader = ElfLoader::in_workspace(memory, symbols, rootfs, true, hwcap, workspace)?;
        Ok(match self {
            Self::Fresh(task, cpu) => {
                let cpu = match cpu {
                    Some(cpu) => cpu,
                    None => {
                        let budget = rootfs
                            .memory_budget
                            .as_ref()
                            .context("Missing Rust CPU memory budget")?;
                        cpu.insert(CpuProbe::rust_with_limit(budget.capacity()))
                    }
                };
                (task.insert(loader), cpu)
            }
            Self::Recycled(task, cpu) => {
                *task = loader;
                (task, cpu)
            }
        })
    }
}

struct Process<'a, 'image> {
    kernel: SyscallContext<'a, 'image>,
    symbols: Symbols,
    parent: Option<usize>,
    stop: ThreadStop,
    stopped: bool,
    vfork_result: Option<u64>,
    thread_syscalls: u8,
}

impl<'a, 'image> Process<'a, 'image> {
    fn new(kernel: SyscallContext<'a, 'image>, symbols: Symbols, parent: Option<usize>) -> Self {
        Self {
            kernel,
            symbols,
            parent,
            stop: ThreadStop::Ready { preempted: false },
            stopped: false,
            vfork_result: None,
            thread_syscalls: 0,
        }
    }

    fn step(
        &mut self,
        memory: &mut [u8],
        peers: &mut [Option<Process<'_, '_>>],
        service_host_io: bool,
        observer: &mut impl Observer,
    ) -> anyhow::Result<Step> {
        self.kernel.notify_async_io();
        self.kernel.expire_timers();
        self.kernel.check_cpu_limit(memory)?;
        if self.vfork_result.is_some() {
            return Ok(Step::Wait);
        }
        match self
            .kernel
            .next_job_signal(memory, self.stopped, &mut self.stop)?
        {
            Some(Delivery::Default(SIGCONT)) if self.stopped => {
                self.stopped = false;
                return Ok(Step::JobEvent(None));
            }
            Some(Delivery::Default(signal @ (SIGSTOP | SIGTSTP | 21 | 22)))
                if self.kernel.task.pid != 1 =>
            {
                self.stopped = true;
                return Ok(Step::JobEvent(Some(signal)));
            }
            Some(Delivery::Default(signal)) if self.kernel.task.pid != 1 && signal != SIGCONT => {
                return Ok(Step::Exit(ExitStatus::Signaled(signal)));
            }
            Some(Delivery::Handler(info, action)) => {
                if !self
                    .kernel
                    .enter_signal(memory, &mut self.stop, info, action)?
                {
                    return Ok(Step::Exit(ExitStatus::Signaled(SIGSEGV)));
                }
            }
            _ => {}
        }
        if self.stopped {
            return Ok(Step::Wait);
        }
        // switch_thread skips futex sleepers. Count only the threads it can
        // select so a blocked syscall is retried at most once in this turn.
        let mut visits = 1;
        if self.kernel.threads.count() > 1 || matches!(self.stop, ThreadStop::Futex(_)) {
            let now = Instant::now();
            self.stop.expire(now);
            visits += self.kernel.threads.expire_and_count_runnable(now);
        }
        for _ in 0..visits {
            if !matches!(self.stop, ThreadStop::Futex(_)) {
                match self.step_thread(memory, peers, service_host_io, observer)? {
                    Step::Wait => {}
                    Step::Resume => {
                        self.thread_syscalls += 1;
                        if self.thread_syscalls >= THREAD_SYSCALL_QUANTUM
                            || !matches!(self.stop, ThreadStop::Ready { preempted: false })
                        {
                            self.thread_syscalls = 0;
                            self.kernel.switch_thread(memory, &mut self.stop, false)?;
                        }
                        return Ok(Step::Resume);
                    }
                    step => return Ok(step),
                }
            }
            self.thread_syscalls = 0;
            if !self.kernel.switch_thread(memory, &mut self.stop, false)? {
                break;
            }
        }
        Ok(Step::Wait)
    }

    fn step_thread(
        &mut self,
        memory: &mut [u8],
        peers: &mut [Option<Process<'_, '_>>],
        service_host_io: bool,
        observer: &mut impl Observer,
    ) -> anyhow::Result<Step> {
        self.kernel.cpu.reconcile_shared_pages()?;
        let retry = matches!(self.stop, ThreadStop::Retry(..));
        let mut cpu_signal = false;
        let event = match std::mem::replace(&mut self.stop, ThreadStop::Ready { preempted: false })
        {
            ThreadStop::Retry(event, wait) => {
                self.kernel.poll_wait = wait;
                self.kernel.poll_wait.timer = None;
                self.kernel.poll_wait.tcp_listener = false;
                *event
            }
            ThreadStop::Complete(result) => {
                self.kernel.cpu.syscall_result(result)?;
                return Ok(Step::Resume);
            }
            ThreadStop::Ready { .. } => {
                // exec can reset the CPU counter between slices.
                let retired = self.kernel.cpu.retired;
                let start = Instant::now();
                let result = self.kernel.cpu.run_to_event(
                    &self.kernel.task.user,
                    service_host_io
                        || self.kernel.threads.has_runnable()
                        || peers.iter().any(Option::is_some)
                        || self.kernel.timer_deadline().is_some()
                        || self.kernel.cpu_timers.active()
                        || self.kernel.stdin.as_ref().is_some_and(|input| input.tty),
                    observer,
                );
                let elapsed = start.elapsed();
                if let Some(profile) = observer.profile() {
                    profile.cpu(elapsed, self.kernel.cpu.retired - retired);
                }
                let event = match result {
                    Ok(event) => event,
                    Err(error)
                        if self.kernel.task.rootfs.memory_budget.is_some()
                            && error
                                .downcast_ref::<std::io::Error>()
                                .and_then(std::io::Error::raw_os_error)
                                == Some(12) =>
                    {
                        return Ok(Step::Exit(ExitStatus::Signaled(SIGKILL)));
                    }
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("Running guest PID {}", self.kernel.task.pid)
                        });
                    }
                };
                self.kernel.threads.cpu_time += elapsed;
                self.kernel.threads.process_cpu_time += elapsed;
                if self.kernel.cpu_timers.active() {
                    cpu_signal = self.kernel.charge_user_timers(elapsed);
                }
                let cpu_time = &self.kernel.task.rootfs.cpu_time;
                cpu_time.set(cpu_time.get() + elapsed);
                if event.stop == Stop::Budget {
                    self.stop = ThreadStop::Ready { preempted: true };
                    return Ok(Step::Resume);
                }
                let fault = match event.stop {
                    Stop::Illegal(word) => Some(CpuFault::Illegal(word)),
                    Stop::Fault { address, access } => Some(CpuFault::Memory {
                        address,
                        access,
                        mapped: self.kernel.task.user.permissions(address).is_some(),
                    }),
                    _ => None,
                };
                if let Some(fault) = fault {
                    let step = match self.kernel.cpu_signal(memory, fault)? {
                        Delivery::Default(signal) => Step::Exit(ExitStatus::Signaled(signal)),
                        Delivery::Handler(info, action) => {
                            if self
                                .kernel
                                .enter_signal(memory, &mut self.stop, info, action)?
                            {
                                Step::Resume
                            } else {
                                Step::Exit(ExitStatus::Signaled(SIGSEGV))
                            }
                        }
                    };
                    self.kernel
                        .events()
                        .cpu_fault(event.pc, fault, matches!(step, Step::Resume));
                    return Ok(step);
                }
                event
            }
            ThreadStop::Futex(_) => bail!("Attempted to run a sleeping guest thread"),
        };
        let timer = observer.profile().map(|_| Instant::now());
        let kernel_start = self.kernel.cpu_timers.start_syscall()?;
        if event.syscall() == SYS_RT_SIGRETURN {
            let result = self.kernel.return_from_signal(memory, event.sp);
            if let Some(start) = kernel_start {
                self.kernel.finish_syscall_timer(start)?;
            }
            if let (Some(profile), Some(start)) = (observer.profile(), timer) {
                profile.syscall(event.syscall() as u32, retry, start.elapsed());
            }
            return Ok(if result? {
                Step::Resume
            } else {
                Step::Exit(ExitStatus::Signaled(SIGSEGV))
            });
        }
        if event.syscall() == SYS_SCHED_YIELD {
            self.thread_syscalls = THREAD_SYSCALL_QUANTUM;
        }
        if event.syscall() == SYS_SYSINFO {
            let pages = self.kernel.cpu.resident_pages();
            let tasks = self.kernel.threads.count();
            let (pages, tasks) =
                peers
                    .iter()
                    .flatten()
                    .fold((pages, tasks), |(pages, tasks), peer| {
                        (
                            pages + peer.kernel.cpu.resident_pages(),
                            tasks + peer.kernel.threads.count(),
                        )
                    });
            self.kernel.guest_usage = (
                PRIVATE_MEMORY_LIMIT * peers.len() as u64,
                pages as u64 * PAGE as u64,
                tasks.min(u16::MAX as usize) as u16,
            );
        }
        if event.syscall() == syscall::SYS_PRLIMIT64 {
            self.kernel
                .select_limit_target(memory, peers, event.registers[0] as u32)?;
        }
        let mut result =
            self.kernel
                .dispatch_svc(memory, &self.symbols, &event.registers, event.pc, event.sp);
        if matches!(event.syscall(), syscall::SYS_TGKILL | syscall::SYS_TKILL)
            && matches!(result, Ok(0))
        {
            result = self.kernel.finish_thread_signal(peers);
        } else if event.syscall() == syscall::SYS_OPENAT
            && let Ok(fd) = result
        {
            self.kernel.finish_proc_snapshot(memory, peers, fd)?;
        } else if event.syscall() == syscall::SYS_LSEEK && matches!(result, Ok(0)) {
            self.kernel
                .rewind_proc(memory, peers, event.registers[0] as u32)?;
        }
        if let (Some(profile), Some(start)) = (observer.profile(), timer) {
            let number = event.syscall() as u32;
            profile.syscall(number, retry, start.elapsed());
            if result.as_ref().is_ok_and(|&count| (count as i64) > 0) {
                self.kernel
                    .profile_stream(profile, number, event.registers[0] as u32);
            }
        }
        if let Some(start) = kernel_start {
            cpu_signal |= self.kernel.finish_syscall_timer(start)?;
        }
        let poll_wait = std::mem::take(&mut self.kernel.poll_wait);
        let result = match result {
            Ok(result) => result,
            Err(error) => match error.downcast::<GuestExit>() {
                Ok(GuestExit(status)) => {
                    if event.syscall() == SYS_EXIT && self.kernel.threads.count() > 1 {
                        self.kernel.clear_thread_tid(memory)?;
                        self.kernel.switch_thread(memory, &mut self.stop, true)?;
                        self.thread_syscalls = 0;
                        return Ok(Step::Resume);
                    }
                    return Ok(Step::Exit(ExitStatus::Exited(status)));
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "Handling ARM64 syscall {} ({}) at guest PC {:#x} (args {:x?})",
                            event.syscall(),
                            syscall::name_of(event.syscall()).unwrap_or("unknown"),
                            event.pc,
                            &event.registers[..6],
                        )
                    });
                }
            },
        };
        // A CPU timer can cross its deadline during the same step that
        // blocks. Give its signal a delivery turn before waiting for I/O.
        if let Some(wait) = self.kernel.threads.take_wait() {
            self.stop = ThreadStop::Futex(wait);
            return Ok(if cpu_signal { Step::Resume } else { Step::Wait });
        }
        if std::mem::take(&mut self.kernel.waiting) {
            self.stop = ThreadStop::Retry(Box::new(event), poll_wait);
            // The new mask may have unblocked an already-pending signal.
            // Recheck delivery once before suspending the guest.
            if cpu_signal
                || (!retry
                    && poll_wait.restore_signal_mask.is_some()
                    && self.kernel.has_unblocked_signal(memory)?)
            {
                return Ok(Step::Resume);
            }
            return Ok(Step::Wait);
        }
        if let Some(mask) = poll_wait.restore_signal_mask {
            self.kernel.restore_wait_mask(memory, mask)?;
        }
        if result == -38i64 as u64 && self.kernel.task.rootfs.event_log.is_some() {
            let number = event.syscall() as u32;
            let operation =
                (u64::from(number) == syscall::SYS_PRCTL).then_some(event.registers[0] as u32);
            self.kernel.events().unsupported_syscall(
                number,
                syscall::short_name(number),
                operation,
            );
        }
        if let Some(request) = self.kernel.take_exec() {
            return Ok(Step::Exec(request));
        }
        if let Some(child) = self.kernel.take_runnable_child()? {
            ensure!(
                result == child.pid,
                "Linux did not return the scheduled child PID"
            );
            return Ok(Step::Fork(child));
        }
        if let Some(status) = self.kernel.reported_status()? {
            return Ok(Step::Exit(ExitStatus::Exited(status)));
        }
        self.kernel.install_thread(result)?;
        self.kernel.cpu.syscall_result(result)?;
        Ok(Step::Resume)
    }

    fn fork(
        &mut self,
        child: ChildStart,
        workspace: Range<usize>,
        parent_index: usize,
        spare: &mut Option<Spare<'a, 'image>>,
        memory: &mut [u8],
    ) -> anyhow::Result<Option<Self>> {
        let kernel = &mut self.kernel;
        // CLONE_PIDFD writes only to the parent's address space. Snapshot
        // private memory before that write. A vfork shares the updated bytes.
        let private = if child.vfork {
            None
        } else {
            kernel.cpu.snapshot_memory(&mut kernel.task.user)?;
            Some(kernel.task.user.fork(child.pid as u32))
        };
        if let Some((address, fd)) = child.pidfd
            && kernel
                .cpu
                .user_write(&mut kernel.task.user, address, &fd.to_le_bytes())?
                != 0
        {
            kernel.children.remove(&child.pid);
            kernel.cpu.syscall_result(-14i64 as u64)?; // EFAULT
            return Ok(None);
        }
        let user = if let Some(space) = private {
            space
        } else {
            kernel.cpu.snapshot_memory(&mut kernel.task.user)?;
            kernel.task.user.clone()
        };
        let spare = spare.take().context("Missing guest child CPU")?;
        let mut symbols = Symbols::default();
        let (task, cpu) = spare.start(
            memory,
            &mut symbols,
            kernel.task.rootfs,
            kernel.task.hwcap,
            workspace,
        )?;
        kernel.cpu.fork_cpu(cpu, child.stack)?;
        ensure!(
            task.current_task == child.task,
            "Linux clone allocated a different child task"
        );
        task.pid = child.pid;
        task.credentials.clone_from(&kernel.task.credentials);
        task.write_credentials(memory)?;
        task.set_parent(memory, kernel.task.current_task)?;
        task.user = user;
        task.executable_path
            .clone_from(&kernel.task.executable_path);
        task.exec_finalized = true;
        let files = kernel.inherited_files(memory, false)?;
        let mut spawned = SyscallContext::new(task, cpu, memory, &mut symbols)?;
        spawned.restore_limits(memory, &kernel.saved_limits(memory)?)?;
        spawned.inherit_signals(kernel, memory)?;
        spawned.task.rootfs.jobs.borrow_mut().fork(
            kernel.task.pid,
            child.pid,
            child.exit_signal,
        )?;
        if let Some((_, fd)) = child.pidfd {
            kernel.finish_clone_pidfd(memory, child.pid, fd)?;
        }
        spawned.stdin = kernel.stdin.clone();
        spawned.working_directory = kernel.working_directory.clone();
        spawned.clocks = kernel.clocks;
        spawned.threads.controls = kernel.threads.controls;
        spawned.layout = kernel.layout;
        spawned.threads.controls.started = kernel.clocks.elapsed();
        spawned.threads.controls.parent_death_signal = 0;
        spawned.next_pid = kernel.next_pid.clone();
        spawned.network = kernel.network.clone();
        spawned.async_io = kernel.async_io.clone();
        spawned.epolls = kernel.epolls.clone();
        spawned.unix_sockets = kernel.unix_sockets.clone();
        spawned.umask = kernel.umask;
        spawned.restore_files(memory, files)?;
        spawned.install_child_tid(memory, child)?;
        if child.vfork {
            self.vfork_result = Some(child.pid);
        } else {
            kernel.cpu.syscall_result(child.pid)?;
        }
        Ok(Some(Self::new(spawned, symbols, Some(parent_index))))
    }

    fn exec(
        mut self,
        request: ExecRequest,
        parent_task: u64,
        parent_process: Option<&mut Self>,
        workspace: Range<usize>,
        previous_workspace: &mut [u8],
        memory: &mut [u8],
    ) -> anyhow::Result<Self> {
        // Save just the used prefix, leaving unallocated file slots untouched.
        let old = workspace.start..self.kernel.task.arena.next;
        let previous_workspace = &mut previous_workspace[..old.len()];
        previous_workspace.copy_from_slice(&memory[old.clone()]);
        memory[old.clone()].fill(0);
        let mut symbols = Symbols::default();
        let mut next_task = ElfLoader::in_workspace(
            memory,
            &mut symbols,
            self.kernel.task.rootfs,
            true,
            self.kernel.task.hwcap,
            workspace.clone(),
        )?;
        next_task.pid = self.kernel.task.pid;
        next_task
            .credentials
            .clone_from(&self.kernel.task.credentials);
        next_task.write_credentials(memory)?;
        let argv: Vec<_> = request.argv.iter().map(Vec::as_slice).collect();
        let env: Vec<_> = request.env.iter().map(Vec::as_slice).collect();
        let result = next_task.exec_command(
            memory,
            &mut symbols,
            parent_task,
            &request.path,
            &argv,
            &env,
            ExecEntry::Child,
        )? as i32;
        if result != 0 {
            ensure!(
                !next_task.exec_started,
                "Guest exec failed after replacing the image: {result}"
            );
            memory[workspace.start..next_task.arena.next].fill(0);
            memory[old].copy_from_slice(previous_workspace);
            self.kernel.cpu.syscall_result(result as i64 as u64)?;
            return Ok(self);
        }

        // The old workspace still owns the descriptor table and vfork state.
        // Any extra bytes of the new image lie beyond the old task's arena.
        // Keep them in place while reading the old task's metadata.
        memory[old.clone()].swap_with_slice(previous_workspace);
        if let Some(parent_process) = parent_process {
            self.finish_vfork(parent_process, memory)?;
        }
        let Self {
            mut kernel, parent, ..
        } = self;
        let limits = kernel.saved_limits(memory)?;
        let files = kernel.inherited_files(memory, true)?;
        let working_directory = std::mem::take(&mut kernel.working_directory);
        let stdin = kernel.stdin.clone();
        let async_io = kernel.async_io.clone();
        let epolls = kernel.epolls.clone();
        let unix_sockets = kernel.unix_sockets.clone();
        unix_sockets.roots_changed();
        let next_pid = kernel.next_pid.clone();
        let network = kernel.network.clone();
        let umask = kernel.umask;
        let clocks = kernel.clocks;
        let mut controls = kernel.threads.controls;
        controls.keep_capabilities = false;
        // Linux uses the requested filename even for a script or symlink.
        let name = request
            .path
            .rsplit(|&b| b == b'/')
            .next()
            .unwrap_or_default();
        controls.set_name(name);
        let cpu_time = kernel.threads.cpu_time;
        let process_cpu_time = kernel.threads.process_cpu_time;
        let system_time = kernel.threads.system_time;
        let process_system_time = kernel.threads.process_system_time;
        let peak_resident_pages = kernel.cpu.peak_resident_pages;
        let reaped_usage = kernel.reaped_usage;
        let alarm = kernel.alarm;
        let cpu_timers = kernel.cpu_timers;
        let signals = kernel.exec_signals(memory)?;
        let tid = kernel.threads.tid();
        let children = std::mem::take(&mut kernel.children);
        let SyscallContext { task, cpu, .. } = kernel;
        memory[old].copy_from_slice(previous_workspace);
        *task = next_task;
        task.rootfs.jobs.borrow_mut().exec(task.pid, tid)?;
        boot_cpu(cpu, task, memory)?;
        let mut kernel = SyscallContext::new(task, cpu, memory, &mut symbols)?;
        kernel.restore_limits(memory, &limits)?;
        kernel.stdin = stdin;
        kernel.working_directory = working_directory;
        kernel.next_pid = next_pid;
        kernel.network = network;
        kernel.async_io = async_io;
        kernel.epolls = epolls;
        kernel.unix_sockets = unix_sockets;
        kernel.umask = umask;
        kernel.clocks = clocks;
        kernel.threads.controls = controls;
        kernel.threads.cpu_time = cpu_time;
        kernel.threads.process_cpu_time = process_cpu_time;
        kernel.threads.system_time = system_time;
        kernel.threads.process_system_time = process_system_time;
        kernel.cpu.peak_resident_pages = peak_resident_pages;
        kernel.reaped_usage = reaped_usage;
        kernel.alarm = alarm;
        kernel.cpu_timers = cpu_timers;
        kernel.restore_exec_signals(memory, signals)?;
        kernel.children = children;
        kernel.restore_files(memory, files)?;
        Ok(Self::new(kernel, symbols, parent))
    }

    fn finish_vfork(&mut self, parent: &mut Self, memory: &[u8]) -> anyhow::Result<()> {
        let pid = self.kernel.task.pid;
        if parent.vfork_result == Some(pid) {
            self.kernel.clear_thread_tid(memory)?;
            self.kernel
                .cpu
                .snapshot_memory(&mut self.kernel.task.user)?;
            parent
                .kernel
                .cpu
                .resume_vfork(&parent.kernel.task.user, &self.kernel.task.user)?;
            std::mem::swap(&mut parent.kernel.task.user, &mut self.kernel.task.user);
            parent.kernel.cpu.syscall_result(pid)?;
            parent.vfork_result = None;
        }
        Ok(())
    }
}

fn task_counts(active: &[Option<Process<'_, '_>>]) -> (usize, usize) {
    let mut running = 0;
    let mut total = 0;
    for process in active.iter().flatten() {
        total += process.kernel.threads.count();
        if !process.stopped && process.vfork_result.is_none() {
            running += process.kernel.threads.running_siblings()
                + usize::from(matches!(
                    process.stop,
                    ThreadStop::Ready { .. } | ThreadStop::Complete(_)
                ));
        }
    }
    (running, total)
}

fn schedule<'a, 'image>(
    active: &mut [Option<Process<'a, 'image>>],
    spare: &mut [Option<Spare<'a, 'image>>],
    workspaces: &[Range<usize>],
    memory: &mut [u8],
    unix_sockets: &UnixSocketRegistry<'image>,
    mut gui: Option<GuiBridge>,
    ports: &mut PortBridge,
    mut control: Option<Controller<'_>>,
    observer: &mut impl Observer,
) -> anyhow::Result<u8> {
    let mut previous_workspace = vec![0; KERNEL_MEMORY];
    let mut last_sample = Instant::now();
    let mut next_control_check = last_sample;
    let terminal_input = active[0]
        .as_ref()
        .and_then(|init| init.kernel.stdin.as_ref())
        .filter(|input| input.tty)
        .cloned();
    loop {
        // Sample before waking blocked threads. A guest that slept through
        // multiple intervals contributes no runnable tasks for that time.
        let now = Instant::now();
        let elapsed = now.duration_since(last_sample);
        if elapsed >= super::load::INTERVAL {
            let intervals = elapsed.as_secs() / super::load::INTERVAL.as_secs();
            let init = active[0].as_ref().context("Missing guest init")?;
            init.kernel
                .task
                .rootfs
                .load
                .sample(task_counts(active).0, intervals);
            last_sample += Duration::from_secs(intervals * super::load::INTERVAL.as_secs());
        }
        if let Some(profile) = observer.profile() {
            profile.sample_if_due();
        }
        if let Some(input) = &terminal_input {
            let mut signals = [0; 64];
            let count = input.read_terminal_signals(&mut signals)?;
            if count != 0 {
                let init = active[0].as_ref().context("Missing guest init")?;
                let mut jobs = init.kernel.task.rootfs.jobs.borrow_mut();
                for &signal in &signals[..count] {
                    ensure!(
                        matches!(signal, SIGINT | SIGQUIT | SIGTSTP),
                        "Invalid terminal signal"
                    );
                    jobs.signal_foreground(signal);
                }
            }
        }
        let mut progressed = match gui.as_mut() {
            Some(bridge) => bridge.pump().context("Forwarding the guest GUI")?,
            None => false,
        };
        if let Some(control) = &mut control
            && now >= next_control_check
        {
            let serviced = control.pump(active, spare, workspaces, memory)?;
            progressed |= serviced;
            // Avoid an empty host read on every syscall of a busy guest.
            // Active streams and subscriptions still run on every pass.
            if !serviced && control.idle() {
                next_control_check = now + Duration::from_micros(50);
            }
        }
        let mut service_host_io =
            gui.is_some() || control.is_some() || observer.profile().is_some();
        if let Some(network) = active[0]
            .as_ref()
            .and_then(|init| init.kernel.network.as_ref())
        {
            let relayed = network
                .borrow_mut()
                .pump_egress()
                .context("Relaying guest network traffic")?;
            if let Some(relayed) = relayed {
                service_host_io = true;
                progressed |= relayed;
                progressed |= ports.pump(network).context("Forwarding guest ports")?;
            }
        }
        for index in 0..active.len() {
            let Some(mut process) = active[index].take() else {
                continue;
            };
            let child_slot = spare.iter().position(Option::is_some);
            process
                .kernel
                .set_child_task(child_slot.map(|slot| workspaces[slot].start as u64));
            // Finish vfork children first so the parent can reclaim its
            // address space before retiring its process slot.
            let step = if process.vfork_result.is_none()
                && control.as_ref().is_some_and(|c| c.stopping(index))
            {
                Step::Exit(ExitStatus::Signaled(SIGKILL))
            } else {
                process.step(memory, active, service_host_io, observer)?
            };
            match step {
                Step::Wait => {
                    active[index] = Some(process);
                    continue;
                }
                Step::Resume => {}
                Step::JobEvent(signal) => {
                    if let Some(parent) = process.parent.and_then(|parent| active[parent].as_mut())
                    {
                        parent.kernel.child_job_event(
                            process.kernel.task.pid,
                            signal,
                            process.kernel.usage_for_parent(),
                        )?;
                    }
                }
                Step::Fork(child) => {
                    let slot = child_slot.context("Missing guest child CPU slot")?;
                    active[slot] = process.fork(
                        child,
                        workspaces[slot].clone(),
                        index,
                        &mut spare[slot],
                        memory,
                    )?;
                    if active[slot].is_some()
                        && let Some(control) = &mut control
                    {
                        control.fork(index, slot);
                    }
                }
                Step::Exec(request) => {
                    ensure!(index != 0, "The initial task cannot replace its image");
                    let init_task = active[0]
                        .as_ref()
                        .context("Missing guest init")?
                        .kernel
                        .task
                        .current_task;
                    let parent = process.parent.and_then(|parent| active[parent].as_mut());
                    let parent_task = parent
                        .as_ref()
                        .map_or(init_task, |parent| parent.kernel.task.current_task);
                    process = process.exec(
                        request,
                        parent_task,
                        parent,
                        workspaces[index].clone(),
                        &mut previous_workspace,
                        memory,
                    )?;
                }
                Step::Exit(status) => {
                    if index == 0 {
                        if let Some(control) = control.take() {
                            control.finish(status, &process.kernel.task.rootfs.jobs)?;
                        }
                        return Ok(status.shell_status());
                    }
                    if let Some(control) = &mut control {
                        control.exited(index, process.kernel.task.pid, status);
                    }
                    for file in process.kernel.task.files.values() {
                        process
                            .kernel
                            .task
                            .rootfs
                            .record_locks
                            .close(file, process.kernel.task.pid);
                    }
                    if let Some(parent) = process.parent.and_then(|parent| active[parent].as_mut())
                    {
                        process.finish_vfork(parent, memory)?;
                        parent.kernel.child_exited(
                            process.kernel.task.pid,
                            status,
                            process.kernel.task.credentials.user.real,
                            process.kernel.usage_for_parent(),
                            &process.kernel.saved_limits(memory)?,
                        )?;
                    } else {
                        process
                            .kernel
                            .task
                            .rootfs
                            .jobs
                            .borrow_mut()
                            .reap(process.kernel.task.pid);
                    }
                    process.kernel.reap_zombie_children();
                    let init_task = active[0]
                        .as_ref()
                        .context("Missing guest init")?
                        .kernel
                        .task
                        .current_task;
                    for child in active.iter_mut().flatten() {
                        if child.parent == Some(index) {
                            child.kernel.task.set_parent(memory, init_task)?;
                            child.parent = None;
                            let mut jobs = child.kernel.task.rootfs.jobs.borrow_mut();
                            let pid = child.kernel.task.pid;
                            jobs.reparent(pid, 1);
                            for number in child.kernel.threads.parent_death_signals() {
                                jobs.queue_process_signal(
                                    pid,
                                    SignalInfo {
                                        number,
                                        code: 0, // SI_USER
                                        origin: SignalOrigin::Sender {
                                            pid: process.kernel.task.pid as u32,
                                            uid: process.kernel.task.credentials.user.real,
                                            status: 0,
                                        },
                                    },
                                );
                            }
                        }
                    }
                    let SyscallContext { task, cpu, .. } = process.kernel;
                    cpu.boot(0, 0)?;
                    task.user = Default::default();
                    // The reusable loader must not keep files alive until the next fork.
                    // Other processes retain their own references to inherited files.
                    task.files.clear();
                    spare[index] = Some(Spare::Recycled(task, cpu));
                    unix_sockets.roots_changed();
                    progressed = true;
                    continue;
                }
            }
            progressed = true;
            active[index] = Some(process);
        }
        unix_sockets.collect(
            active
                .iter()
                .flatten()
                .flat_map(|proc| proc.kernel.socket_roots()),
        );
        if !progressed {
            wait_for_guest(
                active,
                gui.as_ref(),
                ports,
                control.as_ref(),
                observer.profile(),
            )?;
            // The control descriptor can be the reason we woke up.
            next_control_check = now;
        }
    }
}

fn wait_for_guest(
    active: &[Option<Process<'_, '_>>],
    gui: Option<&GuiBridge>,
    ports: &PortBridge,
    control: Option<&Controller<'_>>,
    mut profile: Option<&mut Profile>,
) -> anyhow::Result<()> {
    let network = active[0]
        .as_ref()
        .and_then(|init| init.kernel.network.as_ref());
    let network_deadline = network.and_then(|network| network.borrow_mut().next_deadline());
    let egress_deadline =
        network.and_then(|network| network.borrow().egress.as_ref()?.next_deadline());
    let mut wait = PollWait {
        deadline: network_deadline
            .into_iter()
            .chain(egress_deadline)
            .chain(ports.next_deadline())
            .min(),
        ..PollWait::default()
    };
    let mut stdin = None;
    for process in active.iter().flatten() {
        wait.include(PollWait {
            deadline: process.kernel.timer_deadline(),
            ..PollWait::default()
        });
        if !process.stopped && process.vfork_result.is_none() {
            wait.include(process.stop.wait());
            process.kernel.threads.collect_waits(&mut wait);
            stdin = stdin.or(process.kernel.stdin.as_ref());
        }
    }
    if gui.is_some_and(GuiBridge::needs_polling) {
        let retry = Instant::now() + Duration::from_millis(2);
        wait.deadline = Some(wait.deadline.map_or(retry, |deadline| deadline.min(retry)));
    }
    // A profiling tick must not count as a guest wakeup or cause a syscall
    // retry. Stay in this wait until an actual event or guest deadline.
    loop {
        let tick = profile.as_deref().map(Profile::deadline);
        let deadline = wait.deadline.into_iter().chain(tick).min();
        let timeout = deadline.map(|deadline| {
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(60));
            rustix::event::Timespec {
                tv_sec: remaining.as_secs() as i64,
                tv_nsec: remaining.subsec_nanos().into(),
            }
        });
        let start = profile.as_ref().map(|_| Instant::now());
        let ready = match stdin {
            Some(input) => {
                let network = network.map(|network| network.borrow());
                let outbound = network
                    .as_ref()
                    .and_then(|network| network.egress.as_ref()?.poll_fd());
                input.wait_for_io(
                    wait.stdin,
                    wait.tcp_listener && wait.deadline.is_none(),
                    timeout.as_ref(),
                    [gui.map(GuiBridge::poll_fd), outbound],
                    control.map(Controller::poll_fd),
                )?
            }
            None => None,
        };
        let ready = match ready {
            Some(ready) => ready,
            None => {
                wait.deadline.context("All guest processes are waiting")?;
                match rustix::event::poll(&mut [], timeout.as_ref()) {
                    Ok(_) => false,
                    Err(rustix::io::Errno::INTR) => true,
                    Err(error) => {
                        return Err(error).context("Waiting for a guest syscall deadline");
                    }
                }
            }
        };
        if let (Some(profile), Some(start)) = (profile.as_deref_mut(), start) {
            profile.idle(start.elapsed());
            if !ready && tick == deadline && tick != wait.deadline {
                profile.sample_if_due();
                continue;
            }
        }
        break;
    }
    // A TCP timer can make a socket ready even when every guest task is blocked.
    if let Some(network) = network
        && network_deadline.is_some_and(|deadline| deadline <= Instant::now())
    {
        network.borrow_mut().poll();
    }
    Ok(())
}

#[cfg(test)]
fn continue_dynamic_loader(
    kernel: &mut SyscallContext<'_, '_>,
    memory: &mut [u8],
    symbols: &Symbols,
    mut event: CpuEvent,
    library_fd: u64,
) -> anyhow::Result<()> {
    let mut library_mappings = 0;
    let mut library_closed = false;
    let mut library_header = None;
    let mut stack_limit_read = false;
    let mut python_entered = false;
    let mut clock_read = false;
    let libpython = kernel
        .task
        .rootfs
        .file(b"/usr/local/lib/libpython3.14.so.1.0")?;
    for _ in 0..1024 {
        let name = syscall::name_of(event.syscall())?;
        let [address, size, prot, flags, fd, offset] = event.registers[..6].try_into()?;
        let pathname = if matches!(
            name,
            "__arm64_sys_openat"
                | "__arm64_sys_faccessat"
                | "__arm64_sys_readlinkat"
                | "__arm64_sys_newfstatat"
        ) {
            match kernel.cpu.user_c_string(&kernel.task.user, size)? {
                UserString::Value(path) => Some(path),
                _ => None,
            }
        } else {
            None
        };
        let displayed_path = pathname
            .as_deref()
            .map(|path| format!(" {}", String::from_utf8_lossy(path)))
            .unwrap_or_default();
        let expected = if name == "__arm64_sys_mmap" && flags & MAP_ANONYMOUS == 0 {
            let source = kernel.file_from_fd(fd)?;
            source
                .get(usize::try_from(offset)?..)
                .and_then(|tail| tail.get(..16))
                .map(<[u8]>::to_vec)
        } else {
            None
        };
        if !matches!(
            name,
            "__arm64_sys_mmap"
                | "__arm64_sys_mprotect"
                | "__arm64_sys_munmap"
                | "__arm64_sys_close"
                | "__arm64_sys_openat"
                | "__arm64_sys_mkdirat"
                | "__arm64_sys_renameat"
                | "__arm64_sys_pread64"
                | "__arm64_sys_read"
                | "__arm64_sys_newfstat"
                | "__arm64_sys_newfstatat"
                | "__arm64_sys_faccessat"
                | "__arm64_sys_set_tid_address"
                | "__arm64_sys_set_robust_list"
                | "__arm64_sys_rseq"
                | "__arm64_sys_brk"
                | "__arm64_sys_prlimit64"
                | "__arm64_sys_getrandom"
                | "__arm64_sys_clock_gettime"
                | "__arm64_sys_clock_getres"
                | "__arm64_sys_getpid"
                | "__arm64_sys_gettid"
                | "__arm64_sys_getuid"
                | "__arm64_sys_geteuid"
                | "__arm64_sys_getgid"
                | "__arm64_sys_getegid"
                | "__arm64_sys_futex"
                | "__arm64_sys_readlinkat"
                | "__arm64_sys_getcwd"
                | "__arm64_sys_lseek"
                | "__arm64_sys_getdents64"
                | "__arm64_sys_fcntl"
                | "__arm64_sys_rt_sigaction"
                | "__arm64_sys_rt_sigprocmask"
                | "__arm64_sys_write"
                | "__arm64_sys_ioctl"
                | "__arm64_sys_exit"
                | "__arm64_sys_exit_group"
                | "__arm64_sys_socket"
                | "__arm64_sys_connect"
        ) {
            ensure!(
                library_closed && library_mappings >= 2,
                "Dynamic loader stopped before mapping libpython's segments"
            );
            let (address, header): (u64, Vec<u8>) =
                library_header.context("Libpython's header was not mapped")?;
            assert_eq!(
                kernel
                    .cpu
                    .user_read(&kernel.task.user, address, header.len())?,
                Some(header)
            );
            ensure!(
                stack_limit_read,
                "The guest loader stopped before reading its stack limit"
            );
            ensure!(python_entered, "CPython's code did not reach getrandom");
            ensure!(clock_read, "CPython did not read the guest monotonic clock");
            bail!(
                "Stopped at {name} before Python exited, PC {:#x}, args {:x?}",
                event.pc,
                &event.registers[..6]
            );
        }
        let seek_before = if name == "__arm64_sys_lseek" && prot == 1 {
            kernel.file_position(memory, address).ok()
        } else {
            None
        };
        let result = kernel.dispatch_svc(memory, symbols, &event.registers, event.pc, event.sp);
        if let Err(error) = &result {
            if let Some(GuestExit(status)) = error.downcast_ref::<GuestExit>() {
                ensure!(
                    stack_limit_read && python_entered && clock_read,
                    "Guest exit preceded CPython startup"
                );
                assert_eq!(kernel.stdout, b"Kakuji OK\n");
                assert!(
                    kernel.stderr.is_empty(),
                    "Guest stderr: {}",
                    String::from_utf8_lossy(&kernel.stderr)
                );
                assert_eq!(*status, 7);
                println!(
                    "Guest stdout: {:?}",
                    String::from_utf8_lossy(&kernel.stdout)
                );
                println!(
                    "Guest exit code: {status} after {} AArch64 instructions.",
                    event.instructions
                );
                return Ok(());
            }
        }
        let result = result.with_context(|| format!("Handling {name} at PC {:#x}", event.pc))?;
        match name {
            "__arm64_sys_mmap" => {
                ensure!(
                    (result as i64) >= 0,
                    "mmap returned errno {}",
                    result as i64
                );
                assert_eq!(kernel.task.user.permissions(result), Some(prot & 7));
                if let Some(bytes) = expected {
                    assert_eq!(
                        &kernel.task.user.materialize(result)?[..16],
                        bytes.as_slice()
                    );
                    if fd == library_fd && !library_closed {
                        library_mappings += 1;
                        if offset == 0 && prot & READ != 0 && library_header.is_none() {
                            library_header = Some((result, bytes));
                        }
                    }
                }
                println!(
                    "mmap {result:#x} + {size:#x}, protection {prot:#x}, flags {flags:#x}, fd {}, offset {offset:#x}",
                    fd as i64
                );
            }
            "__arm64_sys_mprotect" => {
                assert_eq!(result as i64, 0);
                assert_eq!(kernel.task.user.permissions(address), Some(prot & 7));
                println!("mprotect {address:#x} + {size:#x}, protection {prot:#x}");
            }
            "__arm64_sys_munmap" => {
                assert_eq!(result as i64, 0);
                assert_eq!(kernel.task.user.permissions(address), None);
                println!("munmap {address:#x} + {size:#x}");
            }
            // CPython publishes bytecode atomically in a writable image.
            "__arm64_sys_renameat" => assert_eq!(result, 0),
            "__arm64_sys_close" if address == library_fd && !library_closed => {
                assert_eq!(result, 0);
                assert!(library_mappings >= 2);
                library_closed = true;
                println!("Closed the libpython fd with its mappings retained.");
            }
            "__arm64_sys_set_tid_address" => {
                assert_eq!(result, syscall::INITIAL_TID);
                assert_eq!(kernel.tid_address(memory)?, address);
                println!(
                    "Linux recorded the TID clear address {address:#x} for guest thread {result}."
                );
            }
            "__arm64_sys_set_robust_list" => {
                assert_eq!(result, 0);
                assert_eq!(kernel.robust_list(memory)?, address);
                println!("Linux recorded the guest robust futex list at {address:#x}.");
            }
            "__arm64_sys_prlimit64" if [address, size, prot] == [0, 3, 0] => {
                assert_eq!(result, 0);
                let bytes = kernel
                    .cpu
                    .user_read(&kernel.task.user, flags, 16)?
                    .context("Missing guest stack limit")?;
                assert_eq!(read_u64(&bytes, 0)?, USER_STACK_BYTES);
                assert_eq!(read_u64(&bytes, 8)?, u64::MAX);
                stack_limit_read = true;
                println!("Linux reported the guest stack limit as {USER_STACK_BYTES} bytes.");
            }
            "__arm64_sys_getrandom" => {
                assert_eq!(result, size);
                if let Some(offset) = kernel
                    .task
                    .user
                    .executable_file_offset(event.registers[30], libpython)
                {
                    python_entered = true;
                    println!(
                        "CPython called getrandom from libpython file offset {offset:#x} and received {result} bytes."
                    );
                }
            }
            "__arm64_sys_clock_gettime" if address == 1 && !clock_read => {
                assert_eq!(result, 0);
                let bytes = kernel
                    .cpu
                    .user_read(&kernel.task.user, size, 16)?
                    .context("Missing guest clock result")?;
                assert!(read_u64(&bytes, 8)? < 1_000_000_000);
                clock_read = true;
                println!("CPython read the guest monotonic clock.");
            }
            "__arm64_sys_getcwd" => {
                assert_eq!(result, 2);
                assert_eq!(
                    kernel
                        .cpu
                        .user_read(&kernel.task.user, address, 2)?
                        .as_deref(),
                    Some(b"/\0".as_slice())
                );
                println!("Linux returned / as the guest working directory.");
            }
            "__arm64_sys_newfstatat" if result == 0 => {
                let bytes = kernel
                    .cpu
                    .user_read(&kernel.task.user, prot, syscall::STAT_SIZE)?
                    .context("Missing guest pathname stat result")?;
                if let Some(path) = pathname
                    .as_deref()
                    .filter(|path| !path.is_empty() && *path != b"/proc/self/exe")
                {
                    let metadata = kernel.task.rootfs.file_metadata(path, flags & 0x100 == 0)?;
                    assert_eq!(
                        read_u64(&bytes, syscall::STAT_FIELD_1 as u64)?,
                        metadata.inode
                    );
                    assert_eq!(
                        read_u32(&bytes, syscall::STAT_FIELD_2 as u64)?,
                        u64::from(metadata.mode)
                    );
                    assert_eq!(
                        read_u64(&bytes, syscall::STAT_FIELD_8 as u64)?,
                        metadata.size
                    );
                }
                println!("Linux returned stat data for{displayed_path}.");
            }
            "__arm64_sys_lseek" if (result as i64) >= 0 => {
                assert_eq!(kernel.file_position(memory, address)?, result);
                if let Some(before) = seek_before {
                    assert_eq!(before.checked_add_signed(size as i64), Some(result));
                }
                println!("Linux moved guest fd {address} to byte {result}.");
            }
            "__arm64_sys_getdents64" if (result as i64) > 0 => {
                let bytes = kernel
                    .cpu
                    .user_read(&kernel.task.user, size, usize::try_from(result)?)?
                    .context("Missing guest directory entries")?;
                let mut records = bytes.as_slice();
                let mut last_cookie = 0;
                while !records.is_empty() {
                    let length =
                        read_u16(records, syscall::LINUX_DIRENT64_FIELD_2 as u64)? as usize;
                    ensure!(
                        length > syscall::LINUX_DIRENT64_FIELD_4 && length.is_multiple_of(8),
                        "Invalid guest dirent64 length"
                    );
                    let (record, rest) = records
                        .split_at_checked(length)
                        .context("Truncated guest dirent64")?;
                    ensure!(
                        !read_c_string(record, syscall::LINUX_DIRENT64_FIELD_4 as u64)?.is_empty(),
                        "Empty guest directory entry"
                    );
                    let cookie = read_u64(record, syscall::LINUX_DIRENT64_FIELD_1 as u64)?;
                    ensure!(
                        cookie > last_cookie,
                        "Guest directory cookies failed to advance"
                    );
                    last_cookie = cookie;
                    records = rest;
                }
                assert_eq!(kernel.file_position(memory, address)?, last_cookie);
                println!(
                    "Linux wrote {result} bytes of directory entries through cookie {last_cookie}."
                );
            }
            _ => println!("{name}{displayed_path} returned {}", result as i64),
        }
        kernel.cpu.syscall_result(result)?;
        event = kernel.cpu.until_syscall(&kernel.task.user)?;
    }
    bail!("Guest exceeded 1024 startup syscalls")
}

#[test]
fn resident_pages_follow_mapping_changes() -> anyhow::Result<()> {
    let mut vm = AddressSpace::default();
    let code = 0x10000;
    let data = 0x20000;
    let page = data..data + PAGE as u64;
    let fixed = MAP_PRIVATE | MAP_FIXED;
    let words = [
        0xd2a0_0041u32, // mov x1, #0x20000
        0xf940_0020,    // ldr x0, [x1]
        0xd400_0001,    // svc #0
        0x17ff_fffe,    // b back to ldr
    ];
    let instructions: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
    vm.map(
        code,
        PAGE as u64,
        READ | EXECUTE,
        fixed,
        Some((super::FileSource::Image(FileData::Bytes(&instructions)), 0)),
    )?;
    vm.map(data, PAGE as u64, READ | WRITE, fixed, None)?;
    assert_eq!(vm.write(data, &42u64.to_le_bytes()), 0);
    vm.protect(page.clone(), VM_MAY_ACCESS | READ)?;
    let mut cpu = CpuProbe::start(code, 0)?;
    assert_eq!(cpu.until_syscall(&vm)?.registers[0], 42);

    vm.protect(page.clone(), VM_MAY_ACCESS | READ | WRITE)?;
    cpu.protect_pages(page.clone(), READ | WRITE)?;
    assert_eq!(cpu.user_write(&mut vm, data, &77u64.to_le_bytes())?, 0);
    vm.protect(page.clone(), VM_MAY_ACCESS | READ)?;
    cpu.protect_pages(page.clone(), READ)?;
    cpu.snapshot_memory(&mut vm)?;
    assert_eq!(&vm.materialize(data)?[..8], &77u64.to_le_bytes());

    vm.protect(page.clone(), VM_MAY_ACCESS)?;
    cpu.protect_pages(page.clone(), 0)?;
    cpu.syscall_result(0)?;
    let fault = cpu.run()?;
    assert_eq!(
        fault.stop,
        Stop::Fault {
            address: data,
            access: Access::Read
        }
    );

    vm.map(data, PAGE as u64, READ | WRITE, fixed, None)?;
    cpu.invalidate_pages(page.clone())?;
    assert_eq!(vm.write(data, &99u64.to_le_bytes()), 0);
    assert_eq!(cpu.until_syscall(&vm)?.registers[0], 99);

    vm.unmap(data, PAGE as u64)?;
    cpu.invalidate_pages(page)?;
    cpu.syscall_result(0)?;
    let fault = cpu.run()?;
    assert_eq!(
        fault.stop,
        Stop::Fault {
            address: data,
            access: Access::Read
        }
    );
    cpu.finish()
}

#[test]
#[ignore = "requires KAKUJI_TEST_IMAGE with a linux/arm64 Python image tar"]
fn loaded_programs_resume_after_linux_syscalls() -> anyhow::Result<()> {
    let rootfs = initramfs::python_rootfs()?;
    let programs: &[(&[u8], &[&[u8]])] = &[
        (
            b"/usr/local/bin/python3",
            &[
                b"python3",
                b"-c",
                b"print('Kakuji OK'); raise SystemExit(7)",
            ],
        ),
        (b"/init", &[b"/init"]),
    ];
    for &(path, args) in programs {
        let mut memory = vec![0; KERNEL_MEMORY];
        let mut symbols = Symbols::default();
        let mut loader = ElfLoader::new(&mut memory, &mut symbols, &rootfs, true)?;
        loader.prepare(&mut memory, path, args, &[])?;
        let bprm = loader.bprm;
        assert_eq!(
            load_elf_binary(&mut memory, &symbols, &mut loader, bprm)? as i32,
            0
        );
        let initial_pc = read_u64(&memory, loader.stack + PT_REGS_PC)?;
        let initial_sp = read_u64(&memory, loader.stack + PT_REGS_SP)?;
        let mut cpu = CpuProbe::start(initial_pc, initial_sp)?;
        let event = cpu.until_syscall(&loader.user)?;
        assert!(event.instructions > 0);
        assert_eq!(
            loader.user.read(event.pc - 4, 4)?,
            0xd400_0001u32.to_le_bytes()
        );
        assert!(event.sp <= initial_sp && event.sp & 15 == 0);
        assert_eq!(event.syscall(), SYS_BRK);
        assert_eq!(event.registers[0], 0);
        let stack_base = initial_sp & !(PAGE as u64 - 1);
        let resident_stack = cpu.resident_page(stack_base)?;
        let argc = read_u64(&resident_stack, initial_sp - stack_base)?;
        assert_eq!(argc, args.len() as u64);
        let brk_field = loader.mm + super::ANON_12_FIELD_33 as u64;
        let initial_break = read_u64(&memory, brk_field)?;
        let mut kernel = SyscallContext::new(&mut loader, &mut cpu, &mut memory, &mut symbols)?;
        let result =
            kernel.dispatch_svc(&mut memory, &symbols, &event.registers, event.pc, event.sp)?;
        assert_eq!(result, initial_break);
        assert_ne!(result, 0);
        println!(
            "{} reached brk(0) at PC {:#x} after {} instructions and {} populated pages. Linux returned {result:#x}.",
            String::from_utf8_lossy(path),
            event.pc,
            event.instructions,
            kernel.cpu.resident_pages()
        );
        kernel.cpu.syscall_result(result)?;
        let mut next = kernel.cpu.until_syscall(&kernel.task.user)?;
        assert!(next.instructions > event.instructions);
        if path == b"/init" {
            assert_eq!(next.syscall(), SYS_BRK);
            let requested = next.registers[0];
            assert!(requested > initial_break);
            let result =
                kernel.dispatch_svc(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(result, requested);
            assert_eq!(read_u64(&memory, brk_field)?, result);
            assert_eq!(kernel.task.user.permissions(result - 1), Some(READ | WRITE));
            assert_eq!(kernel.task.user.read(result - 4, 4)?, [0; 4]);
            println!("Linux extended /init's heap to {result:#x}.");
            kernel.cpu.syscall_result(result)?;
            next = kernel.cpu.until_syscall(&kernel.task.user)?;
            assert_eq!(
                syscall::name_of(next.syscall())?,
                "__arm64_sys_set_tid_address"
            );
        } else {
            assert_eq!(syscall::name_of(next.syscall())?, "__arm64_sys_readlinkat");
            assert_eq!(next.registers[0] as i32, -100);
            let UserString::Value(path) = kernel
                .cpu
                .user_c_string(&kernel.task.user, next.registers[1])?
            else {
                bail!("Python supplied an unreadable readlinkat path");
            };
            assert_eq!(path, b"/proc/self/exe");
            let expected = b"/usr/local/bin/python3.14";
            let buffer = next.registers[2];
            let guard = buffer + expected.len() as u64;
            let previous_byte = kernel.cpu.user_read(&kernel.task.user, guard, 1)?;
            let result =
                kernel.dispatch_svc(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(result, expected.len() as u64);
            assert_eq!(
                kernel
                    .cpu
                    .user_read(&kernel.task.user, buffer, expected.len())?
                    .as_deref(),
                Some(expected.as_slice())
            );
            assert_eq!(
                kernel.cpu.user_read(&kernel.task.user, guard, 1)?,
                previous_byte
            );
            println!(
                "Linux returned {} for Python's readlinkat on {}.",
                String::from_utf8_lossy(expected),
                String::from_utf8_lossy(&path)
            );
            kernel.cpu.syscall_result(result)?;
            next = kernel.cpu.until_syscall(&kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall())?, "__arm64_sys_faccessat");
            let UserString::Value(path) = kernel
                .cpu
                .user_c_string(&kernel.task.user, next.registers[1])?
            else {
                bail!("Python supplied an unreadable faccessat path");
            };
            assert_eq!(path, b"/etc/ld.so.preload");
            let result =
                kernel.dispatch_svc(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(result as i64, -2);
            println!(
                "Linux checked for {} in the guest rootfs and returned ENOENT.",
                String::from_utf8_lossy(&path)
            );
            kernel.cpu.syscall_result(result)?;
            next = kernel.cpu.until_syscall(&kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall())?, "__arm64_sys_openat");
            let UserString::Value(path) = kernel
                .cpu
                .user_c_string(&kernel.task.user, next.registers[1])?
            else {
                bail!("Python supplied an unreadable openat path");
            };
            let fd =
                kernel.dispatch_svc(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(
                fd,
                3,
                "Expected the first guest descriptor for {}",
                String::from_utf8_lossy(&path)
            );
            let library = rootfs.file(&path)?;
            assert_eq!(kernel.file_from_fd(fd)?, library);
            println!(
                "Linux opened {} as guest fd {fd}.",
                String::from_utf8_lossy(&path)
            );
            kernel.cpu.syscall_result(fd)?;
            next = kernel.cpu.until_syscall(&kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall())?, "__arm64_sys_read");
            assert_eq!(next.registers[0], fd);
            let count = usize::try_from(next.registers[2])?.min(library.len());
            let address = next.registers[1];
            let result =
                kernel.dispatch_svc(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(result, count as u64);
            assert!(count >= 64 && library.starts_with(b"\x7fELF"));
            assert_eq!(
                kernel
                    .cpu
                    .user_read(&kernel.task.user, address, count)?
                    .as_deref(),
                Some(&library[..count])
            );
            assert_eq!(kernel.file_position(&memory, fd)?, result);
            println!("Linux read {count} bytes of the guest library into the loader's buffer.");
            kernel.cpu.syscall_result(result)?;
            next = kernel.cpu.until_syscall(&kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall())?, "__arm64_sys_newfstat");
            assert_eq!(next.registers[0], fd);
            let address = next.registers[1];
            let result =
                kernel.dispatch_svc(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(result, 0);
            let bytes = kernel
                .cpu
                .user_read(&kernel.task.user, address, syscall::STAT_SIZE)?
                .context("Missing guest fstat output")?;
            let metadata = rootfs.file_metadata(&path, true)?;
            assert_eq!(
                read_u64(&bytes, syscall::STAT_FIELD_1 as u64)?,
                metadata.inode
            );
            assert_eq!(
                read_u64(&bytes, syscall::STAT_FIELD_8 as u64)?,
                library.len() as u64
            );
            println!(
                "Linux reported the guest library's size as {} bytes.",
                library.len()
            );
            kernel.cpu.syscall_result(result)?;
            next = kernel.cpu.until_syscall(&kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall())?, "__arm64_sys_mmap");
            assert_eq!(next.registers[4] as i64, -1);
            assert_ne!(next.registers[3] & 0x20, 0);
            assert_eq!(next.registers[5], 0);
            println!(
                "Python requested an anonymous mmap: {:#x} bytes, prot {:#x}, flags {:#x}.",
                next.registers[1], next.registers[2], next.registers[3]
            );
            continue_dynamic_loader(&mut kernel, &mut memory, &symbols, next, fd)?;
            drop(kernel);
            cpu.finish()?;
            continue;
        }
        println!(
            "Stopped at {} (ARM64 syscall {}) after {} instructions, PC {:#x}, LR {:#x}, args {:x?}.",
            syscall::name_of(next.syscall())?,
            next.syscall(),
            next.instructions,
            next.pc,
            next.registers[30],
            &next.registers[..6]
        );
        drop(kernel);
        cpu.finish()?;
    }
    Ok(())
}
