use crate::diagnostic::Required as _;
use crate::diagnostic::{bail, ensure};
use crate::kernel::{KernelError, KernelResult};
use std::cell::RefCell;
use std::ops::Range;
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::guest::io::{GuestInput, Output, TerminalSignalError, WaitError};
#[cfg(test)]
use crate::guest::memory::{read_c_string, read_u16};
use crate::guest::memory::{read_u32, read_u64, write_u32};
use crate::guest::shared_memory::SharedMemory;
use crate::host::gui::bridge::GuiChannel;
use crate::host::{egress::Channel, process::WorkerCpu};
#[cfg(test)]
use crate::image::FileData;
use crate::image::ImageRootfs;
use crate::network::NetworkPolicy;
#[cfg(test)]
use anyhow::Context as _;

#[cfg(test)]
use super::address_space::{
    AddressSpace, EXECUTE, MAP_FIXED, MAP_PRIVATE, READ, VM_MAY_ACCESS, WRITE,
};
use super::address_space::{PAGE, PRIVATE_MEMORY_LIMIT};
#[cfg(test)]
use super::cpu::Access;
use super::cpu::{CpuEvent, CpuFault, CpuProbe, MemoryFault, Registers, Stop, UserString};
use super::credentials::{ImageUserError, TaskCredentials};
use super::event_log::Events;
use super::job_control::{
    ExitStatus, SIGCONT, SIGINT, SIGKILL, SIGQUIT, SIGSEGV, SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU,
    SignalInfo, SignalOrigin,
};
use super::{
    ELF_HWCAP_BASE, ELF_HWCAP_SHA2, ElfLoader, KERNEL_MEMORY, PT_REGS_PC, PT_REGS_SP, Symbols,
    initramfs,
};
#[cfg(test)]
use super::{USER_STACK_BYTES, load_elf_binary};

#[path = "control.rs"]
mod control;
#[path = "parallel.rs"]
mod parallel;
#[path = "process_memory.rs"]
mod process_memory;
use control::Controller;
#[path = "dns.rs"]
mod dns;
#[path = "egress.rs"]
mod egress;
#[path = "gui_bridge.rs"]
mod gui_bridge;
#[path = "inet.rs"]
mod inet;
#[path = "netlink.rs"]
mod netlink;
#[path = "port_bridge.rs"]
mod port_bridge;
#[path = "profile.rs"]
mod profile;
pub(crate) use profile::{Observer, Profile};
#[path = "syscall.rs"]
mod syscall;
#[path = "syscall_result.rs"]
mod syscall_result;
#[path = "tcp_loopback.rs"]
mod tcp_loopback;
#[path = "tun.rs"]
mod tun;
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
use syscall::{Delivery, SyscallContext};
pub(super) use syscall::{FileState, Pipe};
use syscall::{PollWait, SYS_EXIT, SYS_RT_SIGRETURN, SYS_SCHED_YIELD, SYS_SYSINFO, ThreadStop};
use syscall_result::{Completion, SyscallError, SyscallResult, decode_return};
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
    mut environment: crate::guest::EnvironmentConfig,
    working_dir: &[u8],
    user: &str,
    stdin: GuestInput,
    mounts: Vec<std::rc::Rc<crate::host::mount::Mount>>,
    gui: Option<GuiChannel>,
    outbound: Option<(Channel, NetworkPolicy)>,
    event_log: Option<crate::guest::diagnostic::JsonLines>,
    control: Option<crate::control::bridge::Worker>,
    observer: &mut impl Observer,
) -> KernelResult<u8> {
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
    let (shared_memory, mut cpus, hwcap, workers) = match cpu {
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
            Vec::new(),
        ),
        WorkerCpu::Rust {
            memory: bytes,
            parallel,
            ..
        } => {
            let budget = crate::guest::memory_budget::MemoryBudget::new(bytes);
            let shared = SharedMemory::with_budget(budget.clone());
            rootfs.ipc_storage = Rc::new(super::sysv_ipc::Storage::new(budget.clone()));
            rootfs.memory_budget = Some(budget);
            rootfs.temporary.get_mut().use_budget(shared.clone(), bytes);
            (
                shared,
                (0..count).map(|_| None).collect::<Vec<_>>(),
                ELF_HWCAP_BASE,
                parallel,
            )
        }
    };
    rootfs.shared_memory = Some(shared_memory);
    // Resolve the image user before mounts can hide the image's account files.
    let (credentials, home) = match TaskCredentials::for_image(&rootfs, user) {
        Ok(identity) => identity,
        Err(ImageUserError::Internal(error)) => return Err(KernelError::Diagnostic(error)),
        Err(ImageUserError::Read(path, error)) => {
            return Err(
                KernelError::Io(error).context(format!("Reading guest account table {path}"))
            );
        }
        Err(
            error @ (ImageUserError::EmptyUser
            | ImageUserError::MissingUser(_)
            | ImageUserError::MissingGroup(_)
            | ImageUserError::InvalidIds
            | ImageUserError::NotRegular(_)
            | ImageUserError::TooLarge(_)),
        ) => bail!("{error}"),
    };
    rootfs.install_mounts(mounts)?;
    rootfs.event_log = event_log;
    if outbound
        .as_ref()
        .is_some_and(|(_, policy)| policy.egress_enabled())
    {
        use initramfs::ResolverError;
        match rootfs.install_resolver() {
            Ok(()) => {}
            Err(error @ (ResolverError::Lookup(_) | ResolverError::NotImageDirectory)) => {
                bail!("{error}")
            }
        }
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
    let (task, cpu) = spare[0]
        .take()
        .or_invariant("Missing guest init CPU")?
        .start(
            &mut memory,
            &mut symbols,
            &rootfs,
            hwcap,
            workspaces[0].clone(),
        )?;
    let env = environment.resolve(&home, stdin.tty, control.is_some());
    task.credentials = credentials;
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
            .map_err(|errno| {
                KernelError::Io(std::io::Error::from_raw_os_error(errno)).context(format!(
                    "Opening guest working directory {}",
                    String::from_utf8_lossy(working_dir)
                ))
            })?
            .into();
        let egress = outbound.map(|(channel, policy)| egress::Egress::new(channel, policy));
        let network = Rc::new(RefCell::new(Network::new(egress)));
        init.network = Some(network.clone());
        rootfs
            .jobs
            .borrow_mut()
            .start(init.task.pid, &init.task.credentials, stdin.tty);
        init.publish_proc_links();
        let unix_sockets = init.unix_sockets.clone();
        let stdio = control.as_ref().is_some_and(|worker| worker.stdio());
        let mut control = control.map(|worker| {
            Controller::new(
                worker,
                &env,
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
            parallel::Pool::new(workers, active.len()),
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
            .map_err(|e| e.context("Flushing published TCP connections"))?;
        if let Some(egress) = network.borrow_mut().egress.as_mut() {
            egress
                .finish()
                .map_err(|e| KernelError::Io(e).context("Flushing the network broker"))?;
        }
        status
    };
    for cpu in cpus.into_iter().flatten() {
        cpu.finish()?;
    }
    Ok(status)
}

fn boot_cpu(cpu: &mut CpuProbe, task: &ElfLoader<'_>, memory: &[u8]) -> KernelResult<()> {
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
    fn recycle(task: &'a mut ElfLoader<'image>, cpu: &'a mut CpuProbe) -> Self {
        task.user = Default::default();
        task.files.clear();
        task.program = Rc::default();
        Self::Recycled(task, cpu)
    }

    fn start(
        self,
        memory: &mut [u8],
        symbols: &mut Symbols,
        rootfs: &'image super::Rootfs,
        hwcap: u64,
        workspace: Range<usize>,
    ) -> KernelResult<(&'a mut ElfLoader<'image>, &'a mut CpuProbe)> {
        Self::claim(&mut Some(self), memory, symbols, rootfs, hwcap, workspace)
    }

    // A rejected control command leaves its slot available for the next
    // attempt. Do not remove the slot until all fallible work has finished.
    fn claim(
        slot: &mut Option<Self>,
        memory: &mut [u8],
        symbols: &mut Symbols,
        rootfs: &'image super::Rootfs,
        hwcap: u64,
        workspace: Range<usize>,
    ) -> KernelResult<(&'a mut ElfLoader<'image>, &'a mut CpuProbe)> {
        let spare = slot.as_mut().or_invariant("Missing guest execution slot")?;
        // Even before the first fork, Linux clone may write the child task
        // header. A recycled slot may also contain the previous task's arena.
        let end = match spare {
            Self::Fresh(..) => workspace.start + super::TASK_STRUCT_SIZE,
            Self::Recycled(task, _) => task.arena.next,
        };
        memory[workspace.start..end].fill(0);
        let loader = ElfLoader::in_workspace(memory, symbols, rootfs, true, hwcap, workspace)?;
        if let Self::Fresh(_, cpu) = spare
            && cpu.is_none()
        {
            let budget = rootfs
                .memory_budget
                .as_ref()
                .or_invariant("Missing Rust CPU memory budget")?;
            **cpu = Some(CpuProbe::rust(budget.capacity(), rootfs.monotonic));
        }
        match slot.take() {
            Some(Self::Fresh(task, Some(cpu))) => Ok((task.insert(loader), cpu)),
            Some(Self::Recycled(task, cpu)) => {
                *task = loader;
                Ok((task, cpu))
            }
            missing @ (None | Some(Self::Fresh(_, None))) => {
                *slot = missing;
                bail!("Missing initialized guest CPU")
            }
        }
    }
}

enum ParentChange {
    Exit(u64),
    Exec,
}

struct Process<'a, 'image> {
    kernel: SyscallContext<'a, 'image>,
    symbols: Symbols,
    parent: Option<usize>,
    stop: ThreadStop,
    stopped: bool,
    // The diagnostic CPU cannot hand off a live address space.
    snapshot_vfork: Option<u64>,
    wakes_vfork_parent: bool,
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
            snapshot_vfork: None,
            wakes_vfork_parent: false,
            thread_syscalls: 0,
        }
    }

    fn account_cpu(&mut self, elapsed: Duration) -> bool {
        self.kernel.threads.user_time += elapsed;
        self.kernel.threads.process_user_time += elapsed;
        let user_time = &self.kernel.task.rootfs.user_time;
        user_time.set(user_time.get() + elapsed);
        self.kernel.cpu_timers.active() && self.kernel.charge_user_timers(elapsed)
    }

    fn step(
        &mut self,
        completed: bool,
        memory: &mut [u8],
        peers: &mut [Option<Self>],
        service_host_io: bool,
        observer: &mut impl Observer,
    ) -> KernelResult<Step> {
        self.kernel.notify_async_io();
        self.kernel.expire_timers();
        self.kernel.check_cpu_limit(memory)?;
        if self.snapshot_vfork.is_some() {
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
            Some(Delivery::Default(signal @ (SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU)))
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
        if completed {
            // The process has already used this turn's instruction budget.
            // Deliver pending signals and service timers above on every turn.
            self.thread_syscalls = 0;
            self.kernel.switch_thread(memory, &mut self.stop, false)?;
            return Ok(Step::Resume);
        }
        // switch_thread skips parked threads. Count only the threads it can
        // select so a blocked syscall is retried at most once in this turn.
        let mut visits = 1;
        if self.kernel.threads.count() > 1 || self.stop.parked() {
            let now = Instant::now();
            self.stop.expire(now);
            visits += self.kernel.threads.expire_and_count_runnable(now);
        }
        for _ in 0..visits {
            if !self.stop.parked() {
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
        peers: &mut [Option<Self>],
        service_host_io: bool,
        observer: &mut impl Observer,
    ) -> KernelResult<Step> {
        if let ThreadStop::Retry(event, _) = &self.stop
            && self.kernel.pipe_read_sleeping(&event.registers)
        {
            return Ok(Step::Wait);
        }
        self.kernel.cpu.reconcile_shared_pages()?;
        let retry = matches!(self.stop, ThreadStop::Retry(..));
        let mut cpu_signal = false;
        let (event, dispatch_start) =
            match std::mem::replace(&mut self.stop, ThreadStop::Ready { preempted: false }) {
                ThreadStop::Retry(event, wait) => {
                    self.kernel.poll_wait = wait;
                    self.kernel.poll_wait.timer = None;
                    self.kernel.poll_wait.stdout = false;
                    self.kernel.poll_wait.stderr = false;
                    self.kernel.poll_wait.allow_idle = false;
                    self.kernel.poll_wait.progressed = false;
                    (*event, Instant::now())
                }
                ThreadStop::Linger(wait) => {
                    if wait.pending() {
                        self.stop = ThreadStop::Linger(wait);
                        return Ok(Step::Wait);
                    }
                    self.kernel.cpu.syscall_result(0)?;
                    return Ok(Step::Resume);
                }
                ThreadStop::Complete(result) => {
                    self.kernel.cpu.syscall_result(result)?;
                    return Ok(Step::Resume);
                }
                ThreadStop::Ready { .. } => {
                    // exec can reset the CPU counter between slices.
                    let retired = self.kernel.cpu.retired;
                    let start = Instant::now();
                    let preempt = service_host_io
                        || self.kernel.threads.has_runnable()
                        || peers.iter().any(Option::is_some)
                        || self.kernel.timer_deadline().is_some()
                        || self.kernel.cpu_timers.active()
                        || self.kernel.stdin.as_ref().is_some_and(|input| input.tty);
                    let result =
                        self.kernel
                            .cpu
                            .run_to_event(&mut self.kernel.task.user, preempt, observer);
                    let stopped_at = Instant::now();
                    let elapsed = stopped_at.duration_since(start);
                    if let Some(profile) = observer.profile() {
                        profile.cpu(elapsed, self.kernel.cpu.retired - retired);
                    }
                    let event = match result {
                        Ok(event) => event,
                        Err(error) => {
                            return Err(error
                                .context(format!("Running guest PID {}", self.kernel.task.pid)));
                        }
                    };
                    cpu_signal = self.account_cpu(elapsed);
                    let fault = match event.stop {
                        Stop::Budget => {
                            self.stop = ThreadStop::Ready { preempted: true };
                            return Ok(Step::Resume);
                        }
                        Stop::Syscall => None,
                        #[cfg(kakuji_kwemu)]
                        Stop::Interrupt => {
                            bail!("Unexpected kwemu interrupt at PC {:#x}", event.pc)
                        }
                        Stop::OutOfMemory => return Ok(Step::Exit(ExitStatus::Signaled(SIGKILL))),
                        Stop::Illegal(word) => Some(CpuFault::Illegal(word)),
                        Stop::Breakpoint(word) => Some(CpuFault::Breakpoint(word)),
                        Stop::Misaligned(address) => Some(CpuFault::Misaligned {
                            address,
                            instruction: event.pc & 3 != 0,
                        }),
                        Stop::Fault { address, access } => Some(CpuFault::Memory {
                            address,
                            access,
                            cause: if self.kernel.task.user.permissions(address).is_some() {
                                MemoryFault::Protection
                            } else {
                                MemoryFault::Unmapped
                            },
                        }),
                        Stop::FileAccess { address, access } => Some(CpuFault::Memory {
                            address,
                            access,
                            cause: MemoryFault::FileAccess,
                        }),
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
                        self.kernel.events().cpu_fault(
                            event.pc,
                            fault,
                            matches!(step, Step::Resume),
                        );
                        return Ok(step);
                    }
                    (event, stopped_at)
                }
                ThreadStop::Futex(_) | ThreadStop::Vfork(_) => {
                    bail!("Attempted to run a sleeping guest thread")
                }
            };
        let kernel_start = self
            .kernel
            .cpu_timers
            .start_syscall()
            .map_err(KernelError::ThreadClock)?;
        if event.syscall() == SYS_RT_SIGRETURN {
            let result = self.kernel.return_from_signal(memory, event.sp);
            let elapsed = dispatch_start.elapsed();
            self.kernel
                .account_syscall(elapsed, kernel_start)
                .map_err(KernelError::ThreadClock)?;
            if let Some(profile) = observer.profile() {
                profile.syscall(event.syscall() as u32, retry, elapsed);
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
        } else if event.syscall() == syscall::SYS_GET_ROBUST_LIST {
            self.kernel
                .select_robust_peer(memory, peers, event.registers[0] as u32)?;
        }
        self.kernel.reserve_peer_slots(peers);
        let restricted = self.kernel.task.user.dump_restricted;
        let mut result = self.kernel.dispatch_svc(
            peers,
            memory,
            &self.symbols,
            &event.registers,
            event.pc,
            event.sp,
        );
        if restricted != self.kernel.task.user.dump_restricted {
            self.kernel.publish_dump_policy(peers);
        }
        // The truncating task may not map the file at all. Drop private
        // copies in every address space before another guest thread runs.
        let shrinks = self.kernel.task.rootfs.temporary.borrow().take_shrinks();
        for shrink in shrinks {
            self.kernel
                .cpu
                .shrink_file(&mut self.kernel.task.user, shrink)?;
            for peer in peers.iter_mut().flatten() {
                peer.kernel
                    .cpu
                    .shrink_file(&mut peer.kernel.task.user, shrink)?;
            }
        }
        if let Ok(Completion::Returned(value)) = result {
            result = match event.syscall() {
                syscall::SYS_TGKILL | syscall::SYS_TKILL if value == 0 => {
                    match self.kernel.finish_thread_signal(peers) {
                        Ok(register) => decode_return(register),
                        Err(error) => Err(SyscallError::Internal(KernelError::Diagnostic(error))),
                    }
                }
                syscall::SYS_OPENAT => self
                    .kernel
                    .finish_proc_snapshot(memory, peers, value)
                    .map(|()| Completion::Returned(value))
                    .map_err(SyscallError::Internal),
                syscall::SYS_LSEEK if value == 0 => self
                    .kernel
                    .finish_proc_snapshot(memory, peers, u64::from(event.registers[0] as u32))
                    .map(|()| Completion::Returned(value))
                    .map_err(SyscallError::Internal),
                _ => Ok(Completion::Returned(value)),
            };
        }
        self.kernel.publish_files(memory, peers)?;
        let elapsed = dispatch_start.elapsed();
        cpu_signal |= self
            .kernel
            .account_syscall(elapsed, kernel_start)
            .map_err(KernelError::ThreadClock)?;
        if let Some(profile) = observer.profile() {
            let number = event.syscall() as u32;
            profile.syscall(number, retry, elapsed);
            if matches!(result, Ok(Completion::Returned(count)) if (count as i64) > 0) {
                self.kernel
                    .profile_stream(profile, number, event.registers[0] as u32);
            }
        }
        let poll_wait = std::mem::take(&mut self.kernel.poll_wait);
        let result = match result {
            Ok(Completion::Returned(value)) => value,
            Err(SyscallError::Guest(errno)) => errno.encode(),
            Ok(Completion::Exited(status)) => {
                if event.syscall() == SYS_EXIT && self.kernel.threads.count() > 1 {
                    let exiting = self.kernel.threads.tid();
                    self.kernel.release_robust_lists(memory, false)?;
                    self.kernel.clear_thread_tid(memory)?;
                    self.kernel.switch_thread(memory, &mut self.stop, true)?;
                    self.reparent_threads(peers, ParentChange::Exit(exiting));
                    self.thread_syscalls = 0;
                    return Ok(Step::Resume);
                }
                return Ok(Step::Exit(ExitStatus::Exited(status)));
            }
            Err(SyscallError::Internal(error)) => {
                let number = event.syscall() as u32;
                self.kernel
                    .events()
                    .aborted_syscall(number, syscall::short_name(number), event.pc);
                return Err(error.context(format!(
                    "Handling ARM64 syscall {} ({}) at guest PC {:#x} (args {:x?})",
                    event.syscall(),
                    syscall::name_of(event.syscall()).unwrap_or("unknown"),
                    event.pc,
                    &event.registers[..6],
                )));
            }
        };
        // A CPU timer can cross its deadline during the same step that
        // blocks. Give its signal a delivery turn before waiting for I/O.
        if let Some(wait) = self.kernel.linger_wait.take() {
            // The descriptor is already gone. Never retry close on its number.
            self.stop = ThreadStop::Linger(wait);
            return Ok(Step::Resume);
        }
        if let Some(wait) = self.kernel.threads.take_wait() {
            self.stop = ThreadStop::Futex(wait);
            return Ok(if cpu_signal { Step::Resume } else { Step::Wait });
        }
        if std::mem::take(&mut self.kernel.waiting) {
            if !retry {
                self.kernel.hold_blocked_files(&event.registers)?;
            }
            self.stop = ThreadStop::Retry(Box::new(event), poll_wait);
            // The new mask may have unblocked an already-pending signal.
            // Recheck delivery once before suspending the guest.
            if cpu_signal
                || poll_wait.progressed
                || (!retry
                    && poll_wait.restore_signal_mask.is_some()
                    && self.kernel.has_unblocked_signal(memory)?)
            {
                return Ok(Step::Resume);
            }
            return Ok(Step::Wait);
        }
        if retry {
            self.kernel.release_blocked_files()?;
        }
        if let Some(mask) = poll_wait.restore_signal_mask {
            self.kernel.restore_wait_mask(memory, mask)?;
        }
        if result == -38i64 as u64 && self.kernel.task.rootfs.event_log.is_some() {
            let number = event.syscall() as u32;
            self.kernel
                .events()
                .unsupported_syscall(number, syscall::short_name(number));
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
        use syscall::InitReportError;
        match self.kernel.reported_status() {
            Ok(None) => {}
            Ok(Some(status)) => return Ok(Step::Exit(ExitStatus::Exited(status))),
            Err(InitReportError::Encoding(error)) => return Err(KernelError::Utf8(error)),
            Err(InitReportError::Status(error)) => {
                return Err(KernelError::InitStatus(error));
            }
            Err(InitReportError::Mismatch(error)) => {
                return Err(KernelError::Diagnostic(error));
            }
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
    ) -> KernelResult<Option<Self>> {
        let kernel = &mut self.kernel;
        // CLONE_PIDFD writes only to the parent's address space. Snapshot
        // private memory before that write. A vfork shares the updated bytes.
        let live = child.share_vm && kernel.cpu.supports_shared_vm();
        let private = if child.share_vm {
            None
        } else {
            Some(
                kernel
                    .cpu
                    .fork_memory(&kernel.task.user, child.pid as u32)?,
            )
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
        } else if live {
            // The caller hands its VM to the child after register setup.
            Default::default()
        } else {
            kernel.cpu.snapshot_memory(&mut kernel.task.user)?;
            kernel.task.user.clone()
        };
        let spare = spare.take().or_invariant("Missing guest child CPU")?;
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
        // The translated brk path reads the mm layout in the child's
        // kernel workspace, even for an ordinary copy-on-write fork.
        let fields = super::ANON_12_FIELD_28..super::ANON_12_FIELD_38 + 8;
        memory.copy_within(
            kernel.task.mm as usize + fields.start..kernel.task.mm as usize + fields.end,
            task.mm as usize + fields.start,
        );
        let personality = read_u32(
            memory,
            kernel.task.current_task + super::TASK_STRUCT_FIELD_50 as u64,
        )?;
        write_u32(
            memory,
            task.current_task + super::TASK_STRUCT_FIELD_50 as u64,
            personality as u32,
        )?;
        task.credentials.clone_from(&kernel.task.credentials);
        task.write_credentials(memory)?;
        task.set_parent(memory, kernel.task.current_task)?;
        task.user = user;
        task.program = kernel.task.program.clone();
        task.exec_finalized = true;
        let files = kernel.inherited_files(memory, false)?;
        let mut spawned = SyscallContext::new(task, cpu, memory, &mut symbols)?;
        spawned.restore_limits(memory, &kernel.saved_limits(memory)?)?;
        spawned.inherit_signals(kernel, memory, child.share_vm && !child.vfork)?;
        if child.clear_sighand {
            // Match copy_sighand: reset caught handlers but keep SIG_IGN.
            syscall::flush_signal_handlers(memory, &symbols, &mut spawned, child.task, 0)?;
        }
        spawned.task.rootfs.jobs.borrow_mut().fork(
            kernel.task.pid,
            child.pid,
            child.exit_signal,
        )?;
        if let Some((_, fd)) = child.pidfd {
            kernel.finish_clone_pidfd(memory, child.pid, fd)?;
        }
        if child.share_undo {
            kernel.share_process_undo(&mut spawned);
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
        if child.share_files {
            kernel.share_files_with(&mut spawned);
        }
        if live {
            spawned.vm = kernel.vm.clone();
            kernel.give_vm_to(&mut spawned, memory)?;
        }
        spawned.install_child_tid(memory, child)?;
        if child.vfork {
            if child.share_vm && !live {
                self.snapshot_vfork = Some(child.pid);
            } else {
                self.stop = ThreadStop::Vfork(child.pid);
            }
        } else {
            kernel.cpu.syscall_result(child.pid)?;
        }
        let mut process = Self::new(spawned, symbols, Some(parent_index));
        process.wakes_vfork_parent = child.vfork;
        Ok(Some(process))
    }

    fn notify_parent_death(&self, parent_pid: u64, uid: u32) {
        let mut jobs = self.kernel.task.rootfs.jobs.borrow_mut();
        for number in self.kernel.threads.parent_death_signals() {
            jobs.queue_process_signal(
                self.kernel.task.pid,
                SignalInfo {
                    number,
                    code: 0, // SI_USER
                    origin: SignalOrigin::Sender {
                        pid: parent_pid as u32,
                        uid,
                    },
                },
            );
        }
    }

    fn reparent_threads(&mut self, peers: &[Option<Process<'_, '_>>], change: ParentChange) {
        if self.kernel.children.is_empty() {
            return;
        }
        let pid = self.kernel.task.pid;
        let tid = self.kernel.threads.tid();
        let reaper = match change {
            // Guest TIDs are allocated monotonically. The oldest surviving
            // thread is the leader, or its first live sibling.
            ParentChange::Exit(_) => self.kernel.threads.ids().fold(tid, u64::min),
            ParentChange::Exec => pid,
        };
        for (&child_pid, child) in &mut self.kernel.children {
            let notify = match change {
                ParentChange::Exit(exiting) if child.parent_tid != exiting => continue,
                ParentChange::Exit(_) => true,
                // The exec caller survives under the group leader's ID.
                ParentChange::Exec => child.parent_tid != tid,
            };
            child.parent_tid = reaper;
            if notify
                && let Some(child) = peers
                    .iter()
                    .flatten()
                    .find(|p| p.kernel.task.pid == child_pid)
            {
                child.notify_parent_death(pid, self.kernel.task.credentials.user.real);
            }
        }
    }

    fn exec(
        mut self,
        request: ExecRequest,
        parent_task: u64,
        peers: &mut [Option<Self>],
        workspace: Range<usize>,
        previous_workspace: &mut [u8],
        memory: &mut [u8],
    ) -> KernelResult<Self> {
        // Save just the used prefix, leaving unallocated file slots untouched.
        let personality = read_u32(
            memory,
            self.kernel.task.current_task + super::TASK_STRUCT_FIELD_50 as u64,
        )?;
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
        // The translated ELF loader applies its own personality changes.
        write_u32(
            memory,
            next_task.current_task + super::TASK_STRUCT_FIELD_50 as u64,
            personality as u32,
        )?;
        // A procfs exec may refer to another process's unlinked executable.
        if let Some(program) = request.retained {
            next_task.program = program;
        }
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
        self.kernel.release_robust_lists(memory, true)?;
        self.kernel.clear_sibling_tids()?;
        self.reparent_threads(peers, ParentChange::Exec);
        self.kernel.leave_vm(peers, memory)?;
        if let Some(parent_process) = self.parent.and_then(|parent| peers[parent].as_mut()) {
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
        let user_time = kernel.threads.user_time;
        let process_user_time = kernel.threads.process_user_time;
        let system_time = kernel.threads.system_time;
        let process_system_time = kernel.threads.process_system_time;
        let peak_resident_pages = kernel.cpu.peak_resident_pages;
        let reaped_usage = kernel.reaped_usage;
        let alarm = kernel.alarm;
        let cpu_timers = kernel.cpu_timers;
        let signals = kernel.exec_signals(memory)?;
        let tid = kernel.threads.tid();
        let semaphores = kernel.semaphores.exec(tid, kernel.task.pid);
        let children = std::mem::take(&mut kernel.children);
        let SyscallContext { task, cpu, .. } = kernel;
        memory[old].copy_from_slice(previous_workspace);
        *task = next_task;
        task.rootfs.jobs.borrow_mut().exec(task.pid, tid)?;
        boot_cpu(cpu, task, memory)?;
        let mut kernel = SyscallContext::new(task, cpu, memory, &mut symbols)?;
        kernel.semaphores = semaphores;
        kernel.restore_limits(memory, &limits)?;
        kernel.stdin = stdin;
        kernel.working_directory = working_directory;
        kernel.publish_proc_links();
        kernel.next_pid = next_pid;
        kernel.network = network;
        kernel.async_io = async_io;
        kernel.epolls = epolls;
        kernel.unix_sockets = unix_sockets;
        kernel.umask = umask;
        kernel.clocks = clocks;
        kernel.threads.controls = controls;
        kernel.threads.user_time = user_time;
        kernel.threads.process_user_time = process_user_time;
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

    fn finish_vfork(&mut self, parent: &mut Self, memory: &[u8]) -> KernelResult<()> {
        if !self.wakes_vfork_parent {
            return Ok(());
        }
        let pid = self.kernel.task.pid;
        if parent.snapshot_vfork == Some(pid) {
            self.kernel.clear_thread_tid(memory)?;
            self.kernel
                .cpu
                .snapshot_memory(&mut self.kernel.task.user)?;
            parent
                .kernel
                .cpu
                .resume_vfork(&parent.kernel.task.user, &mut self.kernel.task.user)?;
            std::mem::swap(&mut parent.kernel.task.user, &mut self.kernel.task.user);
            parent.kernel.cpu.syscall_result(pid)?;
            parent.snapshot_vfork = None;
        } else {
            parent.kernel.threads.finish_vfork(&mut parent.stop, pid);
        }
        Ok(())
    }
}

fn task_counts(active: &[Option<Process<'_, '_>>]) -> (usize, usize) {
    let mut running = 0;
    let mut total = 0;
    for process in active.iter().flatten() {
        total += process.kernel.threads.count();
        if !process.stopped && process.snapshot_vfork.is_none() {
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
    mut pool: Option<parallel::Pool>,
    active: &mut [Option<Process<'a, 'image>>],
    spare: &mut [Option<Spare<'a, 'image>>],
    workspaces: &[Range<usize>],
    memory: &mut [u8],
    unix_sockets: &UnixSocketRegistry<'image>,
    mut gui: Option<GuiBridge>,
    ports: &mut PortBridge,
    mut control: Option<Controller<'_>>,
    observer: &mut impl Observer,
) -> KernelResult<u8> {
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
            let init = active[0].as_ref().or_invariant("Missing guest init")?;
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
            let count = match input.read_terminal_signals(&mut signals) {
                Ok(count) => count,
                Err(error @ (TerminalSignalError::Poll(e) | TerminalSignalError::Read(e))) => {
                    return Err(KernelError::Os(e).context(error.to_string()));
                }
            };
            if count != 0 {
                let init = active[0].as_ref().or_invariant("Missing guest init")?;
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
            Some(bridge) => bridge
                .pump()
                .map_err(|e| e.context("Forwarding the guest GUI"))?,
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
                .map_err(|e| KernelError::Io(e).context("Relaying guest network traffic"))?;
            if let Some(relayed) = relayed {
                service_host_io = true;
                progressed |= relayed;
                progressed |= ports.pump(network);
            }
        }
        if let Some(pool) = &mut pool {
            pool.run(active, control.as_ref(), observer)?;
        }
        for index in 0..active.len() {
            let Some(mut process) = active[index].take() else {
                continue;
            };
            let child_slot = spare.iter().position(Option::is_some);
            process
                .kernel
                .set_child_task(child_slot.map(|slot| workspaces[slot].start as u64));
            // A lone vfork caller can process timers and fatal signals
            // without taking the child's pages back on every syscall.
            if !matches!(process.stop, ThreadStop::Vfork(_)) || process.kernel.threads.count() > 1 {
                process.kernel.activate_vm(active, memory)?;
            }
            let step = if process.snapshot_vfork.is_none()
                && control.as_ref().is_some_and(|c| c.stopping(index))
            {
                Step::Exit(ExitStatus::Signaled(SIGKILL))
            } else {
                let completed = pool.as_ref().is_some_and(|pool| pool.completed(index));
                process.step(completed, memory, active, service_host_io, observer)?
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
                        parent
                            .kernel
                            .child_job_event(memory, &process.kernel, signal)?;
                    }
                }
                Step::Fork(child) => {
                    let slot = child_slot.or_invariant("Missing guest child CPU slot")?;
                    active[slot] = process.fork(
                        child,
                        workspaces[slot].clone(),
                        index,
                        &mut spare[slot],
                        memory,
                    )?;
                    process.kernel.publish_files(memory, active)?;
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
                        .or_invariant("Missing guest init")?
                        .kernel
                        .task
                        .current_task;
                    let parent_task = process
                        .parent
                        .and_then(|parent| active[parent].as_ref())
                        .map_or(init_task, |parent| parent.kernel.task.current_task);
                    process = process.exec(
                        request,
                        parent_task,
                        active,
                        workspaces[index].clone(),
                        &mut previous_workspace,
                        memory,
                    )?;
                }
                Step::Exit(status) => {
                    process.kernel.activate_vm(active, memory)?;
                    process.kernel.release_robust_lists(memory, true)?;
                    if process.kernel.shares_vm() {
                        process.kernel.clear_sibling_tids()?;
                        process.kernel.leave_vm(active, memory)?;
                    }
                    if index == 0 {
                        if let Some(control) = control.take() {
                            control.finish(status, &process.kernel.task.rootfs.jobs)?;
                        }
                        return Ok(status.shell_status());
                    }
                    if let Some(control) = &mut control {
                        control.exited(index, process.kernel.task.pid, status);
                    }
                    if let Some(parent) = process.parent.and_then(|parent| active[parent].as_mut())
                    {
                        process.finish_vfork(parent, memory)?;
                        parent.kernel.child_exited(
                            memory,
                            process.kernel.task.pid,
                            status,
                            process.kernel.task.credentials.user.real,
                            process.kernel.usage_for_parent(),
                            process.kernel.zombie_snapshot(memory)?,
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
                        .or_invariant("Missing guest init")?
                        .kernel
                        .task
                        .current_task;
                    for child in active.iter_mut().flatten() {
                        if child.parent == Some(index) {
                            child.kernel.task.set_parent(memory, init_task)?;
                            child.parent = None;
                            let pid = child.kernel.task.pid;
                            child.kernel.task.rootfs.jobs.borrow_mut().reparent(pid, 1);
                            child.notify_parent_death(
                                process.kernel.task.pid,
                                process.kernel.task.credentials.user.real,
                            );
                        }
                    }
                    let SyscallContext { task, cpu, .. } = process.kernel;
                    cpu.boot(0, 0)?;
                    spare[index] = Some(Spare::recycle(task, cpu));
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
) -> KernelResult<()> {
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
        if !process.stopped && process.snapshot_vfork.is_none() {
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
                match input.wait_for_io(
                    wait.stdin,
                    wait.allow_idle && wait.deadline.is_none(),
                    timeout.as_ref(),
                    [
                        gui.map(GuiBridge::poll_fd),
                        outbound,
                        wait.stdout.then(|| Output::Stdout.interest()),
                        wait.stderr.then(|| Output::Stderr.interest()),
                    ],
                    control.map(Controller::poll_fd),
                ) {
                    Ok(ready) => ready,
                    Err(WaitError::LauncherClosed(closed)) => {
                        return Err(KernelError::LauncherClosed(closed));
                    }
                    Err(error @ (WaitError::Poll(e) | WaitError::Probe(e))) => {
                        return Err(KernelError::Os(e).context(error.to_string()));
                    }
                    Err(error @ (WaitError::UnexpectedEvents(_) | WaitError::UnexpectedData)) => {
                        bail!("{error}")
                    }
                }
            }
            None => None,
        };
        let ready = match ready {
            Some(ready) => ready,
            None => {
                wait.deadline
                    .or_invariant("All guest processes are waiting")?;
                match rustix::event::poll(&mut [], timeout.as_ref()) {
                    Ok(_) => false,
                    Err(rustix::io::Errno::INTR) => true,
                    Err(error) => {
                        return Err(
                            KernelError::Os(error).context("Waiting for a guest syscall deadline")
                        );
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
        let name =
            syscall::name_of(event.syscall()).context("Unknown Linux syscall table entry")?;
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
                | "__arm64_sys_sched_getaffinity"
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
        let result =
            kernel.dispatch_svc(&[], memory, symbols, &event.registers, event.pc, event.sp);
        let result = match result {
            Ok(Completion::Returned(value)) => value,
            Err(SyscallError::Guest(errno)) => errno.encode(),
            Err(SyscallError::Internal(error)) => {
                return Err(error)
                    .with_context(|| format!("Handling {name} at PC {:#x}", event.pc));
            }
            Ok(Completion::Exited(status)) => {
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
                assert_eq!(status, 7);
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
        };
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
            "__arm64_sys_sched_getaffinity" => {
                // With /proc/self/maps available, glibc also queries affinity
                // while it discovers the initial thread's stack.
                assert_eq!(result, 8);
                let mask = kernel
                    .cpu
                    .user_read(&kernel.task.user, prot, 8)?
                    .context("Missing guest CPU affinity mask")?;
                assert_eq!(read_u64(&mask, 0)?, super::GUEST_CPU_MASK);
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
        event = kernel.cpu.until_syscall(&mut kernel.task.user)?;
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
    assert_eq!(vm.write(data, &42u64.to_le_bytes())?, 0);
    vm.protect(page.clone(), VM_MAY_ACCESS | READ)
        .expect("protect test pages");
    let mut cpu = CpuProbe::start(code, 0)?;
    assert_eq!(cpu.until_syscall(&mut vm)?.registers[0], 42);

    vm.protect(page.clone(), VM_MAY_ACCESS | READ | WRITE)
        .expect("protect test pages");
    cpu.protect_pages(page.clone(), READ | WRITE)?;
    assert_eq!(cpu.user_write(&mut vm, data, &77u64.to_le_bytes())?, 0);
    vm.protect(page.clone(), VM_MAY_ACCESS | READ)
        .expect("protect test pages");
    cpu.protect_pages(page.clone(), READ)?;
    cpu.snapshot_memory(&mut vm)?;
    assert_eq!(&vm.materialize(data)?[..8], &77u64.to_le_bytes());

    vm.protect(page.clone(), VM_MAY_ACCESS)
        .expect("protect test pages");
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
    assert_eq!(vm.write(data, &99u64.to_le_bytes())?, 0);
    assert_eq!(cpu.until_syscall(&mut vm)?.registers[0], 99);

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
    Ok(cpu.finish()?)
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
        let event = cpu.until_syscall(&mut loader.user)?;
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
            kernel.expect_return(&mut memory, &symbols, &event.registers, event.pc, event.sp)?;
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
        let mut next = kernel.cpu.until_syscall(&mut kernel.task.user)?;
        assert!(next.instructions > event.instructions);
        if path == b"/init" {
            assert_eq!(next.syscall(), SYS_BRK);
            let requested = next.registers[0];
            assert!(requested > initial_break);
            let result =
                kernel.expect_return(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(result, requested);
            assert_eq!(read_u64(&memory, brk_field)?, result);
            assert_eq!(kernel.task.user.permissions(result - 1), Some(READ | WRITE));
            assert_eq!(kernel.task.user.read(result - 4, 4)?, [0; 4]);
            println!("Linux extended /init's heap to {result:#x}.");
            kernel.cpu.syscall_result(result)?;
            next = kernel.cpu.until_syscall(&mut kernel.task.user)?;
            assert_eq!(
                syscall::name_of(next.syscall()),
                Some("__arm64_sys_set_tid_address")
            );
        } else {
            assert_eq!(
                syscall::name_of(next.syscall()),
                Some("__arm64_sys_readlinkat")
            );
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
                kernel.expect_return(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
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
            next = kernel.cpu.until_syscall(&mut kernel.task.user)?;
            assert_eq!(
                syscall::name_of(next.syscall()),
                Some("__arm64_sys_faccessat")
            );
            let UserString::Value(path) = kernel
                .cpu
                .user_c_string(&kernel.task.user, next.registers[1])?
            else {
                bail!("Python supplied an unreadable faccessat path");
            };
            assert_eq!(path, b"/etc/ld.so.preload");
            let result =
                kernel.expect_return(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
            assert_eq!(result as i64, -2);
            println!(
                "Linux checked for {} in the guest rootfs and returned ENOENT.",
                String::from_utf8_lossy(&path)
            );
            kernel.cpu.syscall_result(result)?;
            next = kernel.cpu.until_syscall(&mut kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall()), Some("__arm64_sys_openat"));
            let UserString::Value(path) = kernel
                .cpu
                .user_c_string(&kernel.task.user, next.registers[1])?
            else {
                bail!("Python supplied an unreadable openat path");
            };
            let fd =
                kernel.expect_return(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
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
            next = kernel.cpu.until_syscall(&mut kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall()), Some("__arm64_sys_read"));
            assert_eq!(next.registers[0], fd);
            let count = usize::try_from(next.registers[2])?.min(library.len());
            let address = next.registers[1];
            let result =
                kernel.expect_return(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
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
            next = kernel.cpu.until_syscall(&mut kernel.task.user)?;
            assert_eq!(
                syscall::name_of(next.syscall()),
                Some("__arm64_sys_newfstat")
            );
            assert_eq!(next.registers[0], fd);
            let address = next.registers[1];
            let result =
                kernel.expect_return(&mut memory, &symbols, &next.registers, next.pc, next.sp)?;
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
            next = kernel.cpu.until_syscall(&mut kernel.task.user)?;
            assert_eq!(syscall::name_of(next.syscall()), Some("__arm64_sys_mmap"));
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
            syscall::name_of(next.syscall()).context("Unknown Linux syscall table entry")?,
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
