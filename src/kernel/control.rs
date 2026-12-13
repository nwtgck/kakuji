// Additional commands are independent processes in this scheduler. Their
// parent in Linux is PID 1, but the launcher owns their exit notifications.
// The initial /init must only wait for the command it started itself.
use crate::diagnostic::Required as _;
use crate::diagnostic::{DiagnosticError, ensure};
use crate::kernel::{KernelError, KernelResult};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::ErrorKind;
use std::ops::Range;

use super::super::{Rootfs, credentials::TaskCredentials, job_control::JobControl};
use super::syscall::{ControlIo, PID_MAX};
use super::{ExecEntry, ExitStatus, Process, Spare, Symbols, SyscallContext, boot_cpu};
use crate::control::bridge::{CHUNK, Command, Event, ProcessInfo, Size, Snapshot, WINDOW, Worker};

pub(super) struct Controller<'a> {
    worker: Worker,
    env: &'a crate::guest::Environments<'a>,
    directory: &'a [u8],
    credentials: TaskCredentials,
    sessions: VecDeque<Session>,
    // Slot ownership survives exec, reparenting and guest changes of session.
    // A new occupant of a recycled slot must never inherit its old stream.
    owners: Vec<Option<u64>>,
    pending: Option<Event>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum InstallError {
    #[error("Attaching guest terminal (errno {0})")]
    Terminal(i32),
    #[error(transparent)]
    Internal(KernelError),
}

// An additional command can fail independently of the primary process.
// There is deliberately no conversion from StartError to KernelError.
#[derive(Debug, thiserror::Error)]
enum StartError {
    #[error("Guest process limit reached")]
    ProcessLimit,
    #[error("Too many pending guest executions")]
    PendingLimit,
    #[error("No more guest process IDs available")]
    PidLimit,
    #[error("Guest command not found: {0}")]
    NotFound(String),
    #[error("Permission denied for guest command {0}")]
    PermissionDenied(String),
    #[error("{operation}: {source}")]
    Guest {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Setup(KernelError),
    #[error(transparent)]
    InvalidState(#[from] crate::diagnostic::DiagnosticError),
}

impl StartError {
    fn guest(operation: &'static str, errno: i32) -> Self {
        Self::Guest {
            operation,
            source: std::io::Error::from_raw_os_error(errno),
        }
    }
}

struct Session {
    stream: u64,
    pid: u64,
    io: ControlIo,
    input: VecDeque<u8>,
    closing: bool,
    credit: usize,
    eof: [bool; 2],
    next_stderr: bool,
    prefer_output: bool,
    status: Option<ExitStatus>,
    cancelled: bool,
}

// A launcher disconnect can surface on either half of the duplex channel.
fn bridge_io<T>(result: std::io::Result<T>) -> KernelResult<T> {
    result.map_err(|error| match error.kind() {
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => {
            KernelError::LauncherClosed(crate::guest::io::LauncherClosed)
        }
        _ => KernelError::Io(error).context("Exchanging control messages with the launcher"),
    })
}

impl<'a> Controller<'a> {
    pub(super) fn new(
        worker: Worker,
        env: &'a crate::guest::Environments<'a>,
        directory: &'a [u8],
        credentials: TaskCredentials,
        slots: usize,
    ) -> Self {
        Self {
            worker,
            env,
            directory,
            credentials,
            sessions: VecDeque::new(),
            owners: vec![None; slots],
            pending: None,
        }
    }

    pub(super) fn attach_primary(
        &mut self,
        init: &mut SyscallContext<'_, '_>,
        memory: &mut [u8],
    ) -> KernelResult<()> {
        let (io, ends) = ControlIo::pipes();
        match ends.install(init, memory) {
            Ok(()) => {}
            Err(InstallError::Terminal(errno)) => {
                return Err(KernelError::Io(std::io::Error::from_raw_os_error(errno))
                    .context("Attaching primary terminal"));
            }
            Err(InstallError::Internal(error)) => return Err(error),
        }
        self.owners[0] = Some(0);
        self.sessions.push_back(Session::new(0, init.task.pid, io));
        Ok(())
    }

    pub(super) fn poll_fd(&self) -> rustix::event::PollFd<'_> {
        self.worker.poll_fd()
    }

    pub(super) fn idle(&self) -> bool {
        self.sessions.is_empty() && self.pending.is_none() && !self.worker.observer().enabled()
    }

    pub(super) fn fork(&mut self, parent: usize, child: usize) {
        self.owners[child] = self.owners[parent];
    }

    pub(super) fn stopping(&self, index: usize) -> bool {
        self.owners[index].is_some_and(|stream| {
            self.sessions
                .iter()
                .any(|s| s.stream == stream && (s.cancelled || s.status.is_some()))
        })
    }

    pub(super) fn exited(&mut self, index: usize, pid: u64, status: ExitStatus) {
        if let Some(stream) = self.owners[index].take()
            && let Some(session) = self
                .sessions
                .iter_mut()
                .find(|s| s.stream == stream && s.pid == pid)
        {
            session.status = Some(status);
            session.input.clear();
        }
    }

    fn send(&mut self, event: Event) -> KernelResult<bool> {
        if bridge_io(self.worker.try_send(&event))? {
            return Ok(true);
        }
        self.pending = Some(event);
        Ok(false)
    }

    // Bounded work per scheduler pass. Each execution has its own input and
    // output window. A stalled reader can fill its own pipes, never the rest.
    pub(super) fn pump<'slot, 'image>(
        &mut self,
        active: &mut [Option<Process<'slot, 'image>>],
        spare: &mut [Option<Spare<'slot, 'image>>],
        workspaces: &[Range<usize>],
        memory: &mut [u8],
    ) -> KernelResult<bool> {
        let init = active[0].as_ref().or_invariant("Missing guest init")?;
        // Give /init the first process slot even when a client connects
        // before the initial image has loaded.
        if init.kernel.next_pid.get() == 2 {
            return Ok(false);
        }
        let jobs = &init.kernel.task.rootfs.jobs;
        if !bridge_io(self.worker.flush())? {
            return Ok(false);
        }
        let mut progressed = self.pending.is_some();
        if let Some(event) = self.pending.take()
            && !self.send(event)?
        {
            return Ok(false);
        }
        if let Some(command) = bridge_io(self.worker.try_recv())? {
            progressed = true;
            match command {
                Command::Inspect { stream } => {
                    // Read only the scheduler's live guest state. This also
                    // works when there is no slot for another process.
                    let budget = init.kernel.task.rootfs.memory_budget.as_ref();
                    let mut processes = Vec::new();
                    for process in active.iter().flatten() {
                        let (name, state) = process.command_and_state()?;
                        processes.push(ProcessInfo {
                            pid: process.kernel.task.pid,
                            name,
                            state,
                        });
                    }
                    processes.sort_unstable_by_key(|p| p.pid);
                    let snapshot = Snapshot {
                        memory_limit: budget.map(|m| m.capacity()),
                        memory_used: budget.map(|m| m.used()),
                        processes,
                    };
                    if !self.send(Event::Snapshot { stream, snapshot })? {
                        return Ok(true);
                    }
                }
                Command::Exec { stream, argv, tty } => {
                    let result = self.start(stream, &argv, tty, active, spare, workspaces, memory);
                    let event = match result {
                        Ok(()) => Event::Started { stream },
                        // Review the fate of the session for each new failure.
                        Err(
                            error @ (StartError::ProcessLimit
                            | StartError::PendingLimit
                            | StartError::PidLimit
                            | StartError::NotFound(_)
                            | StartError::PermissionDenied(_)
                            | StartError::Guest { .. }
                            | StartError::Setup(_)
                            | StartError::InvalidState(_)),
                        ) => Event::Rejected {
                            stream,
                            message: format!("{error:#}").chars().take(512).collect(),
                        },
                    };
                    if !self.send(event)? {
                        return Ok(true);
                    }
                }
                Command::Data { stream, .. }
                | Command::Eof { stream }
                | Command::Credit { stream, .. }
                | Command::Resize { stream, .. }
                | Command::Cancel { stream } => {
                    // Data, cancellation or credit may be in flight at exit.
                    if let Some(session) = self.sessions.iter_mut().find(|s| s.stream == stream) {
                        session.accept(command, jobs)?;
                    }
                }
            }
        }
        for _ in 0..self.sessions.len() {
            let Some(mut session) = self.sessions.pop_front() else {
                break;
            };
            let idle = !self.owners.contains(&Some(session.stream));
            let (event, moved) = session.service(jobs, idle)?;
            progressed |= moved;
            if !matches!(event, Some(Event::Exit { .. })) {
                self.sessions.push_back(session);
            }
            if let Some(event) = event {
                progressed = true;
                if !self.send(event)? {
                    break;
                }
            }
        }
        Ok(progressed)
    }

    fn start<'slot, 'image>(
        &mut self,
        stream: u64,
        argv: &[Vec<u8>],
        tty: Option<Size>,
        active: &mut [Option<Process<'slot, 'image>>],
        spare: &mut [Option<Spare<'slot, 'image>>],
        workspaces: &[Range<usize>],
        memory: &mut [u8],
    ) -> Result<(), StartError> {
        let init = &active[0]
            .as_ref()
            .or_invariant("Missing guest init")?
            .kernel;
        ensure!(
            stream != 0 && self.sessions.iter().all(|s| s.stream != stream),
            "Invalid guest execution stream"
        );
        let index = spare
            .iter()
            .position(Option::is_some)
            .ok_or(StartError::ProcessLimit)?;
        // Also bound the number of completed commands still draining output.
        if self.sessions.len() >= spare.len() {
            return Err(StartError::PendingLimit);
        }
        let pid = init.next_pid.get();
        if pid >= PID_MAX {
            return Err(StartError::PidLimit);
        }
        let rootfs = init.task.rootfs;
        let cwd = rootfs
            .working_directory(self.directory, self.credentials.file_identity(false))
            .map_err(|errno| StartError::guest("Opening guest working directory", errno))?;
        let directory = cwd
            .path(rootfs)
            .or_invariant("Missing guest working directory")?;
        let path = self.executable(rootfs, &directory, &argv[0])?;
        let argv: Vec<_> = argv.iter().map(Vec::as_slice).collect();
        let (io, ends) = match tty {
            None => ControlIo::pipes(),
            Some(size) => {
                match ControlIo::terminal(size, &rootfs.jobs, self.credentials.user.effective) {
                    Ok(io) => io,
                    Err(errno) => {
                        return Err(StartError::guest("Allocating guest terminal", errno));
                    }
                }
            }
        };
        let mut symbols = Symbols::default();
        let (task, cpu) = Spare::claim(
            &mut spare[index],
            memory,
            &mut symbols,
            rootfs,
            init.task.hwcap,
            workspaces[index].clone(),
        )
        .map_err(StartError::Setup)?;
        task.pid = pid;
        task.credentials.clone_from(&self.credentials);
        let mut load = || -> Result<(), StartError> {
            task.write_credentials(memory)
                .map_err(|fault| StartError::Setup(KernelError::Memory(fault)))?;
            let result = task
                .exec_command(
                    memory,
                    &mut symbols,
                    init.task.current_task,
                    &path,
                    &argv,
                    self.env.for_tty(tty.is_some()),
                    ExecEntry::Child,
                )
                .map_err(StartError::Setup)? as i32;
            if result < 0 {
                return Err(StartError::guest("Executing guest program", -result));
            }
            ensure!(result == 0, "Unexpected guest exec result {result}");
            boot_cpu(cpu, task, memory).map_err(StartError::Setup)
        };
        if let Err(error) = load() {
            spare[index] = Some(Spare::recycle(task, cpu));
            return Err(error);
        }
        let mut kernel = match SyscallContext::try_new(task, cpu, memory, &mut symbols) {
            Ok(kernel) => kernel,
            Err(failure) => {
                spare[index] = Some(Spare::recycle(failure.task, failure.cpu));
                return Err(StartError::Setup(failure.error));
            }
        };
        kernel.working_directory = cwd.into();
        kernel.clocks = init.clocks;
        kernel.threads.controls.started = init.clocks.elapsed();
        kernel
            .threads
            .controls
            .set_name(path.rsplit(|&b| b == b'/').next().unwrap_or_default());
        kernel.next_pid = init.next_pid.clone();
        kernel.network = init.network.clone();
        kernel.async_io = init.async_io.clone();
        kernel.epolls = init.epolls.clone();
        kernel.unix_sockets = init.unix_sockets.clone();
        {
            let mut jobs = rootfs.jobs.borrow_mut();
            jobs.start(pid, &kernel.task.credentials, false);
            jobs.reparent(pid, 1);
        }
        kernel.publish_proc_links();
        if let Err(error) = ends.install(&mut kernel, memory) {
            rootfs.jobs.borrow_mut().reap(pid);
            let SyscallContext { task, cpu, .. } = kernel;
            spare[index] = Some(Spare::recycle(task, cpu));
            return Err(match error {
                InstallError::Terminal(errno) => {
                    StartError::guest("Attaching guest terminal", errno)
                }
                InstallError::Internal(error) => StartError::Setup(error),
            });
        }
        init.next_pid.set(pid + 1);
        active[index] = Some(Process::new(kernel, symbols, None));
        self.owners[index] = Some(stream);
        self.sessions.push_back(Session::new(stream, pid, io));
        Ok(())
    }

    // The scheduler has stopped. Drain only bytes already in the main
    // command's pipes. An inherited writer in any process cannot hold up
    // EOF. The launcher reports the worker exit code on this stream.
    pub(super) fn finish(
        mut self,
        status: ExitStatus,
        jobs: &RefCell<JobControl>,
    ) -> KernelResult<()> {
        let mut primary = self.sessions.drain(..).find(|s| s.stream == 0);
        if let Some(session) = &mut primary {
            session.status = Some(status);
        }
        loop {
            if bridge_io(self.worker.flush())? {
                if let Some(event) = self.pending.take() {
                    if self.send(event)? {
                        continue;
                    }
                } else if let Some(session) = &mut primary {
                    if let (Some(event), _) = session.service(jobs, true)? {
                        if matches!(event, Event::Exit { .. }) {
                            return Ok(());
                        }
                        if self.send(event)? {
                            continue;
                        }
                    }
                } else {
                    return Ok(());
                }
            }
            if let Some(command) = bridge_io(self.worker.try_recv())? {
                if let Some(session) = &mut primary
                    && matches!(
                        command,
                        Command::Credit { stream: 0, .. } | Command::Cancel { stream: 0 }
                    )
                {
                    session.accept(command, jobs)?;
                }
                continue;
            }
            match rustix::event::poll(&mut [self.poll_fd()], None) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(error) => {
                    return Err(KernelError::Os(error).context("Polling the control channel"));
                }
            }
        }
    }

    // Resolve PATH inside the guest. Keep argv[0] exactly as the caller sent
    // it; neither a shell nor the image entrypoint is involved.
    fn executable(
        &self,
        rootfs: &Rootfs,
        directory: &[u8],
        name: &[u8],
    ) -> Result<Vec<u8>, StartError> {
        let search = self
            .env
            .primary
            .iter()
            .find_map(|entry| entry.strip_prefix(b"PATH="))
            .unwrap_or(b"/bin:/usr/bin");
        let mut denied = false;
        let direct = name.contains(&b'/');
        for prefix in if direct { &[][..] } else { search }.split(|&b| b == b':') {
            let mut path = Vec::new();
            if !name.starts_with(b"/") && !prefix.starts_with(b"/") {
                path.extend_from_slice(directory);
                if !path.ends_with(b"/") {
                    path.push(b'/');
                }
            }
            if !prefix.is_empty() {
                path.extend_from_slice(prefix);
                if !path.ends_with(b"/") {
                    path.push(b'/');
                }
            }
            path.extend_from_slice(name);
            match rootfs.executable(&path, self.credentials.file_identity(false)) {
                Ok(_) => return Ok(path),
                Err(2 | 20) if !direct => {}
                Err(13) if !direct => denied = true,
                Err(number) => return Err(StartError::guest("Resolving guest executable", number)),
            }
        }
        let command = String::from_utf8_lossy(name).into_owned();
        Err(if denied {
            StartError::PermissionDenied(command)
        } else {
            StartError::NotFound(command)
        })
    }
}

impl Session {
    fn new(stream: u64, pid: u64, io: ControlIo) -> Self {
        Self {
            stream,
            pid,
            io,
            input: VecDeque::new(),
            closing: false,
            credit: WINDOW,
            eof: [false; 2],
            next_stderr: false,
            prefer_output: false,
            status: None,
            cancelled: false,
        }
    }

    fn accept(
        &mut self,
        command: Command,
        jobs: &RefCell<JobControl>,
    ) -> Result<(), DiagnosticError> {
        match command {
            Command::Exec { .. } | Command::Inspect { .. } => unreachable!(),
            Command::Data { bytes, .. } if !self.cancelled && self.status.is_none() => {
                ensure!(
                    self.input.len() + bytes.len() <= WINDOW,
                    "Guest input exceeded its window"
                );
                self.input.extend(bytes);
            }
            Command::Data { .. } => {}
            Command::Eof { .. } => self.closing = true,
            Command::Credit { bytes, .. } => {
                self.credit += bytes as usize;
                ensure!(self.credit <= WINDOW, "Invalid guest output credit");
            }
            Command::Cancel { .. } => {
                self.input.clear();
                self.cancelled = true;
            }
            Command::Resize { size, .. } => self.io.resize(jobs, size),
        }
        Ok(())
    }

    fn service(
        &mut self,
        jobs: &RefCell<JobControl>,
        idle: bool,
    ) -> Result<(Option<Event>, bool), DiagnosticError> {
        let stream = self.stream;
        let mut moved = false;
        if self.status.is_none() && !self.cancelled {
            if self.input.is_empty() && self.closing && self.io.close_input(jobs)? {
                self.closing = false;
                moved = true;
            }
            if !self.input.is_empty() && !self.prefer_output {
                let (front, _) = self.input.as_slices();
                let consumed = self.io.write(jobs, &front[..front.len().min(CHUNK)])?;
                if consumed > 0 {
                    self.input.drain(..consumed);
                    self.prefer_output = true;
                    return Ok((
                        Some(Event::Consumed {
                            stream,
                            bytes: consumed as u32,
                        }),
                        true,
                    ));
                }
            }
        }
        if self.prefer_output {
            self.prefer_output = false;
            // Wake once more if input is queued, even when no output was ready.
            moved |= !self.input.is_empty();
        }
        for stderr in [self.next_stderr, !self.next_stderr] {
            let eof = &mut self.eof[usize::from(stderr)];
            if *eof {
                continue;
            }
            if !self.cancelled {
                if self.credit == 0 {
                    break;
                }
                match self.io.read(stderr, self.credit.min(CHUNK))? {
                    Some(bytes) if !bytes.is_empty() => {
                        self.credit -= bytes.len();
                        self.next_stderr = !stderr;
                        return Ok((
                            Some(Event::Data {
                                stream,
                                stderr,
                                bytes,
                            }),
                            true,
                        ));
                    }
                    None if !idle => continue,
                    _ => {}
                }
            }
            *eof = true;
            return Ok((Some(Event::Eof { stream, stderr }), true));
        }
        // The main stdio stream is acknowledged through its last byte.
        // Closing the worker earlier can race the launcher's final credit.
        let acknowledged = stream != 0 || self.cancelled || self.credit == WINDOW;
        if idle
            && acknowledged
            && self.eof == [true; 2]
            && let Some(status) = self.status
        {
            let signal = match status {
                ExitStatus::Exited(_) => None,
                ExitStatus::Signaled(number) => Some(number),
            };
            return Ok((
                Some(Event::Exit {
                    stream,
                    code: status.shell_status(),
                    signal,
                }),
                true,
            ));
        }
        Ok((None, moved))
    }
}

#[cfg(test)]
#[path = "control/test/mod.rs"]
mod test;
