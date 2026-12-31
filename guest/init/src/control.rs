//! Run commands under the same Linux credentials, working directory and
//! initial environment as the main application. No host paths are involved.
pub(super) mod file;
mod inspect;
mod network;
pub(super) mod socket;
pub(super) mod terminal;
use super::framed::FramedChannel;
use super::protocol::event;
use super::protocol::{self, CAPACITY, CHUNK, Command, HEADER, WINDOW, WorkerToken};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{OFlags, fcntl_setfl};
use rustix::io::{Errno, ioctl_fionread};
use rustix::process::{Pid, PidfdFlags, Signal, kill_process_group, pidfd_open, pidfd_send_signal};
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command as Program, Stdio};
use terminal::Terminal;

const MAX_REPLIES: usize = 32;

struct Reply {
    tag: u8,
    stream: WorkerToken,
    bytes: Vec<u8>,
}

impl Reply {
    fn new(tag: u8, stream: WorkerToken, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            tag,
            stream,
            bytes: bytes.into(),
        }
    }
}

#[derive(Default)]
struct Primary {
    // One zero-byte credit for each EOF, after the controller has drained it.
    acknowledged: u8,
    drain: Option<Drain>,
}

struct Drain {
    status: u8,
    remaining: [usize; 2],
}

struct Execution {
    primary: Option<Primary>,
    stream: WorkerToken,
    child: Child,
    terminal: Option<Terminal>,
    exit: OwnedFd,
    input: VecDeque<u8>,
    eof: bool,
    credit: usize,
}

fn watch(child: &Child) -> io::Result<OwnedFd> {
    Ok(pidfd_open(Pid::from_child(child), PidfdFlags::empty())?)
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

impl Execution {
    fn start(
        parent: &Program,
        stream: WorkerToken,
        argv: &[Vec<u8>],
        tty: Option<protocol::Size>,
        default_term: bool,
        options: protocol::ExecOptions,
    ) -> io::Result<Self> {
        let mut program = if tty.is_some() {
            let mut helper = Program::new("/proc/self/exe");
            helper
                .arg(terminal::HELPER)
                .arg(OsStr::from_bytes(&argv[0]));
            helper
        } else {
            Program::new(OsStr::from_bytes(&argv[0]))
        };
        program
            .args(argv[1..].iter().map(|arg| OsStr::from_bytes(arg)))
            .env_clear()
            .envs(
                parent
                    .get_envs()
                    .filter_map(|(key, value)| value.map(|v| (key, v))),
            );
        if default_term {
            if tty.is_some() {
                program.env("TERM", "xterm");
            } else {
                program.env_remove("TERM");
            }
        }
        if let Some(cwd) = options.cwd {
            program.current_dir(cwd);
        }
        program.envs(options.env);
        Self::spawn(&mut program, stream, tty)
    }

    fn spawn(
        program: &mut Program,
        stream: WorkerToken,
        tty: Option<protocol::Size>,
    ) -> io::Result<Self> {
        let (terminal, mut child) = match tty {
            Some(size) => {
                let (terminal, child) = Terminal::spawn(program, size)?;
                (Some(terminal), child)
            }
            None => (
                None,
                program
                    .process_group(0)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?,
            ),
        };
        let attach = || -> io::Result<OwnedFd> {
            if terminal.is_some() {
                return watch(&child);
            }
            let (Some(input), Some(output), Some(error)) =
                (&child.stdin, &child.stdout, &child.stderr)
            else {
                return Err(protocol::invalid());
            };
            fcntl_setfl(input, OFlags::NONBLOCK)?;
            fcntl_setfl(output, OFlags::NONBLOCK)?;
            fcntl_setfl(error, OFlags::NONBLOCK)?;
            watch(&child)
        };
        let exit = match attach() {
            Ok(exit) => exit,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
        Ok(Self {
            primary: (stream == WorkerToken::PRIMARY).then(Primary::default),
            stream,
            child,
            terminal,
            exit,
            input: VecDeque::new(),
            eof: false,
            credit: WINDOW,
        })
    }

    fn terminate(&mut self) {
        // Keep the group leader unreaped until both pipes close. Its PID
        // cannot be reused for an unrelated process group in the meantime.
        let _ = kill_process_group(Pid::from_child(&self.child), Signal::KILL);
        let _ = self.child.kill();
    }

    fn cancel(&mut self, replies: &mut VecDeque<Reply>) {
        self.terminate();
        self.child.stdin = None;
        // A disconnected client will never return any further output credit.
        if self.terminal.take().is_some() {
            replies.push_back(Reply::new(event::OUT_END, self.stream, []));
            replies.push_back(Reply::new(event::ERR_END, self.stream, []));
        }
        if self.child.stdout.take().is_some() {
            replies.push_back(Reply::new(event::OUT_END, self.stream, []));
        }
        if self.child.stderr.take().is_some() {
            replies.push_back(Reply::new(event::ERR_END, self.stream, []));
        }
        self.input.clear();
        self.eof = true;
    }

    fn interests<'a>(&'a self, fds: &mut Vec<PollFd<'a>>) {
        if let Some(terminal) = &self.terminal {
            let mut interest = PollFlags::empty();
            if self.credit > 0 {
                interest |= PollFlags::IN;
            }
            if !self.input.is_empty() || self.eof {
                interest |= PollFlags::OUT;
            }
            if !interest.is_empty() {
                fds.push(PollFd::new(&terminal.master, interest));
            }
            return;
        }
        let watch_exit = match &self.primary {
            Some(main) => main.drain.is_none(),
            None => self.child.stdout.is_none() && self.child.stderr.is_none(),
        };
        if watch_exit {
            fds.push(PollFd::new(&self.exit, PollFlags::IN));
        }
        if let Some(stdin) = &self.child.stdin
            && !self.input.is_empty()
        {
            fds.push(PollFd::new(stdin, PollFlags::OUT));
        }
        if self.credit > 0 {
            if let Some(stdout) = &self.child.stdout {
                fds.push(PollFd::new(stdout, PollFlags::IN));
            }
            if let Some(stderr) = &self.child.stderr {
                fds.push(PollFd::new(stderr, PollFlags::IN));
            }
        }
    }

    fn output(&mut self, stderr: bool, scratch: &mut [u8]) -> io::Result<Option<Reply>> {
        if self.credit == 0 {
            return Ok(None);
        }
        let pipe: Option<&mut dyn Read> = if stderr {
            self.child.stderr.as_mut().map(|fd| fd as &mut dyn Read)
        } else {
            self.child.stdout.as_mut().map(|fd| fd as &mut dyn Read)
        };
        let Some(pipe) = pipe else { return Ok(None) };
        let remaining = self
            .primary
            .as_mut()
            .and_then(|primary| primary.drain.as_mut())
            .map(|drain| &mut drain.remaining[usize::from(stderr)]);
        let limit = self
            .credit
            .min(CHUNK)
            .min(remaining.as_deref().copied().unwrap_or(usize::MAX));
        let reply = match pipe.read(&mut scratch[..limit]) {
            Ok(0) => {
                let tag = if stderr {
                    self.child.stderr = None;
                    event::ERR_END
                } else {
                    self.child.stdout = None;
                    event::OUT_END
                };
                Reply::new(tag, self.stream, [])
            }
            Ok(n) => {
                if let Some(left) = remaining {
                    *left -= n;
                }
                self.credit -= n;
                let tag = if stderr { event::STDERR } else { event::STDOUT };
                Reply::new(tag, self.stream, &scratch[..n])
            }
            Err(e) if retry(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(Some(reply))
    }

    fn begin_drain(&mut self) -> io::Result<bool> {
        if let Some(primary) = &mut self.primary
            && primary.drain.is_none()
            && let Some(status) = self.child.try_wait()?
        {
            // A grandchild may keep writing. Drain only the data already in
            // the pipes when the main process exits, just like normal launch.
            self.child.stdin = None;
            primary.drain = Some(Drain {
                status: status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
                    as u8,
                remaining: [
                    self.child
                        .stdout
                        .as_ref()
                        .map(ioctl_fionread)
                        .transpose()?
                        .unwrap_or(0) as usize,
                    self.child
                        .stderr
                        .as_ref()
                        .map(ioctl_fionread)
                        .transpose()?
                        .unwrap_or(0) as usize,
                ],
            });
            return Ok(true);
        }
        Ok(false)
    }

    fn pump(
        &mut self,
        replies: &mut VecDeque<Reply>,
        scratch: &mut [u8],
    ) -> io::Result<Option<u8>> {
        let stream = self.stream;
        if !self.input.is_empty() {
            let data = self.input.as_slices().0;
            let written = match (&mut self.terminal, &mut self.child.stdin) {
                (Some(terminal), _) => Some(terminal.master.write(data)),
                (_, Some(stdin)) => Some(stdin.write(data)),
                (None, None) => None,
            };
            let n = if let Some(written) = written {
                match written {
                    Ok(n) => n,
                    Err(error) if retry(&error) => 0,
                    Err(_) => {
                        self.child.stdin = None;
                        self.input.len()
                    }
                }
            } else {
                self.input.len()
            };
            self.input.drain(..n);
            if n > 0 {
                replies.push_back(Reply::new(
                    event::CONSUMED,
                    stream,
                    (n as u32).to_le_bytes(),
                ));
            }
        }
        if self.eof && self.input.is_empty() {
            if let Some(terminal) = &mut self.terminal {
                if terminal.finish_input() {
                    self.eof = false;
                }
            } else {
                self.child.stdin = None;
            }
        }
        if let Some(terminal) = &mut self.terminal
            && self.credit > 0
        {
            match terminal.master.read(&mut scratch[..self.credit.min(CHUNK)]) {
                Err(e) if retry(&e) => {}
                Err(e) if e.raw_os_error() != Some(Errno::IO.raw_os_error()) => return Err(e),
                // Linux PTY masters report EIO after the last slave closes.
                Err(_) | Ok(0) => {
                    self.terminal = None;
                    replies.push_back(Reply::new(event::OUT_END, stream, []));
                    replies.push_back(Reply::new(event::ERR_END, stream, []));
                }
                Ok(n) => {
                    self.credit -= n;
                    replies.push_back(Reply::new(event::STDOUT, stream, &scratch[..n]));
                }
            }
        }
        if let Some(reply) = self.output(false, scratch)? {
            replies.push_back(reply);
        }
        if let Some(reply) = self.output(true, scratch)? {
            replies.push_back(reply);
        }
        if let Some(primary) = &self.primary {
            // Only the launcher emits exit for stream 0. Wait for both EOF
            // acknowledgments before allowing Linux to power off.
            return Ok(primary
                .drain
                .as_ref()
                .filter(|_| primary.acknowledged == 2)
                .map(|drain| drain.status));
        }
        if self.terminal.is_none()
            && self.child.stdout.is_none()
            && self.child.stderr.is_none()
            && let Some(status) = self.child.try_wait()?
        {
            let signal = status.signal().unwrap_or(0);
            let code = status.code().unwrap_or(128 + signal);
            replies.push_back(Reply::new(event::EXIT, stream, [code as u8, signal as u8]));
            return Ok(Some(code as u8));
        }
        Ok(None)
    }
}

struct Supervisor<'a> {
    proc: File,
    parent: &'a Program,
    default_term: bool,
    executions: Vec<Execution>,
    replies: VecDeque<Reply>,
}

impl Supervisor<'_> {
    fn request(&mut self, frame: &[u8], primary: Option<&OwnedFd>) -> io::Result<()> {
        let (header, payload) = frame
            .split_at_checked(HEADER)
            .ok_or_else(protocol::invalid)?;
        let stream = WorkerToken::from_raw(u64::from_le_bytes(protocol::fixed(&header[1..])?));
        let command = super::decode::decode(header[0], stream, payload)?;
        if let Command::StopPrimary { force } = command {
            // The pidfd belongs to the exact child we spawned. Its numeric
            // PID can never redirect a late stop request to a different task.
            if let Some(pidfd) = primary {
                let signal = if force { Signal::KILL } else { Signal::TERM };
                // A concurrent exit is normal. A failed signal must not
                // disconnect the supervisor or abort unrelated commands.
                if let Err(error) = pidfd_send_signal(pidfd, signal)
                    && error != Errno::SRCH
                {
                    eprintln!("kakuji: Stopping the main command: {error}");
                }
            }
            return Ok(());
        }
        if let Command::Network { query, .. } = command {
            let bytes = network::reply(query);
            self.replies
                .push_back(Reply::new(event::NETWORK, stream, bytes));
            return Ok(());
        }
        if let Command::Inspect { .. } = command {
            let reply = match inspect::snapshot(&self.proc) {
                Ok(bytes) => Reply::new(event::SNAPSHOT, stream, bytes),
                Err(_) => Reply::new(
                    event::REJECTED,
                    stream,
                    "Guest snapshot unavailable or exceeds limits",
                ),
            };
            self.replies.push_back(reply);
            return Ok(());
        }
        if let Command::Exec {
            argv, tty, options, ..
        } = command
        {
            let reply = if self
                .executions
                .first()
                .is_some_and(|exec| exec.primary.as_ref().is_some_and(|p| p.drain.is_some()))
            {
                Reply::new(event::REJECTED, stream, "Guest exited")
            } else if self
                .executions
                .iter()
                .filter(|exec| exec.stream != WorkerToken::PRIMARY)
                .count()
                >= protocol::MAX_CHILDREN
            {
                Reply::new(
                    event::REJECTED,
                    stream,
                    "Too many concurrent guest commands",
                )
            } else {
                match Execution::start(self.parent, stream, &argv, tty, self.default_term, options)
                {
                    Ok(execution) => {
                        self.executions.push(execution);
                        Reply::new(event::STARTED, stream, [])
                    }
                    Err(error) => Reply::new(
                        event::REJECTED,
                        stream,
                        format!(
                            "Could not execute {:?}: {error}",
                            OsStr::from_bytes(&argv[0][..argv[0].len().min(256)])
                        ),
                    ),
                }
            };
            self.replies.push_back(reply);
            return Ok(());
        }
        // Late input, EOF and credit may arrive after the child exits.
        let Some(exec) = self.executions.iter_mut().find(|e| e.stream == stream) else {
            return Ok(());
        };
        match command {
            Command::Data { bytes, .. } if bytes.len() <= WINDOW - exec.input.len() => {
                exec.input.extend(bytes);
            }
            Command::Eof { .. } => exec.eof = true,
            Command::Cancel { .. } => exec.cancel(&mut self.replies),
            Command::Credit { bytes: 0, .. } => {
                let Some(primary) = &mut exec.primary else {
                    return Err(protocol::invalid());
                };
                if primary.acknowledged == 2 {
                    return Err(protocol::invalid());
                }
                primary.acknowledged += 1;
            }
            Command::Credit { bytes, .. } if bytes as usize <= WINDOW - exec.credit => {
                exec.credit += bytes as usize;
            }
            Command::Resize { size, .. } => {
                if let Some(terminal) = &exec.terminal {
                    // A resize may race the slave closing.
                    let _ = terminal.resize(size);
                }
            }
            Command::Data { .. }
            | Command::Credit { .. }
            | Command::StopPrimary { .. }
            | Command::Network { .. }
            | Command::Inspect { .. }
            | Command::Exec { .. } => return Err(protocol::invalid()),
        }
        Ok(())
    }
}

pub(super) fn serve_idle(
    port: File,
    parent: &Program,
    default_term: bool,
    proc: File,
) -> io::Result<u8> {
    // The launcher owns the serial connection for the guest's lifetime.
    // Closing an individual socket client never closes this connection.
    match run(port, parent, default_term, None, Vec::new(), proc) {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(0)
        }
        result => result,
    }
}

pub(super) fn serve(
    port: File,
    parent: &Program,
    default_term: bool,
    primary: &mut Child,
    proc: File,
) -> io::Result<()> {
    run(port, parent, default_term, Some(primary), Vec::new(), proc).map(|_| ())
}

pub(super) fn serve_stdio(port: File, parent: &mut Program, default_term: bool, proc: File) -> u8 {
    let primary = match Execution::spawn(parent, WorkerToken::PRIMARY, None) {
        Ok(exec) => exec,
        Err(error) => {
            eprintln!(
                "kakuji: Could not execute {:?}: {error}",
                parent.get_program()
            );
            return if error.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
        }
    };
    match run(port, parent, default_term, None, vec![primary], proc) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("kakuji: Guest control disconnected: {error}");
            125
        }
    }
}

fn run(
    port: File,
    parent: &Program,
    default_term: bool,
    mut primary: Option<&mut Child>,
    executions: Vec<Execution>,
    proc: File,
) -> io::Result<u8> {
    let mut link = FramedChannel::<CAPACITY>::from(port);
    let mut scratch = Box::new([0; CAPACITY]);
    let mut supervisor = Supervisor {
        proc,
        parent,
        default_term,
        executions,
        replies: VecDeque::new(),
    };
    let primary_exit = primary.as_deref().map(watch).transpose()?;
    if primary_exit.is_some() {
        // Stream zero is private to the launcher for socket-backed guests.
        // Publish readiness only after spawn and pidfd_open have succeeded.
        supervisor
            .replies
            .push_back(Reply::new(event::STARTED, WorkerToken::PRIMARY, []));
    }
    loop {
        if let Some(child) = &mut primary
            && child.try_wait()?.is_some()
        {
            return Ok(0);
        }
        // Stream 0 stays at the front until shutdown. Once it exits, do
        // not start new commands while a slow reader drains the last frames.
        if primary.is_none()
            && let Some((main, others)) = supervisor.executions.split_first_mut()
            && main.begin_drain()?
        {
            for execution in others {
                execution.terminate();
            }
            supervisor.executions.truncate(1);
        }
        if supervisor.replies.len() < MAX_REPLIES
            && let Some(frame) = link.try_receive(&mut scratch)?
        {
            supervisor.request(frame, primary_exit.as_ref())?;
        }
        let mut i = 0;
        while i < supervisor.executions.len() && supervisor.replies.len() < MAX_REPLIES {
            if let Some(code) =
                supervisor.executions[i].pump(&mut supervisor.replies, &mut scratch[..])?
            {
                if supervisor.executions[i].stream == WorkerToken::PRIMARY {
                    return Ok(code);
                }
                supervisor.executions.swap_remove(i);
            } else {
                i += 1;
            }
        }
        while let Some(reply) = supervisor.replies.front() {
            if !link.try_send([
                &[reply.tag],
                &reply.stream.as_raw().to_le_bytes(),
                &reply.bytes,
            ])? {
                break;
            }
            supervisor.replies.pop_front();
        }
        link.flush_pending()?;
        let mut fds = Vec::with_capacity(supervisor.executions.len() * 3 + 2);
        if let Some(exit) = &primary_exit {
            fds.push(PollFd::new(exit, PollFlags::IN));
        }
        let mut interest = PollFlags::empty();
        if link.has_pending() || !supervisor.replies.is_empty() {
            interest |= PollFlags::OUT;
        }
        if supervisor.replies.len() < MAX_REPLIES {
            interest |= PollFlags::IN;
            for exec in &supervisor.executions {
                exec.interests(&mut fds);
            }
        }
        fds.push(PollFd::new(&link, interest));
        match poll(&mut fds, None) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}
