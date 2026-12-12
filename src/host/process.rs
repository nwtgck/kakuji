use std::ffi::OsString;
use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut, IsTerminal as _, Read as _, Seek as _};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

use anyhow::{Context as _, ensure};
#[cfg(kakuji_kwemu)]
use rustix::fs::{MemfdFlags, SealFlags};
use rustix::fs::{Mode, OFlags};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

use crate::network::NetworkPolicy;

use super::egress::{self, Channel};
use super::environment;
use super::gui::{GuiAddress, GuiListener, bridge::GuiChannel};
use super::terminal::Terminal;

pub(crate) const RUN_WORKER_COMMAND: &str = "__run-worker";
pub(crate) const PREPARE_WORKER_COMMAND: &str = "__prepare-worker";
pub(crate) const MAX_PROCESS_LIMIT: u8 = 24;
const WORKER_FD_COUNT: usize = if cfg!(kakuji_kwemu) {
    4 + 2 * MAX_PROCESS_LIMIT as usize
} else {
    3
};
#[cfg(kakuji_kwemu)]
const WORKER_SHA2: u8 = 0x80;

pub(crate) enum Cpu {
    Rust {
        memory: Option<u64>,
    },
    #[cfg(kakuji_kwemu)]
    Kwemu,
}

impl Cpu {
    pub(crate) fn default_process_limit(&self, gui: bool) -> u8 {
        // Rust CPU slots are initialized on demand. Each kwemu slot
        // requires a separate host helper at launch.
        match (self, gui) {
            #[cfg(kakuji_kwemu)]
            (Self::Kwemu, false) => 8,
            _ => MAX_PROCESS_LIMIT,
        }
    }
}

pub(crate) struct RunOptions {
    pub(crate) control: Option<crate::control::Config>,
    pub(crate) env: environment::GuestEnv,
    pub(crate) mounts: super::mount::Sources,
    pub(crate) tty: bool,
    pub(crate) stdin: bool,
    pub(crate) cpu: Cpu,
    pub(crate) gui: Option<GuiAddress>,
    pub(crate) event_log: Option<PathBuf>,
    pub(crate) profile: Option<PathBuf>,
    pub(crate) network: NetworkPolicy,
    pub(crate) process_limit: u8,
}

#[cfg(kakuji_kwemu)]
pub(crate) struct CpuPipes {
    pub(crate) input: File,
    pub(crate) output: File,
}

pub(crate) struct WorkerFiles {
    pub(crate) control: Option<crate::control::bridge::Worker>,
    pub(crate) env: environment::GuestEnv,
    pub(crate) signals: Option<File>,
    pub(crate) mounts: Vec<std::rc::Rc<super::mount::Mount>>,
    pub(crate) image: File,
    pub(crate) spool: File,
    pub(crate) stdin: File,
    pub(crate) tty: bool,
    pub(crate) cpu: WorkerCpu,
    pub(crate) gui: Option<GuiChannel>,
    pub(crate) event_log: Option<File>,
    pub(crate) profile: Option<File>,
    pub(crate) egress: Option<(Channel, NetworkPolicy)>,
}

pub(crate) enum WorkerCpu {
    #[cfg(kakuji_kwemu)]
    Kwemu {
        shared_memory: File,
        pipes: Vec<CpuPipes>,
        sha2: bool,
    },
    Rust {
        process_limit: usize,
        memory: u64,
    },
}

pub(crate) struct RunProcess(Child);

impl RunProcess {
    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        self.0.wait()
    }
}

impl Drop for RunProcess {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn command(executable: &Path) -> Command {
    let mut command = Command::new(executable);
    environment::clear_for_child(&mut command);
    command
}

pub(crate) fn current_executable() -> anyhow::Result<PathBuf> {
    std::env::current_exe().context("Locating the Kakuji executable")
}

#[cfg(kakuji_kwemu)]
pub(crate) fn new_shared_memory() -> anyhow::Result<File> {
    let file = File::from(
        rustix::fs::memfd_create(
            c"kakuji-guest-memory",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )
        .context("Creating guest shared memory")?,
    );
    file.set_len(crate::guest::shared_memory::CAPACITY)?;
    rustix::fs::fcntl_add_seals(&file, SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL)?;
    Ok(file)
}

#[cfg(kakuji_kwemu)]
pub(crate) fn start_cpu(
    executable: &Path,
    shared_memory: &File,
) -> anyhow::Result<(RunProcess, CpuPipes, bool)> {
    let (input, cpu_input) = UnixStream::pair().context("Creating CPU control socket")?;
    let mut child = RunProcess(
        command(executable)
            .arg("--announce-capabilities")
            .stdin(Stdio::from(OwnedFd::from(cpu_input)))
            .stdout(Stdio::piped())
            .spawn()
            .with_context(|| format!("Starting CPU helper {}", executable.display()))?,
    );
    let mut output = child
        .0
        .stdout
        .take()
        .context("Missing CPU protocol output")?;
    send_files(&input, b'M', &[shared_memory.as_fd()])?;
    let response = readiness_byte(&mut output).context("Waiting for the isolated CPU helper")?;
    ensure!(
        matches!(response, b'K' | b'S'),
        "Invalid CPU readiness response"
    );
    let pipes = CpuPipes {
        input: File::from(OwnedFd::from(input)),
        output: File::from(OwnedFd::from(output)),
    };
    Ok((child, pipes, response == b'S'))
}

pub(crate) fn stdio_shares_terminal() -> bool {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    if !(stdin.is_terminal() && stdout.is_terminal() && stderr.is_terminal()) {
        return false;
    }
    let device = |fd: std::os::fd::BorrowedFd<'_>| {
        rustix::fs::fstat(fd).map(|stat| (stat.st_dev, stat.st_rdev))
    };
    let Ok(input) = device(stdin.as_fd()) else {
        return false;
    };
    device(stdout.as_fd()) == Ok(input) && device(stderr.as_fd()) == Ok(input)
}

pub(crate) fn run_worker(
    executable: &Path,
    image: &Path,
    argv: &[OsString],
    options: RunOptions,
) -> anyhow::Result<u8> {
    let RunOptions {
        control: external,
        env,
        mounts,
        tty,
        stdin: attach_input,
        cpu,
        gui,
        event_log,
        profile,
        network,
        process_limit,
    } = options;
    network.validate_forwards()?;
    let gui = gui.map(GuiListener::bind).transpose()?;
    let external = external.map(crate::control::Config::bind).transpose()?;
    let image = open_image(image)?;
    ensure!(
        event_log.is_none() || event_log != profile,
        "Use separate paths for --event-log and --profile"
    );
    let event_log = diagnostic_file(event_log, "event log")?;
    let profile = diagnostic_file(profile, "profile")?;
    let spool = tempfile::tempfile().context("Creating rootfs spool")?;
    #[cfg(kakuji_kwemu)]
    let mut helpers = Vec::new();
    let cpu = match cpu {
        Cpu::Rust { memory } => WorkerCpu::Rust {
            process_limit: usize::from(process_limit),
            memory: memory.unwrap_or_else(super::memory::default_guest_memory),
        },
        #[cfg(kakuji_kwemu)]
        Cpu::Kwemu => {
            let shared_memory = new_shared_memory()?;
            let sibling = executable.with_file_name("kakuji-cpu");
            let executable = if sibling.is_file() {
                sibling.as_path()
            } else {
                Path::new(crate::artifacts::CPU_HELPER)
            };
            let count = usize::from(process_limit);
            let mut pipes = Vec::with_capacity(count);
            let mut sha2 = true;
            for _ in 0..count {
                let (helper, protocol, supports_sha2) = start_cpu(executable, &shared_memory)?;
                sha2 &= supports_sha2;
                helpers.push(helper);
                pipes.push(protocol);
            }
            WorkerCpu::Kwemu {
                shared_memory,
                pipes,
                sha2,
            }
        }
    };
    let terminal = tty
        .then(Terminal::open)
        .transpose()
        .context("Allocating a guest PTY")?;
    let (mut control, endpoint) = UnixStream::pair().context("Creating worker control socket")?;
    let mut worker = command(executable);
    environment::set_worker_mode(&mut worker, tty);
    worker
        .stdin(Stdio::from(OwnedFd::from(endpoint)))
        .arg(RUN_WORKER_COMMAND)
        .arg("--process-limit")
        .arg(process_limit.to_string());
    match &cpu {
        WorkerCpu::Rust { memory, .. } => worker.arg("--memory").arg(memory.to_string()),
        #[cfg(kakuji_kwemu)]
        WorkerCpu::Kwemu { .. } => worker.arg("--use-kwemu"),
    };
    if let Some(setup) = &external {
        worker.arg("--control");
        if setup.stdio() {
            worker.arg("--control-stdio");
        }
    }
    if gui.is_some() {
        worker.arg("--gui");
    }
    if event_log.is_some() {
        worker.arg("--event-log");
    }
    if profile.is_some() {
        worker.arg("--profile");
    }
    if network.all {
        worker.arg("--allow-net-all");
    }
    for rule in &network.rules {
        worker.arg("--allow-net").arg(rule.to_string());
    }
    for rule in &network.forwards {
        worker.arg("--port").arg(rule.to_string());
    }
    if mounts.enabled() {
        worker.arg("--mounts");
    }
    if !argv.is_empty() {
        worker.arg("--").args(argv);
    }
    if let Some(terminal) = &terminal {
        terminal.redirect_output(&mut worker)?;
    }
    let mut child = RunProcess(worker.spawn().context("Starting the Kakuji worker")?);
    drop(worker);
    ready(&mut control).context("Waiting for the isolated Kakuji worker")?;
    let stdin = io::stdin();
    let null_input = (!attach_input && terminal.is_none())
        .then(|| File::open("/dev/null"))
        .transpose()
        .context("Opening closed guest input")?;
    let input = terminal
        .as_ref()
        .map(|terminal| terminal.slave.as_fd())
        .or_else(|| null_input.as_ref().map(AsFd::as_fd))
        .unwrap_or_else(|| stdin.as_fd());
    let mut fds = Vec::with_capacity(WORKER_FD_COUNT);
    fds.extend([image.as_fd(), spool.as_fd(), input]);
    let marker = if tty { b'T' } else { b'F' };
    #[cfg(kakuji_kwemu)]
    let marker = if let WorkerCpu::Kwemu {
        shared_memory,
        pipes,
        sha2,
    } = &cpu
    {
        fds.push(shared_memory.as_fd());
        for protocol in pipes {
            fds.extend([protocol.input.as_fd(), protocol.output.as_fd()]);
        }
        marker | if *sha2 { WORKER_SHA2 } else { 0 }
    } else {
        marker
    };
    send_files(&control, marker, &fds)?;
    env.send(&mut control)
        .context("Sending guest environment")?;
    let server = if let Some(setup) = external {
        send_files(&control, b'C', &[setup.worker.as_fd()])?;
        Some(setup.start()?)
    } else {
        None
    };
    if let Some(file) = event_log {
        send_files(&control, b'E', &[file.as_fd()])?;
    }
    if let Some(file) = profile {
        send_files(&control, b'S', &[file.as_fd()])?;
    }
    let _gui_server = if let Some((listener, launcher, guest)) = gui {
        send_files(&control, b'G', &[guest.as_fd()])?;
        Some(listener.serve(launcher)?)
    } else {
        None
    };
    if network.enabled() {
        let worker = egress::open(network).context("Starting the network broker")?;
        send_files(&control, b'N', &[worker.as_fd()])?;
    }
    // The mount broker uses the original control socket for SCM_RIGHTS.
    // Keep terminal signals off that stream while files can be opened.
    if mounts.enabled() {
        let (launcher, worker) = UnixStream::pair()?;
        if tty {
            send_files(&control, b'I', &[worker.as_fd()])?;
        }
        super::mount::serve(control, mounts)?;
        control = launcher;
    }
    drop((image, spool, cpu));
    if let Some(terminal) = terminal {
        terminal
            .relay(&mut control, attach_input)
            .context("Relaying the guest PTY")?;
    }
    let status = worker_status(&mut child)?;
    if let Some(server) = server {
        server.finish(status)?;
    }
    Ok(status)
}

pub(crate) enum PrepareSource {
    Stdin,
    Tar(PathBuf),
    Stored(PathBuf),
}

pub(crate) enum PrepareOutput {
    Path(PathBuf),
    Stream(File),
}

pub(crate) fn prepare_worker(
    executable: &Path,
    source: PrepareSource,
    output: PrepareOutput,
) -> anyhow::Result<u8> {
    let image = match &source {
        PrepareSource::Tar(path) | PrepareSource::Stored(path) => open_image(path)?,
        PrepareSource::Stdin => image_from_stdin()?,
    };
    let (mut control, endpoint) = UnixStream::pair().context("Creating worker control socket")?;
    let mut worker = command(executable);
    environment::set_worker_mode(&mut worker, false);
    worker
        .stdin(Stdio::from(OwnedFd::from(endpoint)))
        .stdout(Stdio::null())
        .arg(PREPARE_WORKER_COMMAND);
    if matches!(source, PrepareSource::Stored(_)) {
        worker.arg("--stored");
    }
    let (output, staged) = match output {
        PrepareOutput::Stream(output) => (output, None),
        PrepareOutput::Path(path) => {
            let parent = path
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let staged = tempfile::NamedTempFile::new_in(parent)
                .context("Creating prepared image output")?;
            (staged.reopen()?, Some((staged, path)))
        }
    };
    let mut child = RunProcess(
        worker
            .spawn()
            .context("Starting the image preparation worker")?,
    );
    drop(worker);
    ready(&mut control).context("Waiting for the isolated Kakuji worker")?;
    match source {
        PrepareSource::Tar(_) | PrepareSource::Stdin => {
            let spool = tempfile::tempfile().context("Creating rootfs spool")?;
            send_files(
                &control,
                b'P',
                &[image.as_fd(), spool.as_fd(), output.as_fd()],
            )?;
        }
        PrepareSource::Stored(_) => send_files(&control, b'P', &[image.as_fd(), output.as_fd()])?,
    }
    drop((control, image, output));
    let code = worker_status(&mut child)?;
    if code == 0
        && let Some((staged, path)) = staged
    {
        staged
            .persist(&path)
            .with_context(|| format!("Publishing {}", path.display()))?;
    }
    Ok(code)
}

fn image_from_stdin() -> anyhow::Result<File> {
    let stdin = io::stdin().lock();
    ensure!(
        !stdin.is_terminal(),
        "Specify an image tar or pipe it to standard input"
    );
    let limit = crate::image::MAX_ARCHIVE_BYTES;
    let mut file = tempfile::tempfile().context("Creating temporary image input")?;
    let size = io::copy(&mut stdin.take(limit + 1), &mut file)
        .context("Reading image tar from standard input")?;
    ensure!(size <= limit, "Expected an image tar of at most 1 GiB");
    file.rewind()?;
    Ok(file)
}

// Only the launcher resolves host paths. Never overwrite an image, follow
// an existing symlink or open an existing FIFO for diagnostics.
fn diagnostic_file(path: Option<PathBuf>, kind: &str) -> anyhow::Result<Option<File>> {
    path.map(|path| {
        File::options()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("Creating guest {kind} {}", path.display()))
    })
    .transpose()
}

fn open_image(path: &Path) -> anyhow::Result<File> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map(File::from)
    .with_context(|| format!("Opening {}", path.display()))
}

fn worker_status(child: &mut RunProcess) -> anyhow::Result<u8> {
    let status = child.wait().context("Waiting for the Kakuji worker")?;
    let code = status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal));
    Ok(u8::try_from(code.context("Missing worker exit status")?)?)
}

pub(super) fn send_files(
    control: &UnixStream,
    kind: u8,
    fds: &[std::os::fd::BorrowedFd<'_>],
) -> anyhow::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(WORKER_FD_COUNT))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    ensure!(
        ancillary.push(SendAncillaryMessage::ScmRights(fds)),
        "Worker descriptor list does not fit"
    );
    #[cfg(target_os = "macos")]
    rustix::net::sockopt::set_socket_nosigpipe(control, true)?;
    #[cfg(target_os = "macos")]
    let flags = SendFlags::empty();
    #[cfg(target_os = "linux")]
    let flags = SendFlags::NOSIGNAL;
    let sent = sendmsg(control, &[IoSlice::new(&[kind])], &mut ancillary, flags)
        .context("Passing files to the isolated worker")?;
    ensure!(sent == 1, "Could not send the worker descriptors");
    Ok(())
}

fn ready(reader: &mut (impl io::Read + AsFd)) -> anyhow::Result<()> {
    ensure!(
        readiness_byte(reader)? == b'K',
        "Invalid sandbox readiness response"
    );
    Ok(())
}

fn readiness_byte(reader: &mut (impl io::Read + AsFd)) -> anyhow::Result<u8> {
    let mut poll = [rustix::event::PollFd::new(
        &*reader,
        rustix::event::PollFlags::IN,
    )];
    let timeout = rustix::event::Timespec {
        tv_sec: 10,
        tv_nsec: 0,
    };
    ensure!(
        rustix::event::poll(&mut poll, Some(&timeout))? != 0,
        "Timed out waiting for sandbox readiness"
    );
    let mut byte = [0];
    reader.read_exact(&mut byte)?;
    Ok(byte[0])
}

pub(super) fn receive_files<const N: usize>(kind: u8) -> anyhow::Result<[File; N]> {
    let (marker, files) = receive_file_list(N)?;
    ensure!(marker == kind, "Invalid worker descriptor message");
    files
        .try_into()
        .ok()
        .context("Incorrect worker descriptor count")
}

fn receive_file_list(count: usize) -> anyhow::Result<(u8, Vec<File>)> {
    let mut byte = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(WORKER_FD_COUNT))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    #[cfg(target_os = "macos")]
    let flags = RecvFlags::empty();
    #[cfg(target_os = "linux")]
    let flags = RecvFlags::CMSG_CLOEXEC;
    let message = recvmsg(
        io::stdin(),
        &mut [IoSliceMut::new(&mut byte)],
        &mut ancillary,
        flags,
    )
    .context("Receiving the worker descriptors")?;
    ensure!(
        message.bytes == 1
            && !message
                .flags
                .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC),
        "Invalid worker descriptor message"
    );
    let mut fds = Vec::with_capacity(count);
    for message in ancillary.drain() {
        let RecvAncillaryMessage::ScmRights(received) = message else {
            anyhow::bail!("Unexpected ancillary worker message");
        };
        fds.extend(received.map(File::from));
    }
    ensure!(fds.len() == count, "Incorrect worker descriptor count");
    #[cfg(target_os = "macos")]
    for fd in &fds {
        rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::CLOEXEC)?;
    }
    Ok((byte[0], fds))
}

#[cfg(target_os = "macos")]
fn announce_worker_ready() -> anyhow::Result<()> {
    let control = io::stdin();
    rustix::net::sockopt::set_socket_nosigpipe(&control, true)?;
    ensure!(
        rustix::net::send(&control, b"K", SendFlags::empty())? == 1,
        "Could not announce worker readiness"
    );
    Ok(())
}

pub(crate) fn receive_prepare_files<const N: usize>() -> anyhow::Result<[File; N]> {
    ensure!(
        environment::worker_mode() == Some(false),
        "Prepare an image with kakuji prepare"
    );
    #[cfg(target_os = "macos")]
    announce_worker_ready()?;
    receive_files(b'P')
}

pub(crate) fn receive_worker_files(
    cpu: Cpu,
    gui: bool,
    event_log: bool,
    profile: bool,
    process_limit: u8,
    network: NetworkPolicy,
    mounts: bool,
    control: bool,
    control_stdio: bool,
) -> anyhow::Result<WorkerFiles> {
    let tty = environment::worker_mode().context("Start a guest with kakuji run")?;
    #[cfg(target_os = "macos")]
    announce_worker_ready()?;
    let marker = if tty { b'T' } else { b'F' };
    let (image, spool, stdin, cpu) = match cpu {
        Cpu::Rust { memory } => {
            let memory = memory.context("Missing memory limit from the launcher")?;
            let [image, spool, stdin] = receive_files(marker)?;
            let cpu = WorkerCpu::Rust {
                process_limit: usize::from(process_limit),
                memory,
            };
            (image, spool, stdin, cpu)
        }
        #[cfg(kakuji_kwemu)]
        Cpu::Kwemu => receive_kwemu_files(marker, process_limit)?,
    };
    Ok(WorkerFiles {
        env: environment::GuestEnv::receive(super::channel::Control)
            .context("Receiving guest environment")?,
        control: if control {
            let [socket] = receive_files(b'C')?;
            Some(crate::control::bridge::Worker::from_file(
                socket,
                control_stdio,
            ))
        } else {
            None
        },
        image,
        spool,
        stdin,
        tty,
        cpu,
        event_log: receive_diagnostic(event_log, b'E')?,
        profile: receive_diagnostic(profile, b'S')?,
        gui: receive_gui_channel(gui)?,
        egress: receive_egress(network)?,
        signals: if tty && mounts {
            let [fd] = receive_files(b'I')?;
            Some(fd)
        } else {
            None
        },
        mounts: if mounts {
            super::mount::receive()?
        } else {
            Vec::new()
        },
    })
}

#[cfg(kakuji_kwemu)]
fn receive_kwemu_files(
    marker: u8,
    process_limit: u8,
) -> anyhow::Result<(File, File, File, WorkerCpu)> {
    let count = usize::from(process_limit);
    let (received, files) = receive_file_list(4 + count * 2)?;
    ensure!(
        received & !WORKER_SHA2 == marker,
        "Invalid worker descriptor message"
    );
    let sha2 = received & WORKER_SHA2 != 0;
    let mut files = files.into_iter();
    let image = files.next().context("Missing image descriptor")?;
    let spool = files.next().context("Missing spool descriptor")?;
    let stdin = files.next().context("Missing stdin descriptor")?;
    let shared_memory = files.next().context("Missing shared memory descriptor")?;
    let pipes = (0..count)
        .map(|_| {
            Ok(CpuPipes {
                input: files.next().context("Missing CPU input descriptor")?,
                output: files.next().context("Missing CPU output descriptor")?,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok((
        image,
        spool,
        stdin,
        WorkerCpu::Kwemu {
            shared_memory,
            pipes,
            sha2,
        },
    ))
}

fn receive_diagnostic(enabled: bool, marker: u8) -> anyhow::Result<Option<File>> {
    if !enabled {
        return Ok(None);
    }
    let [file] = receive_files(marker).context("Receiving the guest diagnostic file")?;
    Ok(Some(file))
}

fn receive_egress(policy: NetworkPolicy) -> anyhow::Result<Option<(Channel, NetworkPolicy)>> {
    if !policy.enabled() {
        return Ok(None);
    }
    let [file] = receive_files(b'N')?;
    Ok(Some((Channel::from(file), policy)))
}

fn receive_gui_channel(enabled: bool) -> anyhow::Result<Option<GuiChannel>> {
    if !enabled {
        return Ok(None);
    }
    let [file] = receive_files(b'G').context("Receiving the GUI bridge")?;
    Ok(Some(GuiChannel::from(file)))
}
