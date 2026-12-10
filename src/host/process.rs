use std::ffi::OsString;
use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};

use anyhow::{Context as _, ensure};
use rustix::fs::{MemfdFlags, Mode, OFlags, SealFlags};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

use super::terminal::Terminal;

pub(crate) const RUN_WORKER_COMMAND: &str = "__run-worker";
pub(crate) const PREPARE_WORKER_COMMAND: &str = "__prepare-worker";
const WORKER_ENV: &str = "KAKUJI_INTERNAL_WORKER";
const PARENT_ENV: &str = "KAKUJI_PARENT_PID";
pub(crate) const CPU_COUNT: usize = 8;
const WORKER_FD_COUNT: usize = 4 + 2 * CPU_COUNT;

pub(crate) struct CpuPipes {
    pub(crate) input: File,
    pub(crate) output: File,
}

pub(crate) struct WorkerFiles {
    pub(crate) image: File,
    pub(crate) spool: File,
    pub(crate) shared_memory: File,
    pub(crate) stdin: File,
    pub(crate) tty: bool,
    pub(crate) cpus: [CpuPipes; CPU_COUNT],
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
    command
        .env_clear()
        .env(PARENT_ENV, std::process::id().to_string());
    command
}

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

pub(crate) fn start_cpu(
    executable: &Path,
    shared_memory: &File,
) -> anyhow::Result<(RunProcess, CpuPipes)> {
    let (input, cpu_input) = UnixStream::pair().context("Creating CPU control socket")?;
    let mut child = RunProcess(
        command(executable)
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
    ready(&mut output).context("Waiting for the isolated CPU helper")?;
    let pipes = CpuPipes {
        input: File::from(OwnedFd::from(input)),
        output: File::from(OwnedFd::from(output)),
    };
    Ok((child, pipes))
}

pub(crate) fn run_worker(
    executable: &Path,
    image: &Path,
    argv: &[OsString],
    tty: bool,
) -> anyhow::Result<u8> {
    let image = open_image(image)?;
    let spool = tempfile::tempfile().context("Creating rootfs spool")?;
    let shared_memory = new_shared_memory()?;
    let sibling = executable.with_file_name("kakuji-cpu");
    let cpu = if sibling.is_file() {
        sibling.as_path()
    } else {
        Path::new(crate::artifacts::CPU_HELPER)
    };
    let mut helpers = Vec::with_capacity(CPU_COUNT);
    let mut pipes = Vec::with_capacity(CPU_COUNT);
    for _ in 0..CPU_COUNT {
        let (helper, protocol) = start_cpu(cpu, &shared_memory)?;
        helpers.push(helper);
        pipes.push(protocol);
    }
    let terminal = tty
        .then(Terminal::open)
        .transpose()
        .context("Allocating a guest PTY")?;
    let (mut control, endpoint) = UnixStream::pair().context("Creating worker control socket")?;
    let mut worker = command(executable);
    worker
        .env(WORKER_ENV, if tty { "2" } else { "1" })
        .stdin(Stdio::from(OwnedFd::from(endpoint)))
        .arg(RUN_WORKER_COMMAND);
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
    let mut fds = Vec::with_capacity(WORKER_FD_COUNT);
    fds.extend([
        image.as_fd(),
        spool.as_fd(),
        shared_memory.as_fd(),
        terminal
            .as_ref()
            .map_or_else(|| stdin.as_fd(), |terminal| terminal.slave.as_fd()),
    ]);
    for protocol in &pipes {
        fds.extend([protocol.input.as_fd(), protocol.output.as_fd()]);
    }
    send_files(&control, if tty { b'T' } else { b'F' }, &fds)?;
    drop((control, image, spool, shared_memory, pipes));
    if let Some(terminal) = terminal
        && !terminal.relay().context("Relaying the guest PTY")?
    {
        return Ok(130);
    }
    worker_status(&mut child)
}

pub(crate) fn prepare_worker(
    executable: &Path,
    image: &Path,
    output: Option<&Path>,
) -> anyhow::Result<u8> {
    let image = open_image(image)?;
    let spool = tempfile::tempfile().context("Creating rootfs spool")?;
    let (mut control, endpoint) = UnixStream::pair().context("Creating worker control socket")?;
    let mut worker = command(executable);
    worker
        .env(WORKER_ENV, "1")
        .stdin(Stdio::from(OwnedFd::from(endpoint)))
        .arg(PREPARE_WORKER_COMMAND);
    let staged = if let Some(path) = output {
        let parent = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let staged =
            tempfile::NamedTempFile::new_in(parent).context("Creating prepared image output")?;
        worker.stdout(Stdio::from(staged.reopen()?));
        Some((staged, path))
    } else {
        None
    };
    let mut child = RunProcess(
        worker
            .spawn()
            .context("Starting the image preparation worker")?,
    );
    drop(worker);
    ready(&mut control).context("Waiting for the isolated Kakuji worker")?;
    send_files(&control, b'P', &[image.as_fd(), spool.as_fd()])?;
    drop((control, image, spool));
    let code = worker_status(&mut child)?;
    if code == 0
        && let Some((staged, path)) = staged
    {
        staged
            .persist(path)
            .with_context(|| format!("Publishing {}", path.display()))?;
    }
    Ok(code)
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

fn send_files(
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
    let sent = sendmsg(
        control,
        &[IoSlice::new(&[kind])],
        &mut ancillary,
        SendFlags::NOSIGNAL,
    )
    .context("Passing files to the isolated worker")?;
    ensure!(sent == 1, "Could not send the worker descriptors");
    Ok(())
}

fn ready(reader: &mut (impl io::Read + AsFd)) -> anyhow::Result<()> {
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
    ensure!(byte == *b"K", "Invalid sandbox readiness response");
    Ok(())
}

fn receive_files<const N: usize>(kind: u8) -> anyhow::Result<[File; N]> {
    let mut byte = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(WORKER_FD_COUNT))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let message = recvmsg(
        io::stdin(),
        &mut [IoSliceMut::new(&mut byte)],
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC,
    )
    .context("Receiving the worker descriptors")?;
    ensure!(
        message.bytes == 1
            && byte == [kind]
            && !message
                .flags
                .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC),
        "Invalid worker descriptor message"
    );
    let mut fds = Vec::with_capacity(WORKER_FD_COUNT);
    for message in ancillary.drain() {
        let RecvAncillaryMessage::ScmRights(received) = message else {
            anyhow::bail!("Unexpected ancillary worker message");
        };
        fds.extend(received.map(File::from));
    }
    fds.try_into()
        .ok()
        .context("Incorrect worker descriptor count")
}

pub(crate) fn receive_prepare_files() -> anyhow::Result<[File; 2]> {
    ensure!(
        std::env::var(WORKER_ENV).as_deref() == Ok("1"),
        "Prepare an image with kakuji prepare"
    );
    receive_files(b'P')
}

pub(crate) fn receive_worker_files() -> anyhow::Result<WorkerFiles> {
    let mode = std::env::var(WORKER_ENV);
    let tty = match mode.as_deref() {
        Ok("1") => false,
        Ok("2") => true,
        _ => anyhow::bail!("Start a guest with kakuji run"),
    };
    let [image, spool, shared_memory, stdin, protocol @ ..]: [File; WORKER_FD_COUNT] =
        receive_files(if tty { b'T' } else { b'F' })?;
    let mut protocol = protocol.into_iter();
    let cpus = (0..CPU_COUNT)
        .map(|_| {
            Ok(CpuPipes {
                input: protocol.next().context("Missing CPU input descriptor")?,
                output: protocol.next().context("Missing CPU output descriptor")?,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?
        .try_into()
        .ok()
        .context("Incorrect CPU descriptor count")?;
    Ok(WorkerFiles {
        image,
        spool,
        shared_memory,
        stdin,
        tty,
        cpus,
    })
}
