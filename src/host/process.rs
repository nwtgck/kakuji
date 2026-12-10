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
use rustix::fs::{Mode, OFlags};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

pub(crate) const RUN_WORKER_COMMAND: &str = "__run-worker";
const WORKER_ENV: &str = "KAKUJI_INTERNAL_WORKER";
const PARENT_ENV: &str = "KAKUJI_PARENT_PID";
const WORKER_FD_COUNT: usize = 8;

pub(crate) struct CpuPipes {
    pub(crate) input: File,
    pub(crate) output: File,
}

pub(crate) struct WorkerFiles {
    pub(crate) image: File,
    pub(crate) spool: File,
    pub(crate) initrd: File,
    pub(crate) stdin: File,
    pub(crate) cpus: [CpuPipes; 2],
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

pub(crate) fn start_cpu(executable: &Path) -> anyhow::Result<(RunProcess, CpuPipes)> {
    let mut child = RunProcess(
        command(executable)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .with_context(|| format!("Starting CPU helper {}", executable.display()))?,
    );
    let input = child.0.stdin.take().context("Missing CPU protocol input")?;
    let mut output = child
        .0
        .stdout
        .take()
        .context("Missing CPU protocol output")?;
    ready(&mut output).context("Waiting for the isolated CPU helper")?;
    let pipes = CpuPipes {
        input: File::from(OwnedFd::from(input)),
        output: File::from(OwnedFd::from(output)),
    };
    Ok((child, pipes))
}

pub(crate) fn run_worker(executable: &Path, image: &Path, argv: &[OsString]) -> anyhow::Result<u8> {
    let image = rustix::fs::open(
        image,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map(File::from)
    .with_context(|| format!("Opening {}", image.display()))?;
    let spool = tempfile::tempfile().context("Creating rootfs spool")?;
    let initrd = tempfile::tempfile().context("Creating guest initrd")?;
    let sibling = executable.with_file_name("kakuji-cpu");
    let cpu = if sibling.is_file() {
        sibling.as_path()
    } else {
        Path::new(crate::artifacts::CPU_HELPER)
    };
    let (_parent_cpu, parent_pipes) = start_cpu(cpu)?;
    let (_child_cpu, child_pipes) = start_cpu(cpu)?;
    let (mut control, endpoint) = UnixStream::pair().context("Creating worker control socket")?;
    let mut worker = command(executable);
    worker
        .env(WORKER_ENV, "1")
        .stdin(Stdio::from(OwnedFd::from(endpoint)))
        .arg(RUN_WORKER_COMMAND);
    if !argv.is_empty() {
        worker.arg("--").args(argv);
    }
    let mut child = RunProcess(worker.spawn().context("Starting the Kakuji worker")?);
    drop(worker);
    ready(&mut control).context("Waiting for the isolated Kakuji worker")?;
    let stdin = io::stdin();
    let fds = [
        image.as_fd(),
        spool.as_fd(),
        initrd.as_fd(),
        stdin.as_fd(),
        parent_pipes.input.as_fd(),
        parent_pipes.output.as_fd(),
        child_pipes.input.as_fd(),
        child_pipes.output.as_fd(),
    ];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(WORKER_FD_COUNT))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    ensure!(
        ancillary.push(SendAncillaryMessage::ScmRights(&fds)),
        "Worker descriptor list does not fit"
    );
    ensure!(
        sendmsg(
            &control,
            &[IoSlice::new(b"F")],
            &mut ancillary,
            SendFlags::NOSIGNAL
        )
        .context("Passing files to the isolated worker")?
            == 1,
        "Could not send the worker descriptors"
    );
    drop((control, image, spool, initrd, parent_pipes, child_pipes));
    let status = child.wait().context("Waiting for the Kakuji worker")?;
    let code = status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal));
    Ok(u8::try_from(code.context("Missing worker exit status")?)?)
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

pub(crate) fn receive_worker_files() -> anyhow::Result<WorkerFiles> {
    ensure!(
        std::env::var_os(WORKER_ENV).as_deref() == Some(std::ffi::OsStr::new("1")),
        "Start a guest with kakuji run"
    );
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
            && byte == *b"F"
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
    let [
        image,
        spool,
        initrd,
        stdin,
        parent_input,
        parent_output,
        child_input,
        child_output,
    ] = fds
        .try_into()
        .ok()
        .context("Incorrect worker descriptor count")?;
    Ok(WorkerFiles {
        image,
        spool,
        initrd,
        stdin,
        cpus: [
            CpuPipes {
                input: parent_input,
                output: parent_output,
            },
            CpuPipes {
                input: child_input,
                output: child_output,
            },
        ],
    })
}
