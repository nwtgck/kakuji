pub(crate) mod prepare;
use crate::diagnostic::Required as _;
use crate::diagnostic::ensure;
use crate::host::{HostError, HostResult};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut, IsTerminal as _, Read as _, Seek as _};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{FileType, OFlags};
use rustix::io::{Errno, retry_on_intr};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum OutputMode {
    Blocking,
    Nonblocking,
    ReadOnly,
}

pub(crate) struct StreamModes {
    pub(crate) readable_input: bool,
    pub(crate) output: [OutputMode; 2],
}
use crate::host::policy::{FileReplaceHostPolicy, HvfHostPolicy, NetworkHostPolicy};

use super::disk::DiskFs;
use super::egress;
use super::environment;
use super::files;
use super::gui::{GuiListener, PreparedGui};
use super::link;
use super::link::ReservedLinks;
use super::policy::images::BuildStepHostPolicy;
use super::policy::storage::{DiskHostPolicy, StorageHostPolicy};
use super::terminal::Terminal;
use super::volume::UpperFs;

#[cfg(any(host_hvf, test))]
mod hvf;
#[cfg(host_kvm)]
pub(crate) mod kvm;
mod storage;
use storage::OpenStorage;
pub(crate) use storage::{RunImage, ValidatedStorage, prepare_storage};
#[cfg(test)]
mod test;

const READY_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) const RUN_WORKER_COMMAND: &str = "__run-worker";
pub(crate) const PREPARE_WORKER_COMMAND: &str = "__prepare-worker";
const WORKER_FD_COUNT: usize = 5;

const HVF_PAGE: u64 = 16 * 1024;

pub(crate) fn hvf_memory_aligned(bytes: u64) -> bool {
    bytes.is_multiple_of(HVF_PAGE)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CpuMode {
    Software,
    GuestKvm,
    HostKvm,
    HostHvf(HvfHostPolicy),
}

impl CpuMode {
    // Only static constraints belong in a preview. Probing the current
    // OS version or a CPU device is an execution-time operation.
    pub(crate) fn validate(self, memory: Option<u64>) -> HostResult<()> {
        match self {
            Self::Software | Self::GuestKvm => {}
            Self::HostKvm => ensure!(cfg!(host_kvm), "--host-kvm requires a Linux arm64 host"),
            Self::HostHvf(_) => {
                #[cfg(host_hvf)]
                if let Some(bytes) = memory {
                    hvf::validate_memory(bytes)?;
                }
                #[cfg(not(host_hvf))]
                crate::diagnostic::bail!("--host-hvf requires Apple silicon and macOS 15 or later");
            }
        }
        #[cfg(not(host_hvf))]
        let _ = memory;
        Ok(())
    }

    fn resolve_target(self) -> HostResult<Self> {
        self.validate(None)?;
        // Check both launcher and worker before calling any framework
        // symbol introduced in macOS 15.
        #[cfg(host_hvf)]
        if let Self::HostHvf(preference) = self {
            return hvf::mode_on_darwin(preference, rustix::system::uname().release().to_bytes());
        }
        Ok(self)
    }

    fn worker_arg(self) -> Option<&'static str> {
        match self {
            // Workers use the same default as `run`. Keep software-only
            // callers such as container run and build off the HVF path.
            Self::Software => cfg!(host_hvf).then_some("--no-host-hvf"),
            Self::GuestKvm => Some("--kvm"),
            Self::HostKvm => Some("--host-kvm"),
            Self::HostHvf(HvfHostPolicy::Required) => Some("--host-hvf"),
            Self::HostHvf(HvfHostPolicy::IfAvailable) => None,
        }
    }
}

// Keep the vCPU and the memory size it was created with together. A software
// guest never probes a hardware backend or starts a CPU companion.
pub(crate) struct Cpu {
    mode: CpuMode,
    memory: u64,
    #[cfg(host_kvm)]
    accelerator: Option<(RunProcess, kvm::Devices)>,
}

impl Cpu {
    pub(crate) fn software(memory: Option<u64>) -> Self {
        Self {
            mode: CpuMode::Software,
            memory: memory.unwrap_or_else(super::memory::default_guest_memory),
            #[cfg(host_kvm)]
            accelerator: None,
        }
    }

    // Only an explicit request can select host KVM. The HVF worker creates
    // its own VM, so the launcher can check the OS but not VM availability.
    pub(crate) fn prepare(
        executable: &Path,
        mode: CpuMode,
        memory: Option<u64>,
    ) -> HostResult<Self> {
        let mode = mode.resolve_target()?;
        let memory = match mode {
            #[cfg(host_hvf)]
            CpuMode::HostHvf(_) => hvf::memory(memory, super::memory::default_guest_memory)?,
            _ => memory.unwrap_or_else(super::memory::default_guest_memory),
        };
        #[cfg(host_kvm)]
        let accelerator = if mode == CpuMode::HostKvm {
            Some(
                kvm::spawn(executable, memory)
                    .map_err(|e| e.context("Cannot initialize --host-kvm"))?,
            )
        } else {
            None
        };
        #[cfg(not(host_kvm))]
        let _ = executable;
        Ok(Self {
            mode,
            memory,
            #[cfg(host_kvm)]
            accelerator,
        })
    }
}

pub(crate) struct LinkOptions {
    pub(crate) uplink: Option<String>,
    pub(crate) forward_with_nat: bool,
}

pub(crate) struct RunOptions {
    pub(crate) idle: bool,
    pub(crate) control: Option<crate::control::Config>,
    pub(crate) env: environment::GuestEnv,
    pub(crate) mounts: super::mount::Sources,
    pub(crate) tty: bool,
    pub(crate) stdin: bool,
    pub(crate) cpu: Cpu,
    pub(crate) minimal_devices: bool,
    pub(crate) storage: ValidatedStorage,
    pub(crate) gui: Option<PreparedGui>,
    pub(crate) network_host_policy: NetworkHostPolicy,
    pub(crate) links: Option<(ReservedLinks, LinkOptions)>,
}

pub(crate) use super::volume::{DiskMode, Disks, ImageSource};

pub(crate) struct WorkerFiles {
    pub(crate) control: Option<File>,
    pub(crate) observations: Option<File>,
    pub(crate) control_stdio: bool,
    pub(crate) env: environment::GuestEnv,
    pub(crate) mounts: Vec<std::rc::Rc<super::mount::Mount>>,
    pub(crate) image: ImageSource,
    pub(crate) validation: Option<File>,
    pub(crate) spool: File,
    pub(crate) writable_disk: Option<File>,
    pub(crate) disks: Disks,
    pub(crate) stdin: File,
    pub(crate) tty: bool,
    pub(crate) stream_modes: StreamModes,
    pub(crate) memory: u64,
    #[cfg(host_kvm)]
    pub(crate) host_kvm: Option<kvm::Devices>,
    #[cfg(host_hvf)]
    pub(crate) host_hvf: Option<HvfHostPolicy>,
    pub(crate) guest_kvm: bool,
    pub(crate) minimal_devices: bool,
    pub(crate) gui: Option<File>,
    pub(crate) playback: Option<File>,
    pub(crate) event_log: Option<(File, WorkerReady)>,
    pub(crate) network_events: Option<File>,
    pub(crate) profile: Option<File>,
    pub(crate) ports: Option<(File, Vec<u8>)>,
    pub(crate) links: Option<link::GuestLinks>,
}

// Only the run worker can acknowledge its disk. EOF also wakes the
// launcher if that worker exits before consuming the loader's metadata.
pub(super) struct Startup {
    pub(super) notice: UnixStream,
    loader: Option<Loader>,
    staged_spool: Option<File>,
}

struct Loader {
    _primary: RunProcess,
    inflater: Option<RunProcess>,
}

// Only the launcher truncates its own anonymous file. The loader's
// sequential writer sets the logical end. The inflater and the disk
// use positional I/O, so neither can change this shared file position.
fn discard_staging_tail(mut spool: File) -> io::Result<()> {
    let end = spool.stream_position()?;
    if end < spool.metadata()?.len() {
        spool.set_len(end)?;
    }
    Ok(())
}

impl Startup {
    pub(super) fn validated(self) -> HostResult<bool> {
        let mut byte = [0];
        let count = retry_on_intr(|| rustix::io::read(&self.notice, &mut byte))?;
        // Either the run worker has consumed the entire tree or it no
        // longer needs one. Cancel and reap a loader that is still alive.
        drop(self.loader);
        let validated = count == 1 && byte[0] == b'K';
        if validated && let Some(spool) = self.staged_spool {
            discard_staging_tail(spool)
                .map_err(|e| HostError::Io(e).context("Releasing unused image staging space"))?;
        }
        Ok(validated)
    }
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

pub(crate) fn current_executable() -> HostResult<PathBuf> {
    std::env::current_exe().map_err(|e| HostError::Io(e).context("Locating the Kakuji executable"))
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

fn worker_output(fd: std::os::fd::BorrowedFd<'_>) -> (Stdio, OutputMode) {
    let Ok(flags) = rustix::fs::fcntl_getfl(fd) else {
        return (Stdio::inherit(), OutputMode::Blocking);
    };
    if flags & OFlags::ACCMODE == OFlags::RDONLY {
        return (Stdio::inherit(), OutputMode::ReadOnly);
    }
    if flags.contains(OFlags::NONBLOCK) {
        return (Stdio::inherit(), OutputMode::Nonblocking);
    }
    // dup and fork share O_NONBLOCK with the caller. Reopening a Linux pipe
    // gives the worker its own flags while retaining the same byte stream.
    // Fall back to readiness checks if the host denies this optional open.
    #[cfg(target_os = "linux")]
    if flags & OFlags::ACCMODE == OFlags::WRONLY
        && !flags.contains(OFlags::DIRECT)
        && let Some(pipe) = private_pipe_writer(fd)
    {
        return (Stdio::from(pipe), OutputMode::Nonblocking);
    }
    (Stdio::inherit(), OutputMode::Blocking)
}

#[cfg(target_os = "linux")]
fn private_pipe_writer(fd: std::os::fd::BorrowedFd<'_>) -> Option<OwnedFd> {
    use rustix::fs::{Mode, fstat, open};
    use std::os::fd::AsRawFd as _;

    let original = fstat(fd).ok()?;
    if FileType::from_raw_mode(original.st_mode) != FileType::Fifo {
        return None;
    }
    let writer = open(
        format!("/proc/self/fd/{}", fd.as_raw_fd()),
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .ok()?;
    let reopened = fstat(&writer).ok()?;
    (original.st_dev == reopened.st_dev && original.st_ino == reopened.st_ino).then_some(writer)
}

/// Status of the host worker, including failures before the guest starts
/// and termination by a host signal. Only worker_status constructs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WorkerExitCode(u8);

impl WorkerExitCode {
    pub(crate) fn is_success(self) -> bool {
        self.0 == 0
    }
}

impl std::fmt::Display for WorkerExitCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl From<WorkerExitCode> for std::process::ExitCode {
    fn from(code: WorkerExitCode) -> Self {
        Self::from(code.0)
    }
}

pub(crate) fn run_worker(
    executable: &Path,
    image: RunImage,
    argv: &[OsString],
    options: RunOptions,
) -> HostResult<WorkerExitCode> {
    launch_worker(executable, image, argv, options, None)
}

// One RUN instruction, isolated like a noninteractive command. Only the
// private worker gets the builder's layer descriptor as its stdout.
pub(crate) fn build_layer(
    host_policy: BuildStepHostPolicy,
    executable: &Path,
    image: File,
    command: &[OsString],
    layer: File,
) -> HostResult<WorkerExitCode> {
    let BuildStepHostPolicy::Isolated {
        disk_bytes,
        disk_fs,
        memory,
    } = host_policy;
    let storage_host_policy = StorageHostPolicy {
        disk: DiskHostPolicy::Temporary {
            size: Some(disk_bytes),
            fs: UpperFs::Disk(disk_fs),
        },
        events: None,
        profile: None,
    };
    let options = RunOptions {
        idle: false,
        control: None,
        env: environment::GuestEnv::default(),
        mounts: super::mount::Sources::default(),
        tty: false,
        stdin: false,
        cpu: Cpu::software(memory),
        minimal_devices: false,
        storage: prepare_storage(storage_host_policy)?,
        gui: None,
        network_host_policy: NetworkHostPolicy::OFFLINE,
        links: None,
    };
    launch_worker(
        executable,
        RunImage::Stored(image),
        command,
        options,
        Some(layer),
    )
}

fn launch_worker(
    executable: &Path,
    image: RunImage,
    argv: &[OsString],
    options: RunOptions,
    layer: Option<File>,
) -> HostResult<WorkerExitCode> {
    let RunOptions {
        idle,
        control: external,
        env,
        mounts,
        tty,
        stdin: attach_input,
        cpu,
        minimal_devices,
        storage,
        gui,
        network_host_policy,
        links,
    } = options;
    ensure!(!idle || external.is_some(), "Idle guests require control");
    ensure!(
        !matches!(image, RunImage::Empty) || idle,
        "A guest command requires an image"
    );
    let links = match links {
        None => None,
        Some((reserved, options)) => {
            ensure!(
                !reserved.has_upstream() || !network_host_policy.enabled(),
                "A guest network provider cannot be combined with direct outbound access"
            );
            Some(link::open(reserved, options)?)
        }
    };
    let storage = storage.bind(image)?;
    let gui = gui.map(GuiListener::bind).transpose()?;
    let mut external = external
        .map(|config| config.bind(idle))
        .transpose()
        .map_err(HostError::Control)?;
    let OpenStorage {
        image,
        raw,
        writable_disk,
        upper,
        tmpfs_size,
        mode,
        event_log,
        profile,
    } = storage.open(executable, layer.is_some())?;
    // Keep the worker's descriptor packet fixed-size. Raw disks use no
    // spool, and in-place mounts have no separate changes disk either.
    let spool = if raw.is_some() {
        File::open("/dev/null")?
    } else {
        tempfile::tempfile().map_err(|e| HostError::Io(e).context("Creating rootfs spool"))?
    };
    let memory = cpu.memory;
    #[cfg(host_kvm)]
    let (_accelerator, bridge) = cpu.accelerator.unzip();
    let terminal = tty
        .then(Terminal::open)
        .transpose()
        .map_err(|e| e.context("Allocating a guest PTY"))?;
    let (mut control, endpoint) = UnixStream::pair()
        .map_err(|e| HostError::Io(e).context("Creating worker control socket"))?;
    let mut worker = command(executable);
    environment::set_worker_mode(&mut worker, tty);
    worker
        .stdin(Stdio::from(OwnedFd::from(endpoint)))
        .arg(RUN_WORKER_COMMAND);
    worker.arg("--memory").arg(memory.to_string());
    if let Some(flag) = cpu.mode.worker_arg() {
        worker.arg(flag);
    }
    if minimal_devices {
        worker.arg("--minimal-devices");
    }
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
    if mounts.enabled() {
        worker.arg("--mounts");
    }
    if !argv.is_empty() {
        worker.arg("--").args(argv);
    }
    let outputs = if let Some(layer) = layer {
        let (stderr, err) = worker_output(rustix::stdio::stderr());
        worker.stdout(layer).stderr(stderr);
        [OutputMode::Blocking, err]
    } else if let Some(terminal) = &terminal {
        terminal.redirect_output(&mut worker)?;
        [OutputMode::Blocking; 2]
    } else if external.as_ref().is_some_and(|setup| setup.stdio()) {
        // The control service owns the reserved protocol output.
        [OutputMode::Blocking; 2]
    } else {
        let (stdout, out) = worker_output(rustix::stdio::stdout());
        let (stderr, err) = worker_output(rustix::stdio::stderr());
        worker.stdout(stdout).stderr(stderr);
        [out, err]
    };
    let mut child = RunProcess(
        worker
            .spawn()
            .map_err(|e| HostError::Io(e).context("Starting the Kakuji worker"))?,
    );
    drop(worker);
    let worker_ready = ready(&mut control)
        .map_err(|e| HostError::Io(e).context("Waiting for the isolated Kakuji worker"))?;
    // Idle images need no command. The streaming protocol requires one.
    // Profiling and host KVM require a complete disk before the first
    // instruction, but can still decompress multiple layers in parallel.
    let overlap_boot = profile.is_none();
    #[cfg(host_kvm)]
    let overlap_boot = overlap_boot && bridge.is_none();
    let loader = if !idle
        && raw.is_none()
        && let Some(image) = &image
        && crate::image::can_overlap(image)
    {
        // If the host cannot start another worker, keep the original
        // descriptors. A successful transfer is the final fallible step.
        start_loader(executable, image, &spool, overlap_boot)
            .ok()
            .flatten()
    } else {
        None
    };
    // Keep the descriptor packet fixed-size. An empty guest has no image,
    // so fill that slot with the spool and discard the duplicate.
    let (mut image, loader, source) = match loader {
        Some((channel, child)) => (Some(channel), Some(child), 1),
        None if idle && image.is_none() => (None, None, 3),
        None if idle => (image, None, 2),
        None => (image, None, 0),
    };
    let stdin = io::stdin();
    let null_input = (!attach_input && terminal.is_none())
        .then(|| File::open("/dev/null"))
        .transpose()
        .map_err(|e| HostError::Io(e).context("Opening closed guest input"))?;
    let input = terminal
        .as_ref()
        .map(|terminal| terminal.slave.as_fd())
        .or_else(|| null_input.as_ref().map(AsFd::as_fd))
        .unwrap_or_else(|| stdin.as_fd());
    let marker = if tty { b'T' } else { b'F' };
    send_files(
        &control,
        marker,
        &[
            image.as_ref().unwrap_or(&spool).as_fd(),
            spool.as_fd(),
            writable_disk.as_ref().unwrap_or(&spool).as_fd(),
            input,
        ],
    )?;
    #[cfg(host_kvm)]
    if let Some(bridge) = bridge {
        bridge.pass(&control)?;
    }
    // The worker and launcher share an open file description. Keep the
    // exclusive lock through the final host sync, even if the worker exits.
    let saved_disk = match mode {
        DiskMode::InPlace => image.take(),
        DiskMode::Persistent => writable_disk,
        DiskMode::Build | DiskMode::Temporary => {
            drop(writable_disk);
            None
        }
    };
    // Inspect descriptor flags here, before passing them to a worker that
    // may be unable to call F_GETFL under host restrictions.
    let readable = rustix::fs::fcntl_getfl(input)
        .is_ok_and(|flags| matches!(flags & OFlags::ACCMODE, OFlags::RDONLY | OFlags::RDWR));
    let [out, err] = outputs;
    let encode = |fs| match fs {
        DiskFs::Ext4 => b'e',
        DiskFs::Btrfs => b'b',
    };
    io::Write::write_all(
        &mut control,
        &[
            readable.into(),
            out as u8,
            err as u8,
            source,
            match upper {
                UpperFs::Disk(fs) => encode(fs),
                UpperFs::Tmpfs => b't',
            },
            raw.map_or(0, encode),
            mode as u8,
            u8::from(network_host_policy.enabled()) | (u8::from(links.is_some()) << 1),
        ],
    )?;
    if upper == UpperFs::Tmpfs {
        // Zero leaves the size limit to Linux. No scratch image is sent.
        io::Write::write_all(&mut control, &tmpfs_size.unwrap_or(0).to_le_bytes())?;
    }
    if network_host_policy.enabled() {
        egress::send_guest_ports(&mut control, &network_host_policy)?;
    }
    let staged_spool = loader
        .as_ref()
        .is_some_and(|l| l.inflater.is_some())
        .then_some(spool);
    let startup = if tty || loader.is_some() {
        let (notice, sender) = UnixStream::pair()?;
        #[cfg(target_os = "macos")]
        rustix::net::sockopt::set_socket_nosigpipe(&sender, true)?;
        send_files(&control, b'V', &[sender.as_fd()])?;
        Some(Startup {
            notice,
            loader,
            staged_spool,
        })
    } else {
        None
    };
    env.send(&mut control)
        .map_err(|e| e.context("Sending guest environment"))?;
    if let Some(setup) = &external {
        send_files(
            &control,
            b'C',
            &[setup.worker.as_fd(), setup.events.as_fd()],
        )?;
    }
    if let Some(file) = &event_log {
        // Return the constructor's result with the log FD. Only the run
        // worker writes the log, using the same clock as the guest events.
        send_files(&control, worker_ready.worker, &[file.as_fd()])?;
    }
    let denials =
        if network_host_policy.egress_enabled() && (event_log.is_some() || external.is_some()) {
            let (send, receive) = UnixDatagram::pair()?;
            send.set_nonblocking(true)?;
            receive.set_nonblocking(true)?;
            send_files(&control, b'D', &[receive.as_fd()])?;
            Some(egress::Denials {
                send,
                log: event_log.is_some(),
                subscription: external
                    .as_mut()
                    .map(|service| service.network_subscription()),
            })
        } else {
            None
        };
    drop(event_log);
    if let Some(file) = profile {
        send_files(&control, b'S', &[file.as_fd()])?;
    }
    let _gui_server = if let Some((listener, guest)) = gui {
        // The worker serves a Wayland display in both modes. Only a viewer
        // with sound support gets a playback device on the virtual board.
        if let Some(playback) = guest.playback {
            send_files(&control, b'G', &[guest.display.as_fd()])?;
            send_files(&control, b'A', &[playback.as_fd()])?;
        } else {
            send_files(&control, b'R', &[guest.display.as_fd()])?;
        }
        Some(listener.serve()?)
    } else {
        None
    };
    if network_host_policy.enabled() {
        let worker = egress::open(network_host_policy, denials, mounts.remaining_descriptors())
            .map_err(|e| e.context("Starting the network broker"))?;
        send_files(&control, b'N', &[worker.as_fd()])?;
    }
    let _links = match links {
        None => None,
        Some(links) => Some(links.start(&mut control)?),
    };
    if mounts.enabled() {
        super::mount::serve(control, mounts)?;
    }
    drop(image);
    // Start the control thread after sending every worker descriptor. It
    // can negotiate the wire format immediately, even during extraction.
    // The VM cannot service guest requests until it has validated the disk.
    // From here on, join the thread on both success and failure.
    let server = match external {
        Some(setup) => Some(setup.start().map_err(HostError::Control)?),
        None => None,
    };
    let relay = match terminal {
        Some(terminal) => terminal
            .relay(attach_input, startup)
            .map_err(|e| e.context("Relaying the guest PTY")),
        None => match startup {
            Some(wait) => wait.validated().map(|_| ()),
            None => Ok(()),
        },
    };
    let status = relay
        .and_then(|()| worker_status(&mut child))
        .and_then(|code| {
            if let Some(file) = saved_disk {
                file.sync_all()
                    .map_err(|e| HostError::Io(e).context("Saving guest disk"))?;
            }
            Ok(code)
        });
    let Some(server) = server else {
        return status;
    };
    match status {
        Ok(code) => {
            server.finish(code.0).map_err(HostError::Control)?;
            Ok(code)
        }
        Err(error) => {
            // Stop the worker before waiting on its control socket. Preserve
            // the original failure even if the final notification fails.
            drop(child);
            let _ = server.finish(125);
            Err(error)
        }
    }
}

// Private roles can use the same descriptor count for different purposes.
// The command flag, transfer marker and expected layout must agree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum PrepareRole {
    Tar = b'P',
    Stored = b'R',
    Unpack = b'U',
    Stream = b'L',
    Ahead = b'A',
    Inflate = b'I',
}

impl PrepareRole {
    // None is a caller-provided stream (stdin or an output such as a
    // pipeline), which need not be a regular file or a Unix socket.
    fn layout(self) -> &'static [Option<FileType>] {
        const FILE: Option<FileType> = Some(FileType::RegularFile);
        const SOCKET: Option<FileType> = Some(FileType::Socket);
        match self {
            Self::Stored => &[FILE, None],
            Self::Unpack => &[None, FILE],
            Self::Tar => &[FILE, FILE, None],
            Self::Stream | Self::Inflate => &[FILE, FILE, SOCKET],
            Self::Ahead => &[FILE, FILE, SOCKET, FILE, SOCKET],
        }
    }

    fn receive<const N: usize>(self, socket: impl AsFd) -> HostResult<[File; N]> {
        if N != self.layout().len() {
            return Err(HostError::DescriptorCount);
        }
        let files = receive_files_from(socket, self as u8)?;
        for (file, kind) in files.iter().zip(self.layout()) {
            if let Some(kind) = kind {
                check_kind(file, *kind)?;
            }
        }
        Ok(files)
    }

    fn flag(self) -> Option<&'static str> {
        match self {
            Self::Tar => None,
            Self::Stored => Some("--stored"),
            Self::Unpack => Some("--unpack"),
            Self::Stream => Some("--stream"),
            Self::Ahead => Some("--ahead"),
            Self::Inflate => Some("--inflate"),
        }
    }
}

fn spawn_prepare(
    executable: &Path,
    role: PrepareRole,
    files: &[BorrowedFd<'_>],
) -> HostResult<RunProcess> {
    if files.len() != role.layout().len() {
        return Err(HostError::DescriptorCount);
    }
    let (mut control, endpoint) = UnixStream::pair()
        .map_err(|e| HostError::Io(e).context("Creating worker control socket"))?;
    let mut worker = command(executable);
    environment::set_worker_mode(&mut worker, false);
    worker
        .stdin(Stdio::from(OwnedFd::from(endpoint)))
        .stdout(Stdio::null())
        .arg(PREPARE_WORKER_COMMAND);
    if let Some(mode) = role.flag() {
        // The run worker reports loader errors from its metadata channel.
        // A cancelled guest closing that channel should not print a second error.
        if matches!(
            role,
            PrepareRole::Stream | PrepareRole::Ahead | PrepareRole::Inflate
        ) {
            worker.stderr(Stdio::null());
        }
        worker.arg(mode);
    }
    let child = RunProcess(
        worker
            .spawn()
            .map_err(|e| HostError::Io(e).context("Starting the image preparation worker"))?,
    );
    drop(worker);
    ready(&mut control)
        .map_err(|e| HostError::Io(e).context("Waiting for the isolated Kakuji worker"))?;
    send_files(&control, role as u8, files)?;
    Ok(child)
}

fn start_inflater(
    executable: &Path,
    image: &File,
    scratch: &File,
) -> HostResult<(RunProcess, UnixStream)> {
    let (ask, reply) = UnixStream::pair()?;
    #[cfg(target_os = "macos")]
    for socket in [&ask, &reply] {
        rustix::net::sockopt::set_socket_nosigpipe(socket, true)?;
    }
    let child = spawn_prepare(
        executable,
        PrepareRole::Inflate,
        &[image.as_fd(), scratch.as_fd(), reply.as_fd()],
    )?;
    Ok((child, ask))
}

fn start_loader(
    executable: &Path,
    image: &File,
    spool: &File,
    overlap_boot: bool,
) -> HostResult<Option<(File, Loader)>> {
    // Don't delay the Linux boot or the main extraction worker on a
    // two-core host. No image data is read by the helper until requested.
    let extra = if std::thread::available_parallelism().is_ok_and(|n| n.get() >= 3)
        && image.metadata().is_ok_and(|m| m.len() >= (32 << 20))
    {
        start_inflater(executable, image, spool).ok()
    } else {
        None
    };
    if extra.is_none() && !overlap_boot {
        return Ok(None);
    }
    let (read, write) = UnixStream::pair()?;
    #[cfg(target_os = "macos")]
    rustix::net::sockopt::set_socket_nosigpipe(&write, true)?;
    // The extra descriptor reads from the same spool without disturbing
    // the sequential writer. Transfer the complete set in one message.
    let child = match &extra {
        Some((_, ask)) => spawn_prepare(
            executable,
            PrepareRole::Ahead,
            &[
                image.as_fd(),
                spool.as_fd(),
                write.as_fd(),
                spool.as_fd(),
                ask.as_fd(),
            ],
        )?,
        None => spawn_prepare(
            executable,
            PrepareRole::Stream,
            &[image.as_fd(), spool.as_fd(), write.as_fd()],
        )?,
    };
    Ok(Some((
        File::from(OwnedFd::from(read)),
        Loader {
            _primary: child,
            inflater: extra.map(|(c, _)| c),
        },
    )))
}

pub(crate) enum PrepareSource {
    Stdin,
    Tar(File),
    Stored(File),
}

pub(crate) enum PrepareOutput<T = FileReplaceHostPolicy> {
    Path(T),
    Stream(File),
}

impl PrepareOutput<files::ReplacementTarget> {
    // Compare the selected identities before staging output or consuming
    // redirected stdin. The parent stays pinned until publication.
    fn check_input(&self, input: impl AsFd) -> HostResult<()> {
        let input = rustix::fs::fstat(input)?;
        if rustix::fs::FileType::from_raw_mode(input.st_mode) != rustix::fs::FileType::RegularFile {
            return Ok(());
        }
        let output = match self {
            Self::Stream(file) => rustix::fs::fstat(file)?,
            Self::Path(target) => match target.stat()? {
                Some(info) => info,
                None => return Ok(()),
            },
        };
        ensure!(
            (input.st_dev, input.st_ino) != (output.st_dev, output.st_ino),
            "The prepared image output must be a different file from the input"
        );
        Ok(())
    }
}

pub(crate) fn prepare_worker(
    executable: &Path,
    source: PrepareSource,
    output: PrepareOutput,
) -> HostResult<WorkerExitCode> {
    let output = match output {
        PrepareOutput::Stream(file) => PrepareOutput::Stream(file),
        PrepareOutput::Path(host_policy) => {
            PrepareOutput::Path(files::bind_replacement(host_policy)?)
        }
    };
    let stored = matches!(source, PrepareSource::Stored(_));
    let image = match source {
        PrepareSource::Tar(image) => {
            output.check_input(&image)?;
            local_archive(executable, image)?
        }
        PrepareSource::Stored(image) => {
            output.check_input(&image)?;
            image
        }
        PrepareSource::Stdin => {
            output.check_input(io::stdin())?;
            let stdin = io::stdin().lock();
            ensure!(
                !stdin.is_terminal(),
                "Specify an image tar or pipe it to standard input"
            );
            stage_archive(executable, stdin, tempfile::tempfile()?)?
        }
    };
    let start = |file: &File| {
        if stored {
            return spawn_prepare(
                executable,
                PrepareRole::Stored,
                &[image.as_fd(), file.as_fd()],
            );
        }
        let spool =
            tempfile::tempfile().map_err(|e| HostError::Io(e).context("Creating rootfs spool"))?;
        spawn_prepare(
            executable,
            PrepareRole::Tar,
            &[image.as_fd(), spool.as_fd(), file.as_fd()],
        )
    };
    let (mut child, staged) = match output {
        PrepareOutput::Stream(file) => (start(&file)?, None),
        PrepareOutput::Path(target) => {
            // Keep the spelling for diagnostics. Publication still uses
            // only the directory and name bound before reading the image.
            let path = target.path().to_owned();
            let mut target = target
                .stage()
                .map_err(|e| HostError::Io(e).context(format!("Staging {}", path.display())))?;
            (start(target.file())?, Some((target, path)))
        }
    };
    drop(image);
    let code = worker_status(&mut child)?;
    if code.is_success()
        && let Some((target, path)) = staged
    {
        target
            .publish()
            .map_err(|e| HostError::Io(e).context(format!("Publishing {}", path.display())))?;
    }
    Ok(code)
}

fn local_archive(executable: &Path, image: File) -> HostResult<File> {
    if crate::image::compression::compressed(&image)? {
        stage_archive(executable, image, tempfile::tempfile()?)
    } else {
        Ok(image)
    }
}

// Give the decoder only the input and an anonymous, seekable output. Once
// the worker exits the existing loader can validate and seek the same tar
// for both layer extraction and lookahead, without decoding it twice.
pub(crate) fn stage_archive(
    executable: &Path,
    input: impl AsFd,
    mut output: File,
) -> HostResult<File> {
    let mut worker = spawn_prepare(
        executable,
        PrepareRole::Unpack,
        &[input.as_fd(), output.as_fd()],
    )?;
    drop(input);
    let code = worker_status(&mut worker)?;
    ensure!(
        code.is_success(),
        "Reading the image archive failed with status {code}"
    );
    output.rewind()?;
    Ok(output)
}

fn worker_status(child: &mut RunProcess) -> HostResult<WorkerExitCode> {
    let status = child
        .wait()
        .map_err(|e| HostError::Io(e).context("Waiting for the Kakuji worker"))?;
    let code = status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal));
    Ok(WorkerExitCode(u8::try_from(
        code.or_invariant("Missing worker exit status")?,
    )?))
}

pub(super) fn send_files(
    control: &impl AsFd,
    kind: u8,
    fds: &[std::os::fd::BorrowedFd<'_>],
) -> HostResult<()> {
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
    let sent = retry_on_intr(|| sendmsg(control, &[IoSlice::new(&[kind])], &mut ancillary, flags))
        .map_err(|e| HostError::Os(e).context("Passing files to the isolated worker"))?;
    ensure!(sent == 1, "Could not send the worker descriptors");
    Ok(())
}

#[derive(Debug)]
pub(crate) struct WorkerReady {
    worker: u8,
    kvm: Option<u8>,
}

impl WorkerReady {
    fn parse(byte: u8) -> io::Result<Self> {
        match byte {
            b'K' | b'0'..=b'3' => Ok(Self {
                worker: byte,
                kvm: None,
            }),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid worker readiness response",
            )),
        }
    }

    pub(crate) fn log_sandbox(self, log: &crate::guest::diagnostic::JsonLines) {
        // macOS and older worker objects only signal readiness.
        if self.worker == b'K' {
            return;
        }
        // linux/sandbox.c reports bit 0 for Landlock and bit 1 for seccomp.
        let status = |byte: u8, bit: u8| {
            if (byte - b'0') & bit != 0 {
                "applied"
            } else {
                "unavailable"
            }
        };
        let mut record = serde_json::json!({
            "event": "host.sandbox", "elapsed_us": 0, "pid": null, "tid": null,
            "landlock": status(self.worker, 1), "seccomp": status(self.worker, 2),
            "cpu": if self.kvm.is_some() { "kvm" } else { "software" },
        });
        if let Some(cpu) = self.kvm {
            record["kvm"] = serde_json::json!({
                "landlock": status(cpu, 1), "seccomp": status(cpu, 2),
            });
        }
        log.record(record);
    }
}

fn ready(reader: &mut (impl io::Read + AsFd)) -> io::Result<WorkerReady> {
    WorkerReady::parse(readiness_byte(reader, READY_TIMEOUT)?)
}

fn readiness_byte(reader: &mut (impl io::Read + AsFd), timeout: Duration) -> io::Result<u8> {
    let mut poll = [rustix::event::PollFd::new(
        &*reader,
        rustix::event::PollFlags::IN,
    )];
    // A signal during startup must neither abort the worker nor renew its
    // entire timeout. Only the launcher reads this end of the channel.
    let start = Instant::now();
    loop {
        let remaining = timeout.saturating_sub(start.elapsed());
        let wait = rustix::event::Timespec::try_from(remaining).map_err(io::Error::other)?;
        match rustix::event::poll(&mut poll, Some(&wait)) {
            Err(Errno::INTR) if !remaining.is_zero() => continue,
            Err(Errno::INTR) | Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Timed out waiting for worker readiness",
                ));
            }
            Err(error) => return Err(error.into()),
            Ok(_) => break,
        }
    }
    let mut byte = [0];
    reader.read_exact(&mut byte)?;
    Ok(byte[0])
}

pub(super) fn receive_files<const N: usize>(kind: u8) -> HostResult<[File; N]> {
    receive_files_from(io::stdin(), kind)
}

// The launcher selects the access mode when opening each resource.
// fstat also works in a worker whose host policy denies F_GETFL.
pub(super) fn check_kind(file: &File, expected: FileType) -> HostResult<()> {
    ensure!(
        FileType::from_raw_mode(rustix::fs::fstat(file)?.st_mode) == expected,
        "Invalid worker descriptor type (expected {expected:?})"
    );
    Ok(())
}

fn receive_files_from<const N: usize>(socket: impl AsFd, kind: u8) -> HostResult<[File; N]> {
    let (marker, files) = receive_file_list_from(socket)?;
    ensure!(marker == kind, "Invalid worker descriptor message");
    Ok(files)
}

fn receive_file_list_from<const N: usize>(socket: impl AsFd) -> HostResult<(u8, [File; N])> {
    let mut byte = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(WORKER_FD_COUNT))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    #[cfg(target_os = "macos")]
    let flags = RecvFlags::empty();
    #[cfg(target_os = "linux")]
    let flags = RecvFlags::CMSG_CLOEXEC;
    let message = retry_on_intr(|| {
        recvmsg(
            socket.as_fd(),
            &mut [IoSliceMut::new(&mut byte)],
            &mut ancillary,
            flags,
        )
    })
    .map_err(|e| HostError::Os(e).context("Receiving the worker descriptors"))?;
    ensure!(
        message.bytes == 1
            && !message
                .flags
                .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC),
        "Invalid worker descriptor message"
    );
    // send_files uses exactly one SCM_RIGHTS record. Reject a different
    // layout before taking any descriptors out of rustix's owning iterator.
    let mut messages = ancillary.drain();
    let Some(RecvAncillaryMessage::ScmRights(mut received)) = messages.next() else {
        crate::diagnostic::bail!("Unexpected ancillary worker message");
    };
    if received.len() != N || messages.next().is_some() {
        return Err(HostError::DescriptorCount);
    }
    let fds =
        std::array::from_fn(|_| File::from(received.next().expect("checked descriptor count")));
    #[cfg(target_os = "macos")]
    for fd in &fds {
        rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::CLOEXEC)?;
    }
    Ok((byte[0], fds))
}

#[cfg(target_os = "macos")]
fn announce_worker_ready() -> HostResult<()> {
    let control = io::stdin();
    rustix::net::sockopt::set_socket_nosigpipe(&control, true)?;
    ensure!(
        retry_on_intr(|| rustix::net::send(&control, b"K", SendFlags::empty()))? == 1,
        "Could not announce worker readiness"
    );
    Ok(())
}

fn receive_prepare_files<const N: usize>(role: PrepareRole) -> HostResult<[File; N]> {
    ensure!(
        environment::worker_mode() == Some(false),
        "Prepare an image with kakuji prepare"
    );
    #[cfg(target_os = "macos")]
    announce_worker_ready()?;
    role.receive(io::stdin())
}

pub(crate) fn receive_worker_files(
    memory: Option<u64>,
    gui: bool,
    event_log: bool,
    profile: bool,
    mounts: bool,
    control: bool,
    control_stdio: bool,
    cpu: CpuMode,
    minimal_devices: bool,
) -> HostResult<WorkerFiles> {
    let tty = environment::worker_mode().or_invariant("Start a guest with kakuji run")?;
    let cpu = cpu.resolve_target()?;
    let memory = memory.or_invariant("Missing memory limit from the launcher")?;
    #[cfg(host_hvf)]
    let host_hvf = match cpu {
        CpuMode::HostHvf(preference) => {
            hvf::validate_memory(memory)?;
            Some(preference)
        }
        CpuMode::Software | CpuMode::GuestKvm | CpuMode::HostKvm => None,
    };
    #[cfg(target_os = "macos")]
    announce_worker_ready()?;
    let marker = if tty { b'T' } else { b'F' };
    let [image, spool, writable_disk, stdin] = receive_files(marker)?;
    #[cfg(host_kvm)]
    let host_kvm = if cpu == CpuMode::HostKvm {
        Some(kvm::Devices::receive(io::stdin(), memory)?)
    } else {
        None
    };
    let mut modes = [0; 8];
    super::channel::Control.read_exact(&mut modes)?;
    let [readable, out, err, loading, fs, raw, mode, network] = modes;
    ensure!(readable <= 1 && network <= 3, "Invalid worker I/O mode");
    let decode = |fs| match fs {
        b'e' => Some(DiskFs::Ext4),
        b'b' => Some(DiskFs::Btrfs),
        _ => None,
    };
    let (upper, tmpfs_size) = if fs == b't' && mode == DiskMode::Temporary as u8 {
        let mut bytes = [0; 8];
        super::channel::Control.read_exact(&mut bytes)?;
        let size = u64::from_le_bytes(bytes);
        ensure!(
            size == 0 || (super::disk::DISK_RANGE.contains(&size) && size.is_multiple_of(4096)),
            "Invalid tmpfs size"
        );
        (UpperFs::Tmpfs, (size != 0).then_some(size))
    } else {
        (
            UpperFs::Disk(decode(fs).or_invariant("Invalid guest disk filesystem")?),
            None,
        )
    };
    let (ports, outbound) = if network & 1 != 0 {
        let (ports, outbound) = egress::receive_guest_ports(super::channel::Control)?;
        (Some(ports), outbound)
    } else {
        (None, false)
    };
    let disks = Disks {
        upper,
        tmpfs_size,
        raw: match raw {
            0 => None,
            _ if matches!(loading, 0 | 2) => {
                Some(decode(raw).or_invariant("Invalid raw filesystem")?)
            }
            _ => crate::diagnostic::bail!("Invalid raw image source mode"),
        },
        mode: match mode {
            0 => DiskMode::Temporary,
            1 => DiskMode::Persistent,
            2 if !tty && !control && raw == 0 && loading <= 1 => DiskMode::Build,
            3 if raw != 0 && raw == fs => DiskMode::InPlace,
            _ => crate::diagnostic::bail!("Invalid guest disk mode"),
        },
    };
    if raw == 0 {
        check_kind(&spool, FileType::RegularFile)?;
    }
    let writable_disk = if disks.mode == DiskMode::InPlace || upper == UpperFs::Tmpfs {
        // In single-disk modes this slot holds a spare copy of the spool.
        None
    } else {
        check_kind(&writable_disk, FileType::RegularFile)?;
        Some(writable_disk)
    };
    check_kind(
        &image,
        if loading == 1 {
            FileType::Socket
        } else {
            FileType::RegularFile
        },
    )?;
    let image = match loading {
        0 => ImageSource::Local {
            file: Some(image),
            idle: false,
        },
        1 => ImageSource::Streaming(image),
        2 if control && !tty => ImageSource::Local {
            file: Some(image),
            idle: true,
        },
        3 if control && !tty => ImageSource::Local {
            file: None,
            idle: true,
        },
        _ => crate::diagnostic::bail!("Invalid image source mode"),
    };
    let output_mode = |v| match v {
        0 => Some(OutputMode::Blocking),
        1 => Some(OutputMode::Nonblocking),
        2 => Some(OutputMode::ReadOnly),
        _ => None,
    };
    let output = [
        output_mode(out).or_invariant("Invalid stdout mode")?,
        output_mode(err).or_invariant("Invalid stderr mode")?,
    ];
    let validation = if tty || matches!(image, ImageSource::Streaming(_)) {
        let [sender] = receive_files(b'V')?;
        check_kind(&sender, FileType::Socket)?;
        Some(sender)
    } else {
        None
    };
    let env = environment::GuestEnv::receive(super::channel::Control)
        .map_err(|e| e.context("Receiving guest environment"))?;
    let network_events = outbound && (event_log || control);
    let (control, observations) = if control {
        let [socket, observations] = receive_files(b'C')?;
        check_kind(&socket, FileType::Socket)?;
        check_kind(&observations, FileType::Socket)?;
        ensure!(!control_stdio || !tty, "Invalid terminal for stdio control");
        (Some(socket), Some(observations))
    } else {
        (None, None)
    };
    let event_log = if event_log {
        let (byte, [file]) = receive_file_list_from(io::stdin())?;
        let ready = WorkerReady::parse(byte)?;
        #[cfg(host_kvm)]
        let ready = WorkerReady {
            kvm: host_kvm.as_ref().map(|vm| vm.sandbox),
            ..ready
        };
        Some((file, ready))
    } else {
        None
    };
    let network_events = receive_optional(network_events, b'D', FileType::Socket)?;
    let profile = receive_optional(profile, b'S', FileType::RegularFile)?;
    let (gui, playback) = if gui {
        let (marker, [display]) = receive_file_list_from(io::stdin())?;
        check_kind(&display, FileType::Socket)?;
        let playback = match marker {
            b'G' => receive_optional(true, b'A', FileType::Socket)?,
            b'R' => None,
            _ => crate::diagnostic::bail!("Invalid guest display descriptor"),
        };
        (Some(display), playback)
    } else {
        (None, None)
    };
    Ok(WorkerFiles {
        stream_modes: StreamModes {
            readable_input: readable != 0,
            output,
        },
        env,
        control_stdio,
        control,
        observations,
        image,
        validation,
        spool,
        writable_disk,
        disks,
        stdin,
        tty,
        memory,
        #[cfg(host_kvm)]
        host_kvm,
        #[cfg(host_hvf)]
        host_hvf,
        guest_kvm: cpu == CpuMode::GuestKvm,
        minimal_devices,
        event_log,
        network_events,
        profile,
        gui,
        playback,
        ports: receive_ports(ports)?,
        links: if network & 2 != 0 {
            Some(link::receive()?)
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

fn receive_optional(enabled: bool, marker: u8, kind: FileType) -> HostResult<Option<File>> {
    if !enabled {
        return Ok(None);
    }
    let [file] = receive_files(marker)?;
    check_kind(&file, kind)?;
    Ok(Some(file))
}

fn receive_ports(ports: Option<Vec<u8>>) -> HostResult<Option<(File, Vec<u8>)>> {
    let Some(ports) = ports else {
        return Ok(None);
    };
    let [file] = receive_files(b'N')?;
    check_kind(&file, FileType::Socket)?;
    Ok(Some((file, ports)))
}
