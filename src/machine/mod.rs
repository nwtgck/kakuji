//! One Linux instance, with private RAM, CPU, interrupts and devices.
include!("cpu.rs");
pub(crate) use block::DiskByteOffset;
mod boot;
mod console;
#[cfg(host_kvm)]
pub(crate) use interrupt::SpiIndex;
#[cfg(unix)]
mod net;

// The board provides ten opt-in virtio-net slots after the six base devices.
// A disabled slot is outside this VM's MMIO aperture.
#[cfg(any(unix, test))]
const LINK_MMIO: u64 = 0x0a00_6000;
#[cfg(any(unix, test))]
pub(crate) const LINK_SLOTS: usize = 10;
#[cfg(any(unix, test))]
fn virtio_address(address: u64, links: usize) -> bool {
    links <= LINK_SLOTS && (0x0a00_0000..LINK_MMIO + links as u64 * 0x1000).contains(&address)
}

#[cfg(unix)]
mod shares;
#[cfg(unix)]
mod sound;

use crate::guest::GuestExitCode;
use crate::host::memory::GUEST_MEMORY_RANGE;
#[cfg(unix)]
use crate::host::process::{OutputMode, WorkerFiles};
use crate::host::volume::{DiskMode, ImageSource};
#[cfg(windows)]
use LocalFiles as WorkerFiles;

#[cfg(windows)]
pub(crate) struct LocalFiles {
    pub image: ImageSource,
    pub env: crate::host::environment::GuestEnv,
    pub memory: u64,
    pub guest_kvm: bool,
    pub minimal_devices: bool,
    pub spool: std::fs::File,
    pub disks: crate::host::volume::Disks,
    pub writable_disk: Option<std::fs::File>,
    pub event_log: Option<std::fs::File>,
    pub profile: Option<std::fs::File>,
}
use crate::image::disk::Disk;
use crate::image::{self, Launch};
use std::ffi::OsString;

#[derive(Debug, thiserror::Error)]
pub(crate) enum MachineError {
    #[error("Loading Linux image")]
    Image(#[source] image::ImageError),
    #[error("Inspecting guest standard input")]
    Input(#[source] std::io::Error),
    #[error("Building virtual root disk")]
    Disk(#[source] std::io::Error),
    #[error("The virtual board requires 64 MiB to 64 GiB of RAM")]
    Memory,
    #[cfg(host_kvm)]
    #[error("Host KVM stopped: {reason}. Guest console: {status}")]
    Kvm { reason: String, status: String },
    #[cfg(host_hvf)]
    #[error("Apple Hypervisor: {0}")]
    Hvf(String),
    #[error("Initializing guest RAM: {0}")]
    InitialRam(String),
    #[error("Invalid boot data: {0}")]
    Boot(&'static str),
    #[error(
        "Linux machine stopped at PC {pc:#x} on {word:#010x}: {error}. Guest console: {status}"
    )]
    Stopped {
        pc: u64,
        word: u32,
        error: String,
        status: String,
    },
}

pub(crate) fn run_image(
    mut files: WorkerFiles,
    command: Option<Vec<OsString>>,
) -> Result<GuestExitCode, MachineError> {
    #[cfg(windows)]
    let mut diagnostics = aarch64::Diagnostics::local(files.event_log.take(), files.profile.take());
    #[cfg(unix)]
    let mut diagnostics = aarch64::Diagnostics::new(
        files.event_log.take(),
        files.profile.take(),
        files.tty,
        files.observations.take(),
        files.network_events.take(),
    );
    let result = launch_image(files, command, &mut diagnostics);
    diagnostics.finish(result.as_ref().ok().map(|code| code.0));
    result
}

#[cfg(unix)]
fn validated(notice: Option<std::fs::File>) -> Result<(), MachineError> {
    use std::io::Write as _;
    if let Some(mut sender) = notice {
        sender
            .write_all(b"K")
            .map_err(|_| MachineError::Boot("Failed to confirm the boot disk"))?;
    }
    Ok(())
}

enum BootDisk {
    Ready(block::Block),
    #[cfg(unix)]
    Pending(image::Stream),
}

enum BootCpu {
    Software,
    #[cfg(host_kvm)]
    Kvm(crate::host::process::kvm::Bus),
    #[cfg(host_hvf)]
    Hvf(aarch64::hvf::Cpu),
}

// The HVF constructor owns all provisional VM handles. On failure they
// have been dropped before we can construct a software CPU. Neither
// constructor starts the guest or consumes the image a second time.
#[cfg(all(unix, any(host_hvf, test), not(kakuji_probe)))]
fn select_hvf<T>(
    preference: Option<crate::host::policy::HvfHostPolicy>,
    hardware: impl FnOnce() -> Result<T, aarch64::hvf::SetupError>,
    software: impl FnOnce() -> Result<T, MachineError>,
) -> Result<T, MachineError> {
    use crate::host::policy::HvfHostPolicy;
    use aarch64::hvf::SetupError;
    let Some(preference) = preference else {
        return software();
    };
    match hardware() {
        Ok(cpu) => Ok(cpu),
        Err(SetupError::Unavailable(_)) if preference == HvfHostPolicy::IfAvailable => software(),
        Err(SetupError::Unavailable(error) | SetupError::Failed(error)) => Err(error),
    }
}

fn launch_image(
    files: WorkerFiles,
    command: Option<Vec<OsString>>,
    diagnostics: &mut aarch64::Diagnostics,
) -> Result<GuestExitCode, MachineError> {
    let memory = files.memory;
    if !GUEST_MEMORY_RANGE.contains(&memory) {
        return Err(MachineError::Memory);
    }
    let (
        Launch {
            argv,
            env,
            working_dir,
            user,
        },
        disk,
    ) = match files.image {
        #[cfg(unix)]
        ImageSource::Streaming(file) => {
            let (launch, stream) =
                image::Stream::start(file, files.spool, command).map_err(MachineError::Image)?;
            (launch, BootDisk::Pending(stream))
        }
        ImageSource::Local {
            file: Some(file),
            idle,
        } if files.disks.raw.is_some() => {
            // A raw filesystem has no OCI configuration. Its contents need
            // neither extraction nor inspection here, even if it was
            // previously the writable disk of another guest.
            let launch = image::raw_launch(command, idle).map_err(MachineError::Image)?;
            let disk = if files.disks.mode == DiskMode::InPlace {
                block::Block::writable(file, true)
            } else {
                block::Block::open(file)
            }
            .map_err(MachineError::Disk)?;
            (launch, BootDisk::Ready(disk))
        }
        ImageSource::Local { file, idle } => {
            let (launch, root) =
                image::load(file, files.spool, command, idle).map_err(MachineError::Image)?;
            (
                launch,
                BootDisk::Ready(block::Block::from_image(
                    Disk::new(root).map_err(MachineError::Disk)?,
                )),
            )
        }
    };
    #[cfg(windows)]
    let (console, streams, services) = (
        console::Console::local().map_err(MachineError::Input)?,
        [crate::guest::streams::PIPE; 3],
        boot::HostServices::default(),
    );
    #[cfg(unix)]
    let (links, network_config) = match files.links {
        Some(links) => (net::devices(links.interfaces)?, links.config),
        None => (Box::default(), Vec::new()),
    };
    #[cfg(unix)]
    let (console, streams, services, input) = {
        let control = files
            .control
            .as_ref()
            .map(|_| crate::guest::control_settings(&env, &files.env, files.control_stdio));
        let (port_stream, mappings) = files.ports.unzip();
        let mut targets = Vec::new();
        for mount in &files.mounts {
            targets.push(
                4 | u8::from(mount.host_policy.allows_write()) | (u8::from(mount.directory) << 1),
            );
            targets.extend_from_slice(&mount.target);
            targets.push(0);
        }
        let gui = files.gui.is_some();
        let mut console = console::Console::new(
            files.stdin,
            files.stream_modes.readable_input,
            files
                .stream_modes
                .output
                .map(|m| m == OutputMode::Nonblocking),
            files.tty,
            [files.gui, files.control, port_stream],
        );
        let input = console.regular_input().map_err(MachineError::Input)?;
        let streams = console.streams(
            files.stream_modes.output.map(|m| m == OutputMode::ReadOnly),
            files.control_stdio,
        );
        let services = boot::HostServices {
            gui,
            control,
            ports: mappings.unwrap_or_default(),
            network_config,
            shares: targets,
            stdin: input.as_ref().map(shares::RegularInput::settings),
        };
        (console, streams, services, input)
    };
    let launch = crate::guest::launch(
        argv,
        env,
        working_dir,
        user,
        files.env,
        streams,
        services.gui,
    );
    #[cfg(unix)]
    let playback = files.playback.is_some();
    #[cfg(windows)]
    let playback = false;
    let initrd = boot::initramfs(&launch, &files.disks, services)?;
    let build = |kind| {
        let mut board = boot::board(kind, memory, initrd.len(), files.minimal_devices)?;
        if playback {
            boot::enable_virtio(&mut board, 0x0a00_5000)?;
        }
        #[cfg(unix)]
        for index in 0..links.len() {
            boot::enable_virtio(&mut board, LINK_MMIO + index as u64 * 0x1000)?;
        }
        Ok::<_, MachineError>(board)
    };
    let direct = || {
        let board = build(if files.guest_kvm {
            boot::Board::El2
        } else {
            boot::Board::El1
        })?;
        let mut machine =
            aarch64::Interpreter::with_ram(LINUX_IMAGE, &board, &initrd, memory as usize)
                .map_err(|e| MachineError::InitialRam(e.to_string()))?;
        if files.guest_kvm {
            machine.enable_el2();
        }
        Ok::<_, MachineError>((machine, BootCpu::Software))
    };
    #[cfg(host_kvm)]
    let (mut machine, cpu) = match files.host_kvm {
        None => direct()?,
        Some(devices) => {
            let board = build(boot::Board::Kvm { v3: devices.v3 })?;
            let bytes = ram::Ram::shared(devices.ram, memory as usize);
            let machine = aarch64::Interpreter::with_memory(LINUX_IMAGE, &board, &initrd, bytes)
                .map_err(|e| MachineError::InitialRam(e.to_string()))?;
            (machine, BootCpu::Kvm(devices.bus))
        }
    };
    #[cfg(host_hvf)]
    let (mut machine, cpu) = select_hvf(
        files.host_hvf,
        || {
            aarch64::hvf::create(memory, &initrd, links.len(), build)
                .map(|(machine, cpu)| (machine, BootCpu::Hvf(cpu)))
        },
        direct,
    )?;
    #[cfg(not(any(host_kvm, host_hvf)))]
    let (mut machine, cpu) = direct()?;
    drop((launch, initrd));
    #[cfg(unix)]
    {
        machine.links = links;
    }
    if let Some(writable) = files.writable_disk {
        machine.writable_disk = Some(
            block::Block::writable(writable, files.disks.mode == DiskMode::Persistent)
                .map_err(MachineError::Disk)?,
        );
    }
    match disk {
        BootDisk::Ready(disk) => {
            machine.attach(disk);
            #[cfg(unix)]
            validated(files.validation)?;
        }
        #[cfg(unix)]
        BootDisk::Pending(stream) => machine.pending = Some((stream, files.validation)),
    }
    #[cfg(unix)]
    if let Some(output) = files.playback {
        machine.sound = Some(Box::new(sound::Playback::new(output)));
    }
    #[cfg(unix)]
    if !files.mounts.is_empty() || input.is_some() {
        machine.shares = Some(Box::new(shares::Device::new(files.mounts, input)));
    }
    // Hardware CPUs may skip the software validation boundary. Profiling
    // must also count full validation in setup_us and must not emit a
    // profile.ready record or execute any instructions for a bad layer.
    #[cfg(unix)]
    if diagnostics.profiling() || !matches!(cpu, BootCpu::Software) {
        machine.attach_pending()?;
    }
    #[cfg(host_hvf)]
    diagnostics.selected_cpu(match cpu {
        BootCpu::Software => "software",
        BootCpu::Hvf(_) => "hvf",
    });
    let result = match cpu {
        BootCpu::Software => machine.boot(console, diagnostics),
        #[cfg(host_kvm)]
        BootCpu::Kvm(bus) => machine.boot_kvm(console, diagnostics, bus),
        #[cfg(host_hvf)]
        BootCpu::Hvf(cpu) => machine.boot_hvf(console, diagnostics, cpu),
    };
    // Even an early CPU failure must not hide a bad image.
    #[cfg(unix)]
    machine.attach_pending()?;
    let status = match result {
        #[cfg(unix)]
        Err(Stop::Loading(error)) => return Err(*error),
        Ok(code) => Ok(GuestExitCode(code)),
        Err(Stop::Serial(error)) if error.kind() == std::io::ErrorKind::BrokenPipe => {
            Ok(GuestExitCode::BROKEN_PIPE)
        }
        Err(error) => Err(machine.failure(error)),
    };
    // Drain observations only for validated guests. Servicing the channel
    // on an image error could acknowledge a queued subscription at shutdown.
    #[cfg(unix)]
    diagnostics.service_control();
    status
}

#[cfg(host_kvm)]
pub(crate) const KVM_RAM: u64 = aarch64::RAM;
#[cfg(host_kvm)]
pub(crate) const KVM_ENTRY: u64 = aarch64::ENTRY;
