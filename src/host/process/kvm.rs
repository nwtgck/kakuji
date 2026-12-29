//! Only the CPU companion creates a VM. The existing device worker stays
//! under its original seccomp and Landlock policy. It receives a sealed RAM
//! file and two private sockets, never a VM or host /dev/kvm descriptor.
use super::{
    HostError, HostResult, RunProcess, check_kind, command, ensure, environment,
    receive_file_list_from, receive_files, send_files,
};
use rustix::fs::{self, FileType, Mode, OFlags};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Stdio;

mod boot_memory;
mod runner;
#[cfg(test)]
mod test;

pub(crate) struct Devices {
    pub(super) sandbox: u8,
    pub ram: File,
    pub v3: bool,
    pub bus: Bus,
}

pub(crate) struct Bus {
    pub mmio: File,
    pub irq: File,
}

// MMIO transactions are synchronous, including completion of write-side
// effects. A second channel can raise an interrupt while the CPU is in WFI.
pub(crate) const READ: u8 = 1;
pub(crate) const WRITE: u8 = 2;
pub(crate) const SHUTDOWN: u8 = 3;
pub(crate) const RESET: u8 = 4;
pub(crate) const MMIO_SIZE: usize = 16;

// The launcher pins one device without creating a KVM session. The CPU
// companion must also receive this descriptor before it can start.
struct Device(File);

impl Device {
    fn select() -> HostResult<Self> {
        let flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let device = fs::open("/dev/kvm", flags, Mode::empty())
            .map_err(|e| HostError::Os(e).context("Inspecting /dev/kvm"))?;
        Self::check(device.into())
    }

    fn check(file: File) -> HostResult<Self> {
        let stat = fs::fstat(&file)?;
        // Linux include/uapi/linux/major.h (MISC_MAJOR) and
        // include/linux/miscdevice.h (KVM_MINOR).
        ensure!(
            FileType::from_raw_mode(stat.st_mode) == FileType::CharacterDevice
                && stat.st_rdev == fs::makedev(10, 232),
            "Expected the /dev/kvm character device"
        );
        Ok(Self(file))
    }
}

impl Devices {
    fn readiness(socket: impl AsFd) -> HostResult<u8> {
        // The companion reports its own protection status before passing
        // descriptors. Keep this local to the launcher's event file.
        let mut marker = [0];
        let n = rustix::io::retry_on_intr(|| rustix::io::read(socket.as_fd(), &mut marker))?;
        ensure!(
            n == 1 && matches!(marker[0], b'0'..=b'3'),
            "Invalid KVM readiness"
        );
        Ok(marker[0])
    }

    fn start(socket: &UnixStream, device: Device, memory: u64) -> HostResult<Self> {
        let sandbox = Self::readiness(socket)?;
        send_files(socket, b'K', &[device.0.as_fd()])?;
        Self::read_devices(socket, memory, sandbox)
    }

    pub(super) fn receive(socket: impl AsFd, memory: u64) -> HostResult<Self> {
        let sandbox = Self::readiness(&socket)?;
        Self::read_devices(socket, memory, sandbox)
    }

    fn read_devices(socket: impl AsFd, memory: u64, sandbox: u8) -> HostResult<Self> {
        let (version, [ram, mmio, irq]) = receive_file_list_from(socket)?;
        ensure!(matches!(version, 2 | 3), "Invalid KVM interrupt controller");
        let stat = fs::fstat(&ram)?;
        ensure!(
            FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                && u64::try_from(stat.st_size).is_ok_and(|size| size >= memory),
            "Invalid KVM RAM file"
        );
        check_kind(&mmio, FileType::Socket)?;
        check_kind(&irq, FileType::Socket)?;
        Ok(Self {
            sandbox,
            ram,
            v3: version == 3,
            bus: Bus { mmio, irq },
        })
    }

    pub(super) fn pass(self, mut socket: &UnixStream) -> HostResult<()> {
        socket.write_all(&[self.sandbox])?;
        send_files(
            socket,
            if self.v3 { 3 } else { 2 },
            &[
                self.ram.as_fd(),
                self.bus.mmio.as_fd(),
                self.bus.irq.as_fd(),
            ],
        )
    }
}

pub(super) fn spawn(executable: &Path, memory: u64) -> HostResult<(RunProcess, Devices)> {
    let device = Device::select()?;
    let (control, endpoint) = UnixStream::pair()?;
    control.set_read_timeout(Some(super::READY_TIMEOUT))?;
    let mut cpu = command(executable);
    environment::set_vcpu_mode(&mut cpu);
    let mut child = RunProcess(
        cpu.arg("__kvm-cpu")
            .arg("--memory")
            .arg(memory.to_string())
            .stdin(Stdio::from(OwnedFd::from(endpoint)))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| HostError::Io(error).context("Starting KVM CPU"))?,
    );
    drop(cpu);
    let diagnostics = child.0.stderr.take();
    match Devices::start(&control, device, memory) {
        Ok(devices) => Ok((child, devices)),
        Err(error) => {
            // Reap first, including on a readiness timeout. The CPU cannot
            // have run guest code yet. Keep its diagnostics off guest streams.
            drop(child);
            let mut report = String::new();
            if let Some(pipe) = diagnostics {
                let _ = pipe.take(4096).read_to_string(&mut report);
            }
            let message = report.trim().trim_start_matches("kakuji: ");
            if message.is_empty() {
                return Err(error.context("Waiting for the KVM CPU"));
            }
            crate::diagnostic::bail!("{message}");
        }
    }
}

pub(crate) fn run(memory: u64) -> HostResult<()> {
    ensure!(environment::is_vcpu(), "Use kakuji run");
    let [device] = receive_files(b'K')?;
    runner::run(memory, Device::check(device)?)
}
