//! Only the CPU companion creates a VM. The existing device worker stays
//! under its original seccomp and Landlock policy. It receives a sealed RAM
//! file and two private sockets, never a VM or host /dev/kvm descriptor.
use super::{
    HostError, HostResult, RunProcess, command, ensure, environment, receive_file_list_from,
    send_files,
};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileTypeExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Stdio;

mod boot_memory;
mod runner;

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

impl Devices {
    pub(super) fn receive(socket: impl AsFd, memory: u64) -> HostResult<Self> {
        // The companion reports its own protection status before passing
        // descriptors. Keep this local to the launcher's event file.
        let mut marker = [0];
        let n = rustix::io::retry_on_intr(|| rustix::io::read(socket.as_fd(), &mut marker))?;
        ensure!(
            n == 1 && matches!(marker[0], b'0'..=b'3'),
            "Invalid KVM readiness"
        );
        let (version, files) = receive_file_list_from(socket, 3)?;
        let [ram, mmio, irq] = files.try_into().map_err(|_| HostError::DescriptorCount)?;
        ensure!(matches!(version, 2 | 3), "Invalid KVM interrupt controller");
        let size = rustix::fs::fstat(&ram)?.st_size;
        ensure!(size >= memory as i64, "Invalid KVM RAM size");
        Ok(Self {
            sandbox: marker[0],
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
    let device = std::fs::symlink_metadata("/dev/kvm")
        .map_err(|e| HostError::Io(e).context("Inspecting /dev/kvm"))?;
    ensure!(
        device.file_type().is_char_device(),
        "/dev/kvm is not a character device"
    );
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
    match Devices::receive(&control, memory) {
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

pub(crate) fn run(memory: u64) -> HostResult<u8> {
    ensure!(environment::is_vcpu(), "Use kakuji run");
    runner::run(memory)
}
