//! Hardware vCPU companion. No guest images, environment, mounts, control
//! endpoints, host terminals, or network sockets enter this process.
use super::{HostError, HostResult, MMIO_SIZE, READ, RESET, SHUTDOWN, WRITE, ensure, send_files};
use crate::machine::SpiIndex;
use crosvm_kvm::{IrqChipAArch64, KvmKernelIrqChip, base, hypervisor, vm_memory};
use hypervisor::kvm::{Kvm, KvmVm};
use hypervisor::{
    Config, DeviceKind, IoOperation, IoParams, VcpuExit, VcpuFeature, VcpuRegAArch64 as Reg,
    VmAArch64,
};
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use vm_memory::GuestAddress;

fn hypervisor(context: &'static str) -> impl Fn(base::Error) -> HostError {
    move |error| HostError::Io(io::Error::from_raw_os_error(error.errno())).context(context)
}

fn dispatch(link: &mut File, request: IoParams<'_>) -> base::Result<()> {
    let invalid = || base::Error::new(rustix::io::Errno::INVAL.raw_os_error());
    let transport = |_| base::Error::new(rustix::io::Errno::IO.raw_os_error());
    let mut packet = [0; MMIO_SIZE];
    packet[8..16].copy_from_slice(&request.address.to_le_bytes());
    let response = match request.operation {
        IoOperation::Read(data) if matches!(data.len(), 1 | 2 | 4) => {
            packet[0] = READ;
            packet[1] = data.len() as u8;
            Some(data)
        }
        IoOperation::Write(data) if matches!(data.len(), 1 | 2 | 4) => {
            packet[0] = WRITE;
            packet[1] = data.len() as u8;
            packet[4..4 + data.len()].copy_from_slice(data);
            None
        }
        _ => return Err(invalid()),
    };
    link.write_all(&packet).map_err(transport)?;
    let mut value = [0; 4];
    link.read_exact(&mut value).map_err(transport)?;
    if let Some(data) = response {
        data.copy_from_slice(&value[..data.len()]);
    }
    Ok(())
}

// An asserted SPI must be able to wake KVM_RUN even if the guest stopped
// issuing MMIO. Acknowledge line changes before resuming an MMIO exit.
fn interrupts(vm: Arc<KvmVm>, mut channel: File, devices: u32) -> HostResult<()> {
    let mut active = 0;
    loop {
        let mut data = [0; 4];
        match channel.read_exact(&mut data) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(HostError::Io(err)),
        }
        let levels = u32::from_le_bytes(data);
        ensure!(levels & !devices == 0, "Invalid KVM interrupt source");
        let mut changed = levels ^ active;
        while let Some(spi) = SpiIndex::first_set(changed) {
            // KVM_IRQ_LINE encodes ARM SPI type 1 above the full GIC INTID.
            let irq = (1 << 24) | spi.interrupt_id().as_raw();
            vm.set_irq_line(irq, levels & spi.mask() != 0)
                .map_err(hypervisor("Applying a KVM interrupt"))?;
            changed &= changed - 1;
        }
        active = levels;
        channel.write_all(b"I")?;
    }
}

// crosvm accepts a path, not an owned descriptor. Use only the pinned
// object, even if the host's /dev/kvm entry changes after selection.
fn open_device(device: super::Device) -> HostResult<Kvm> {
    let path = format!("/proc/self/fd/{}", device.0.as_raw_fd());
    let kvm = Kvm::new_with_path(Path::new(&path)).map_err(hypervisor("Opening /dev/kvm"))?;
    let opened = File::from(base::clone_descriptor(&kvm).map_err(hypervisor("Checking /dev/kvm"))?);
    let selected = rustix::fs::fstat(&device.0)?;
    let actual = rustix::fs::fstat(&opened)?;
    ensure!(
        (selected.st_dev, selected.st_ino) == (actual.st_dev, actual.st_ino),
        "The selected /dev/kvm changed"
    );
    Ok(kvm)
}

pub(super) fn run(memory: u64, device: super::Device) -> HostResult<()> {
    let kvm = open_device(device)?;
    let start = GuestAddress(crate::machine::KVM_RAM);
    let size = memory.next_multiple_of(base::pagesize() as u64);
    // crosvm's Display already includes the full chain down to the OS error.
    let mem = super::boot_memory::allocate(start, size).map_err(|e| {
        HostError::Io(io::Error::other(e.to_string())).context("Allocating KVM memory")
    })?;
    let shm = mem
        .shm_region(start)
        .map_err(|e| HostError::Io(io::Error::other(e.to_string())))?;
    let file = File::from(base::clone_descriptor(shm).map_err(hypervisor("Sharing guest memory"))?);
    let vm =
        Arc::new(KvmVm::new(&kvm, mem, Config::default()).map_err(hypervisor("Creating KVM VM"))?);
    let vcpu = vm.create_vcpu(0).map_err(hypervisor("Creating KVM CPU"))?;
    vcpu.init(&[VcpuFeature::PsciV0_2])
        .map_err(hypervisor("Initializing KVM CPU"))?;
    let gic = KvmKernelIrqChip::new(vm.clone(), 1, false)
        .map_err(hypervisor("Creating KVM interrupt controller"))?;
    let version = match gic.get_vgic_version() {
        DeviceKind::ArmVgicV2 => 2,
        DeviceKind::ArmVgicV3 => 3,
        _ => crate::diagnostic::bail!("Unsupported KVM interrupt controller"),
    };
    gic.finalize()
        .map_err(hypervisor("Initializing KVM interrupt controller"))?;
    for (reg, value) in [
        (Reg::X(0), crate::machine::KVM_RAM),
        (Reg::Pc, crate::machine::KVM_ENTRY),
        (Reg::Pstate, 0x3c5),
    ] {
        vcpu.set_one_reg(reg, value)
            .map_err(hypervisor("Setting Linux boot register"))?;
    }

    let (mmio, devices) = UnixStream::pair()?;
    let mut mmio = File::from(OwnedFd::from(mmio));
    let (irq, signals) = UnixStream::pair()?;
    let irq = File::from(OwnedFd::from(irq));
    send_files(
        &io::stdin(),
        version,
        &[file.as_fd(), devices.as_fd(), signals.as_fd()],
    )?;
    drop((file, devices, signals));
    let mut start = [0; 2];
    mmio.read_exact(&mut start)?;
    ensure!(
        start[0] == b'S' && usize::from(start[1]) <= crate::machine::LINK_SLOTS,
        "Invalid KVM start message"
    );
    // SPIs 16..21 are permanent. Only assigned Ethernet slots extend this mask.
    let mask = ((1u32 << (6 + start[1])) - 1) << 16;
    let _irq = std::thread::Builder::new().spawn(move || {
        if let Err(e) = interrupts(vm, irq, mask) {
            eprintln!("kakuji: KVM interrupt delivery: {e}");
        }
    })?;
    let reason = loop {
        match vcpu.run() {
            Ok(VcpuExit::Mmio) => vcpu
                .handle_mmio(&mut |req| dispatch(&mut mmio, req))
                .map_err(hypervisor("Handling KVM MMIO"))?,
            Ok(VcpuExit::SystemEventShutdown) => break SHUTDOWN,
            Ok(VcpuExit::SystemEventReset) => break RESET,
            Ok(VcpuExit::Intr) => continue,
            Err(err) if err.errno() == rustix::io::Errno::INTR.raw_os_error() => continue,
            Err(err) => return Err(hypervisor("Running KVM CPU")(err)),
            Ok(other) => crate::diagnostic::bail!("Unexpected KVM exit: {other:?}"),
        }
    };
    let mut packet = [0; MMIO_SIZE];
    packet[0] = reason;
    mmio.write_all(&packet)?;
    Ok(())
}
