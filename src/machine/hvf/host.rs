//! Exactly one thread owns the vCPU. It also performs all device DMA, only
//! between calls to run(). The helper thread can only interrupt the vCPU.
use super::wake::{IO_INTERVAL, Wake};
use super::{Psci, SetupError, Transfer, Trap, debug_lock_resume_pc, idle_wait, psci, trap};
use crate::machine::aarch64::{Diagnostics, ENTRY, GuestPhysicalAddress, Interpreter, RAM};
use crate::machine::console::Console;
use crate::machine::interrupt::SpiIndex;
use crate::machine::{LINUX_IMAGE, MachineError, Stop, boot, console, ram::Ram, shares};
use applevisor::error::HypervisorError;
use applevisor::gic::{GicConfig, GicIntId, GicRedistributorReg};
use applevisor::vcpu::{ExitReason, Reg, SysReg, Vcpu, VcpuExitException};
use applevisor::vm::{GicEnabled, VirtualMachine, VirtualMachineConfig, VirtualMachineInstance};
use std::io;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::{Duration, Instant};

const VIRTUAL_TIMER: u32 = 27;

pub(in crate::machine) struct Cpu {
    vcpu: Vcpu,
    vm: VirtualMachineInstance<GicEnabled>,
    lines: u32,
    timer_masked: bool,
}

fn classify(error: HypervisorError, message: String) -> SetupError {
    use HypervisorError::{
        BadArgument, Busy, Denied, Error, Fault, IllegalState, NoDevice, NoResources, Unknown,
        Unsupported,
    };
    let cause = MachineError::Hvf(message);
    match error {
        Denied | Unsupported | NoDevice | Busy | NoResources => SetupError::Unavailable(cause),
        BadArgument | Error | Fault | IllegalState | Unknown(_) => SetupError::Failed(cause),
    }
}

fn setup(context: &'static str) -> impl FnOnce(HypervisorError) -> SetupError {
    move |error| classify(error, format!("{context}: {error}"))
}

fn runtime(context: &'static str) -> impl FnOnce(HypervisorError) -> Stop {
    move |error| Stop::Hvf(io::Error::other(format!("{context}: {error}")))
}

fn vm_config(memory: u64) -> Result<VirtualMachineConfig, SetupError> {
    let mut config = VirtualMachineConfig::new();
    let bits = (RAM + memory - 1).ilog2() + 1;
    if bits
        > config
            .get_ipa_size()
            .map_err(setup("Reading the guest address width"))?
    {
        let max = VirtualMachineConfig::get_max_ipa_size()
            .map_err(setup("Reading the maximum guest address width"))?;
        if bits > max {
            return Err(SetupError::Unavailable(MachineError::Hvf(format!(
                "The requested RAM needs {bits} guest physical address bits, but this Mac supports {max}"
            ))));
        }
        config
            .set_ipa_size(max)
            .map_err(setup("Setting the guest address width"))?;
    }
    Ok(config)
}

pub(in crate::machine) fn create(
    memory: u64,
    initrd: &[u8],
    links: usize,
    build: impl FnOnce(boot::Board) -> Result<Vec<u8>, MachineError>,
) -> Result<(Interpreter, Cpu), SetupError> {
    let config = vm_config(memory)?;
    let mut gic = GicConfig::new();
    gic.set_distributor_base(boot::HVF_GICD)
        .map_err(setup("Setting the GIC distributor address"))?;
    gic.set_redistributor_base(boot::HVF_GICR)
        .map_err(setup("Setting the GIC redistributor address"))?;
    let vm = VirtualMachine::with_gic(config, gic).map_err(|error| {
        let mut message = format!("Creating the VM with GICv3: {error}");
        if error == HypervisorError::Denied {
            let executable = crate::host::process::current_executable().ok();
            message.push_str(&super::signing_hint(executable.as_deref()));
        }
        classify(error, message)
    })?;

    // Applevisor creates the VM, then its GIC. Query the installed layout
    // before creating any vCPUs or mapping guest RAM.
    let distributor =
        GicConfig::get_distributor_size().map_err(setup("Reading the GIC distributor size"))?;
    let redistributors = GicConfig::get_redistributor_region_size()
        .map_err(setup("Reading the GIC redistributor size"))?;
    let dtb = build(boot::Board::Hvf {
        distributor_size: distributor as u64,
        redistributor_size: redistributors as u64,
    })
    .map_err(SetupError::Failed)?;

    // The timer PPIs and assigned virtio SPIs must agree with board.dtsi.
    let (base, count) =
        GicConfig::get_spi_interrupt_range().map_err(setup("Reading the GIC SPI range"))?;
    let virtual_timer = GicConfig::get_intid(GicIntId::EL1_VIRTUAL_TIMER)
        .map_err(setup("Reading the virtual timer IRQ"))?;
    let physical_timer = GicConfig::get_intid(GicIntId::EL1_PHYSICAL_TIMER)
        .map_err(setup("Reading the physical timer IRQ"))?;
    if virtual_timer != VIRTUAL_TIMER
        || physical_timer != 30
        || base > 48
        || base.saturating_add(count) < crate::machine::net::FIRST_IRQ.as_raw() + links as u32
    {
        return Err(SetupError::Unavailable(MachineError::Hvf(
            "Incompatible GIC interrupt numbers".into(),
        )));
    }

    let vcpu = vm.vcpu_create().map_err(setup("Creating the vCPU"))?;
    vcpu.set_sys_reg(SysReg::MPIDR_EL1, 1 << 31)
        .map_err(setup("Setting the boot CPU affinity"))?;
    if vcpu
        .get_redistributor_base()
        .map_err(setup("Reading the boot CPU redistributor address"))?
        != boot::HVF_GICR
    {
        return Err(SetupError::Unavailable(MachineError::Hvf(
            "Unexpected GIC redistributor address".into(),
        )));
    }
    // Linux arm64 boot protocol. Start at EL1h with DAIF masked.
    for (reg, value) in [
        (Reg::X0, RAM),
        (Reg::X1, 0),
        (Reg::X2, 0),
        (Reg::X3, 0),
        (Reg::PC, ENTRY),
        (Reg::CPSR, 0x3c5),
    ] {
        vcpu.set_reg(reg, value)
            .map_err(setup("Setting a Linux boot register"))?;
    }
    let bytes = Ram::hvf(vm.clone(), memory as usize);
    // Loading the boot data creates the first sparse mappings. Only a
    // framework refusal here can make HVF unavailable. Range violations
    // and faults while executing the guest must always remain terminal.
    let machine = Interpreter::with_memory(LINUX_IMAGE, &dtb, initrd, bytes).map_err(|e| {
        if let Stop::HvfMapping(mapping) = &e {
            classify(mapping.error, e.to_string())
        } else {
            SetupError::Failed(MachineError::InitialRam(e.to_string()))
        }
    })?;
    Ok((
        machine,
        Cpu {
            vcpu,
            vm,
            lines: 0,
            timer_masked: false,
        },
    ))
}

enum Next {
    Run,
    Poll(Duration),
    PowerOff,
}

impl Cpu {
    fn run(&mut self, machine: &mut Interpreter, wake: &Wake) -> Result<Next, Stop> {
        if !wake.begin_run(|| {
            if !machine.links.is_empty() {
                return Ok(true);
            }
            machine
                .console
                .as_ref()
                .expect("attached at boot")
                .network_can_receive(RAM, &mut machine.bytes)
        })? {
            return Ok(Next::Poll(Duration::ZERO));
        }
        let result = self.vcpu.run();
        wake.end_run();
        result.map_err(runtime("Running the vCPU"))?;
        let exit = self.vcpu.get_exit_info();
        if self.timer_masked && self.timer_control()? & 7 != 5 {
            self.vcpu
                .set_vtimer_mask(false)
                .map_err(runtime("Rearming the virtual timer"))?;
            self.timer_masked = false;
        }
        match exit.reason {
            ExitReason::CANCELED => Ok(Next::Poll(Duration::ZERO)),
            ExitReason::EXCEPTION => self.exception(machine, exit.exception),
            ExitReason::VTIMER_ACTIVATED => {
                self.timer_exit()?;
                Ok(Next::Run)
            }
            ExitReason::UNKNOWN => Err(Stop::Hvf(io::Error::other("Unknown vCPU exit"))),
        }
    }

    fn advance(&self) -> Result<(), Stop> {
        let pc = self.vcpu.get_reg(Reg::PC).map_err(runtime("Reading PC"))?;
        self.vcpu
            .set_reg(Reg::PC, pc.wrapping_add(4))
            .map_err(runtime("Advancing PC"))
    }

    fn interrupts(&mut self, levels: u32) -> Result<(), Stop> {
        let mut changed = self.lines ^ levels;
        while let Some(spi) = SpiIndex::first_set(changed) {
            self.vm
                .gic_set_spi(spi.interrupt_id().as_raw(), levels & spi.mask() != 0)
                .map_err(runtime("Updating a device interrupt"))?;
            changed &= changed - 1;
        }
        self.lines = levels;
        Ok(())
    }

    fn timer_control(&self) -> Result<u64, Stop> {
        self.vcpu
            .get_sys_reg(SysReg::CNTV_CTL_EL0)
            .map_err(runtime("Reading the virtual timer"))
    }

    fn timer_exit(&mut self) -> Result<(), Stop> {
        // An explicit VTIMER_ACTIVATED exit masks subsequent exits. Pend
        // the PPI once and re-enable notification when the guest disarms,
        // masks or reschedules the timer. This mask is separate from IMASK.
        self.timer_masked = true;
        self.vcpu
            .set_redistributor_reg(GicRedistributorReg::ISPENDR0, 1 << VIRTUAL_TIMER)
            .map_err(runtime("Pending the virtual timer interrupt"))
    }

    fn x_register(index: usize) -> Option<Reg> {
        // Encoding 31 is the zero register, never SP or the PC.
        const X: [Reg; 31] = [
            Reg::X0,
            Reg::X1,
            Reg::X2,
            Reg::X3,
            Reg::X4,
            Reg::X5,
            Reg::X6,
            Reg::X7,
            Reg::X8,
            Reg::X9,
            Reg::X10,
            Reg::X11,
            Reg::X12,
            Reg::X13,
            Reg::X14,
            Reg::X15,
            Reg::X16,
            Reg::X17,
            Reg::X18,
            Reg::X19,
            Reg::X20,
            Reg::X21,
            Reg::X22,
            Reg::X23,
            Reg::X24,
            Reg::X25,
            Reg::X26,
            Reg::X27,
            Reg::X28,
            Reg::X29,
            Reg::X30,
        ];
        X.get(index).copied()
    }

    fn read_x(&self, index: usize) -> Result<u64, Stop> {
        match Self::x_register(index) {
            None => Ok(0),
            Some(r) => self.vcpu.get_reg(r).map_err(runtime("Reading a register")),
        }
    }

    fn mmio(&self, machine: &mut Interpreter, esr: u64, address: u64) -> Result<(), Stop> {
        let access =
            Transfer::decode(esr, address, machine.links.len()).ok_or(Stop::Device(address))?;
        let write = if access.write {
            Some(access.store(self.read_x(access.register)?))
        } else {
            None
        };
        let value = machine.device(GuestPhysicalAddress::from_raw(address), access.bytes, write)?;
        if !access.write
            && let Some(r) = Self::x_register(access.register)
        {
            self.vcpu
                .set_reg(r, access.load(value))
                .map_err(runtime("Writing a device load"))?;
        }
        self.advance()
    }

    fn exception(&self, machine: &mut Interpreter, exit: VcpuExitException) -> Result<Next, Stop> {
        let esr = exit.syndrome;
        let address = exit.physical_address;
        let kind = trap(esr);
        match kind {
            Trap::InstructionAbort | Trap::DataAbort => {
                // Retry the original instruction on first touch, including
                // page-table walks and faults without a valid access size.
                if !machine.bytes.hvf_fault(address)? {
                    if kind == Trap::InstructionAbort {
                        return Err(Stop::Physical(address));
                    }
                    self.mmio(machine, esr, address)?;
                }
            }
            Trap::Hypercall => {
                let function = self
                    .vcpu
                    .get_reg(Reg::X0)
                    .map_err(runtime("Reading the PSCI function"))?;
                match psci(function) {
                    Psci::PowerOff => return Ok(Next::PowerOff),
                    Psci::Reset => return Err(Stop::Reset),
                    Psci::Reply(value) => self
                        .vcpu
                        .set_reg(Reg::X0, value)
                        .map_err(runtime("Returning a PSCI result"))?,
                }
            }
            Trap::WaitForInterrupt => {
                self.advance()?;
                return Ok(Next::Poll(idle_wait(self.timer_control()?, self.lines)));
            }
            Trap::WaitForEvent => self.advance()?,
            Trap::DebugLockWrite(_) | Trap::Unknown => {
                let pc = self
                    .vcpu
                    .get_reg(Reg::PC)
                    .map_err(runtime("Reading the exception PC"))?;
                if let Trap::DebugLockWrite(source) = kind {
                    let pstate = self
                        .vcpu
                        .get_reg(Reg::CPSR)
                        .map_err(runtime("Reading PSTATE"))?;
                    if let Some(next) = debug_lock_resume_pc(pc, pstate, self.read_x(source)?) {
                        self.vcpu
                            .set_reg(Reg::PC, next)
                            .map_err(runtime("Advancing PC"))?;
                        return Ok(Next::Run);
                    }
                }
                return Err(Stop::Hvf(io::Error::other(format!(
                    "Unexpected exception at PC {pc:#x}, ESR {esr:#x}, IPA {address:#x}"
                ))));
            }
        }
        Ok(Next::Run)
    }
}

impl Interpreter {
    pub(in crate::machine) fn boot_hvf(
        &mut self,
        console: Console,
        diagnostics: &mut Diagnostics,
        mut cpu: Cpu,
    ) -> Result<u8, Stop> {
        self.clock = Some(Instant::now());
        let relay = console.network_input();
        let links = self
            .links
            .iter()
            .map(|link| link.interest().and_then(|(fd, _)| fd.try_clone().ok()))
            .collect::<Vec<_>>();
        self.console = Some(console);
        diagnostics.ready();
        let wake = Wake::default();
        let vm = cpu.vm.clone();
        let handles = [cpu.vcpu.get_handle()];
        let active = &wake;
        let input = active.input(relay.as_ref(), &links);
        std::thread::scope(|scope| {
            let (resume, waiting) = sync_channel(1);
            let helper = std::thread::Builder::new()
                .spawn_scoped(scope, move || {
                    active.watch(input, waiting, || {
                        vm.vcpus_exit(&handles)
                            .map_err(runtime("Interrupting the running vCPU"))
                    })
                })
                .map_err(Stop::Hvf)?;
            let result = self.run_hvf(&mut cpu, diagnostics, &wake, &resume, &helper);
            drop(resume);
            match helper.join() {
                Ok(Ok(())) => result,
                Ok(Err(error)) => Err(error),
                Err(_) => Err(Stop::Hvf(io::Error::other("vCPU wake thread failed"))),
            }
        })
    }

    fn run_hvf(
        &mut self,
        cpu: &mut Cpu,
        diagnostics: &mut Diagnostics,
        wake: &Wake,
        resume: &SyncSender<()>,
        helper: &std::thread::ScopedJoinHandle<'_, Result<(), Stop>>,
    ) -> Result<u8, Stop> {
        let mut serviced = Instant::now();
        loop {
            if helper.is_finished() {
                return Err(Stop::Hvf(io::Error::other("vCPU wake thread stopped")));
            }
            let next = cpu.run(self, wake)?;
            let timeout = match next {
                Next::Run
                    if serviced.elapsed() < IO_INTERVAL
                        && !self
                            .links
                            .iter()
                            .any(crate::machine::net::Link::needs_service) =>
                {
                    None
                }
                Next::Run => Some(Duration::ZERO),
                Next::Poll(wait) => Some(wait),
                Next::PowerOff => {
                    return self
                        .console
                        .as_ref()
                        .and_then(|c| c.status)
                        .ok_or(Stop::PowerOff);
                }
            };
            if let Some(timeout) = timeout {
                let timeout = self.playback_timeout(timeout);
                let console = self.console.as_mut().expect("attached at boot");
                diagnostics.before_poll(console);
                if !timeout.is_zero() {
                    console.wait_for_io(
                        RAM,
                        &mut self.bytes,
                        timeout,
                        diagnostics.poll_control(),
                        self.shares.as_ref().and_then(|dev| dev.wake_fd()),
                        &self.links,
                        None,
                    )?;
                }
                if let Some(dev) = &mut self.shares
                    && dev.take_change()?
                {
                    self.gic.set_line(shares::IRQ, true);
                }
                console.poll(RAM, &mut self.bytes)?;
                if self.links.is_empty() {
                    wake.rearm(resume, || console.network_can_receive(RAM, &mut self.bytes))?;
                }
                diagnostics.after_poll(console, !timeout.is_zero());
                self.gic.set_line(console::IRQ, console.irq());
                if !self.links.is_empty() {
                    self.poll_links()?;
                    let relay = self
                        .console
                        .as_ref()
                        .expect("attached at boot")
                        .network_can_receive(RAM, &mut self.bytes)?;
                    wake.update(relay, &self.links);
                    wake.rearm(resume, || Ok(true))?;
                }
                self.poll_playback()?;
                diagnostics.service_control();
                serviced = Instant::now();
            }
            cpu.interrupts(self.gic.level_lines())?;
        }
    }
}
