//! Link the regular Kakuji virtual devices to a hardware CPU. Only one side
//! of the link can process an MMIO transaction at a time. Polling for I/O
//! remains independent while the guest is running or sleeping in WFI.
use super::{Diagnostics, GuestPhysicalAddress, Interpreter, RAM, Stop};
use crate::host::process::kvm::{Bus, MMIO_SIZE, READ, RESET, SHUTDOWN, WRITE};
use crate::machine::console::Console;
use rustix::event::{PollFd, PollFlags};
use std::io::{self, Read as _, Write as _};
use std::time::{Duration, Instant};

impl Interpreter {
    pub(in crate::machine) fn boot_kvm(
        &mut self,
        console: Console,
        diagnostics: &mut Diagnostics,
        mut bus: Bus,
    ) -> Result<u8, Stop> {
        self.clock = Some(Instant::now());
        self.console = Some(console);
        diagnostics.ready();
        let mut levels = 0;
        bus.mmio
            .write_all(&[b'S', self.links.len() as u8])
            .map_err(Stop::Kvm)?;
        loop {
            let timeout = self.playback_timeout(Duration::from_millis(250));
            let console = self.console.as_mut().expect("attached at boot");
            let have_mmio = console.wait_for_io(
                RAM,
                &mut self.bytes,
                timeout,
                diagnostics.poll_control(),
                self.shares.as_ref().and_then(|shares| shares.wake_fd()),
                &self.links,
                Some(PollFd::new(&bus.mmio, PollFlags::IN)),
            )?;
            if let Some(shares) = &mut self.shares
                && shares.take_change()?
            {
                self.gic.set_line(crate::machine::shares::IRQ, true);
            }
            diagnostics.before_poll(console);
            console.poll(RAM, &mut self.bytes)?;
            diagnostics.after_poll(console, false);
            self.gic
                .set_line(crate::machine::console::IRQ, console.irq());
            diagnostics.service_control();
            let mut value = 0;
            if have_mmio {
                let mut msg = [0; MMIO_SIZE];
                bus.mmio.read_exact(&mut msg).map_err(Stop::Kvm)?;
                let address = u64::from_le_bytes(msg[8..16].try_into().expect("address"));
                let count = usize::from(msg[1]);
                let write = match msg[0] {
                    READ => None,
                    WRITE => Some(u32::from_le_bytes(msg[4..8].try_into().expect("word"))),
                    SHUTDOWN => return console.status.ok_or(Stop::PowerOff),
                    RESET => return Err(Stop::Reset),
                    _ => return Err(Stop::Kvm(io::ErrorKind::InvalidData.into())),
                };
                // The interrupt controller and architected timers belong to
                // KVM. Only PL011 and assigned virtio transports are routed.
                if (!(0x0900_0000..=0x0900_0fff).contains(&address)
                    && !crate::machine::virtio_address(address, self.links.len()))
                    || !matches!(count, 1 | 2 | 4)
                {
                    return Err(Stop::Device(address));
                }
                value = self.device(GuestPhysicalAddress::from_raw(address), count, write)?;
            }
            self.poll_links()?;
            self.poll_playback()?;
            let current = self.gic.level_lines();
            if current != levels {
                bus.irq
                    .write_all(&current.to_le_bytes())
                    .map_err(Stop::Kvm)?;
                let mut ack = [0];
                bus.irq.read_exact(&mut ack).map_err(Stop::Kvm)?;
                if ack != *b"I" {
                    return Err(Stop::Kvm(io::ErrorKind::InvalidData.into()));
                }
                levels = current;
            }
            if have_mmio {
                bus.mmio
                    .write_all(&value.to_le_bytes())
                    .map_err(Stop::Kvm)?;
            }
        }
    }
}
