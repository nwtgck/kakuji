//! The Apple Silicon execution backend. Keep the architectural decisions here
//! independent of macOS, so the normal Linux tests cover the VM exit contract.
#[cfg(host_hvf)]
#[path = "hvf/host.rs"]
mod host;
#[cfg(host_hvf)]
pub(in crate::machine) use host::{Cpu, create};
#[cfg(test)]
#[path = "hvf/test.rs"]
mod test;

use std::time::Duration;

#[derive(Debug, PartialEq, Eq)]
enum Trap {
    WaitForInterrupt,
    WaitForEvent,
    Hypercall,
    InstructionAbort,
    DataAbort,
    Unknown,
}

fn trap(syndrome: u64) -> Trap {
    match syndrome >> 26 & 0x3f {
        0x01 if syndrome & 1 == 0 => Trap::WaitForInterrupt,
        0x01 => Trap::WaitForEvent,
        0x16 => Trap::Hypercall,
        0x20 => Trap::InstructionAbort,
        0x24 => Trap::DataAbort,
        _ => Trap::Unknown,
    }
}

// PSCI 0.2, one CPU, no migration. HVF returns from an HVC with PC
// already past the instruction, unlike WFI and faulting device accesses.
#[derive(Debug, PartialEq, Eq)]
enum Psci {
    Reply(u64),
    PowerOff,
    Reset,
}

fn psci(function: u64) -> Psci {
    match function {
        0x8400_0000 | 0x8400_0006 => Psci::Reply(2),
        0x8400_0008 => Psci::PowerOff,
        0x8400_0009 => Psci::Reset,
        _ => Psci::Reply(u64::MAX), // PSCI_NOT_SUPPORTED
    }
}

struct Transfer {
    register: usize,
    bytes: usize,
    write: bool,
    signed: bool,
    wide: bool,
}

impl Transfer {
    // Called only after a sparse RAM fault has been ruled out. The device
    // bus accepts naturally aligned, single-register accesses up to 32 bits.
    fn decode(esr: u64, address: u64) -> Option<Self> {
        const ISV: u64 = 1 << 24;
        const INVALID: u64 = (1 << 10) | (1 << 8) | (1 << 7); // FnV, CM, S1PTW
        let bytes = 1usize << (esr >> 22 & 3);
        if esr & (ISV | INVALID) != ISV
            || bytes > 4
            || !address.is_multiple_of(bytes as u64)
            || !matches!(address, 0x0900_0000..=0x0900_0fff | 0x0a00_0000..=0x0a00_4fff)
        {
            return None;
        }
        Some(Self {
            register: (esr >> 16 & 31) as usize,
            bytes,
            write: esr & (1 << 6) != 0,
            signed: esr & (1 << 21) != 0,
            wide: esr & (1 << 15) != 0,
        })
    }

    fn store(&self, value: u64) -> u32 {
        (value & (u64::MAX >> (64 - 8 * self.bytes))) as u32
    }

    fn load(&self, value: u32) -> u64 {
        let shift = 64 - 8 * self.bytes;
        let bits = u64::from(value) << shift;
        let extended = if self.signed {
            ((bits as i64) >> shift) as u64
        } else {
            bits >> shift
        };
        if self.wide {
            extended
        } else {
            extended & 0xffff_ffff
        }
    }
}

// HVF may exit on WFI rather than blocking until the next interrupt.
// CNTV_CTL_EL0 provides ENABLE, IMASK and ISTATUS. Never assume a host
// counter frequency or compare a guest counter with a host timestamp.
fn idle_wait(control: u64, lines: u32) -> Duration {
    if lines != 0 || control & 7 == 5 {
        Duration::ZERO
    } else if control & 3 == 1 {
        Duration::from_millis(1)
    } else {
        Duration::from_millis(100)
    }
}
