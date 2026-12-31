use super::decode::*;
#[path = "cpu/aarch64/address.rs"]
mod address;
use address::GuestPhysicalAddress;
pub(super) use address::{GuestVirtualAddress, Stage1Address};
#[path = "cpu/aarch64/hypervisor.rs"]
mod hypervisor;
#[path = "cpu/aarch64/vgic.rs"]
mod vgic;
use super::{Access, Registers, Stage2Fault, Stop};
#[cfg(kakuji_probe)]
#[path = "trace.rs"]
mod trace;
#[cfg(kakuji_probe)]
use std::io::Write;

#[cfg(not(kakuji_probe))]
#[path = "batch.rs"]
mod batch;
#[cfg(all(any(host_hvf, test), not(kakuji_probe)))]
#[path = "hvf.rs"]
pub(super) mod hvf;
#[cfg(host_kvm)]
#[path = "kvm.rs"]
mod kvm;
#[cfg(not(kakuji_probe))]
#[path = "observation.rs"]
mod observation;
#[cfg(not(kakuji_probe))]
pub(super) use observation::Diagnostics;
#[cfg(kernel_translation)]
#[path = "cache.rs"]
mod cache;
#[cfg(not(kakuji_probe))]
#[path = "cpu/aarch64/compact.rs"]
mod compact;
#[cfg(kernel_translation)]
#[path = "translated.rs"]
mod translated;
#[cfg(not(kakuji_probe))]
use batch::{LINE_MASK, LINE_WORDS, USER_END, word_index};
include!("cpu/aarch64/execution.rs");

const PAGE_MASK: u64 = 4095;
// Data Fault Status Code for an alignment fault, distinct from a PC trap.
const ALIGNMENT_FAULT: u8 = 0x21;
pub(super) const RAM: u64 = 0x4000_0000;
pub(super) const ENTRY: u64 = RAM + 0x20_0000;
#[cfg(kakuji_probe)]
const LINK: u64 = 0xffff_8000_8000_0000;
const CLOCK: u64 = 10_000_000;
#[cfg(not(kakuji_probe))]
const TICKS_PER_SECOND: u64 = CLOCK * 16;

#[cfg(not(kakuji_probe))]
fn idle_timeout(ticks: u64) -> std::time::Duration {
    // Limit a single poll even when the guest has disarmed both timers.
    let ticks = ticks.min(TICKS_PER_SECOND / 4);
    std::time::Duration::from_nanos((ticks * 1_000_000_000).div_ceil(TICKS_PER_SECOND))
}

#[cfg(not(kakuji_probe))]
fn elapsed_counter(elapsed: std::time::Duration) -> u64 {
    elapsed.as_secs() * CLOCK + u64::from(elapsed.subsec_nanos()) / (1_000_000_000 / CLOCK)
}

// Keep the existing boot layout for boards with at least 128 MiB.
// Smaller boards need room for the archive below the end of RAM.
pub(super) const fn initrd_offset(memory: u64) -> u64 {
    if memory < 128 << 20 {
        32 << 20
    } else {
        96 << 20
    }
}

const SCTLR_WXN: u64 = 1 << 19;
const TCR_HA: u64 = 1 << 39;
const PTE_USER: u64 = 1 << 6;
const PTE_RDONLY: u64 = 1 << 7;
const PTE_AF: u64 = 1 << 10;
const PTE_PXN: u64 = 1 << 53;
const PTE_UXN: u64 = 1 << 54;
const TABLE_PXN: u64 = 1 << 59;
const TABLE_UXN: u64 = 1 << 60;
const TABLE_NO_USER_DATA: u64 = 1 << 61;
const TABLE_RDONLY: u64 = 1 << 62;

struct Translation<Address> {
    output: Address,
    mark_accessed: Option<DescriptorUpdate>,
}

struct DescriptorUpdate {
    address: GuestPhysicalAddress,
    value: u64,
}

#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct Sys {
    sctlr: u64,
    tcr: u64,
    ttbr: [u64; 2],
    sp_el0: u64,
    sp_el1: u64,
    user: bool,
    elr: u64,
    spsr: u64,
    vbar: u64,
    tpidr: u64,
    tpidrro: u64,
    cpacr: u64,
    mair: u64,
    mdscr: u64,
    pmuserenr: u64,
    oslar: u64,
    osdlr: u64,
    cntkctl: u64,
    daif: u64,
    far: u64,
    esr: u64,
}

pub(super) struct Interpreter {
    regs: Registers,
    sys: Sys,
    hyp: Option<Box<hypervisor::Hyp>>,
    stage2: bool,
    ticks: u64,
    // Only booted guests have a host clock. The instruction probes advance
    // a deterministic counter by one for every sixteen retired instructions.
    #[cfg(not(kakuji_probe))]
    clock: Option<std::time::Instant>,
    #[cfg(not(kakuji_probe))]
    sampled_counter: u64,
    counts: [u64; 4],
    #[cfg(kernel_translation)]
    patches: std::collections::HashMap<u32, (u32, [u8; 32])>,
    bytes: super::ram::Ram,
    balloon: super::balloon::Balloon,
    reservation: Option<(u64, u64)>,
    gic: super::interrupt::Distributor,
    uart: [u32; 64],
    #[cfg(not(kakuji_probe))]
    console: Option<super::console::Console>,
    #[cfg(not(kakuji_probe))]
    boot_log: Vec<u8>,
    #[cfg(not(kakuji_probe))]
    wake_at: Option<u64>,
    #[cfg(not(kakuji_probe))]
    executing_frame: u64,
    #[cfg(all(unix, not(kakuji_probe)))]
    pub(super) shares: Option<Box<super::shares::Device>>,
    #[cfg(all(unix, not(kakuji_probe)))]
    pub(super) links: Box<[super::net::Link]>,
    #[cfg(all(unix, not(kakuji_probe)))]
    pub(super) sound: Option<Box<super::sound::Playback>>,
    #[cfg(all(unix, not(kakuji_probe)))]
    pub(super) pending: Option<(crate::image::Stream, Option<std::fs::File>)>,
    disk: Option<super::block::Block>,
    pub(super) writable_disk: Option<super::block::Block>,
    #[cfg(kernel_translation)]
    cache: cache::Cache,
}

impl Interpreter {
    #[cfg(any(kakuji_probe, test))]
    pub(super) fn new(image: &[u8], dtb: &[u8], initrd: &[u8]) -> Self {
        let mut bytes = super::ram::Ram::new(128 * 1024 * 1024);
        bytes
            .write((ENTRY - RAM) as usize, image)
            .expect("test image");
        Self::initialize(dtb, initrd, bytes).expect("test guest memory")
    }

    #[cfg(not(kakuji_probe))]
    pub(super) fn with_ram(
        image: &'static [u8],
        dtb: &[u8],
        initrd: &[u8],
        len: usize,
    ) -> Result<Self, Stop> {
        Self::with_memory(image, dtb, initrd, super::ram::Ram::new(len))
    }

    #[cfg(not(kakuji_probe))]
    pub(super) fn with_memory(
        image: &'static [u8],
        dtb: &[u8],
        initrd: &[u8],
        mut bytes: super::ram::Ram,
    ) -> Result<Self, Stop> {
        bytes.load_image((ENTRY - RAM) as usize, image)?;
        Self::initialize(dtb, initrd, bytes)
    }

    fn initialize(dtb: &[u8], initrd: &[u8], mut bytes: super::ram::Ram) -> Result<Self, Stop> {
        let len = bytes.len();
        assert!(dtb.len() < (ENTRY - RAM) as usize);
        bytes.write(0, dtb)?;
        bytes.write(initrd_offset(len as u64) as usize, initrd)?;
        let mut regs = Registers::new(ENTRY, 0);
        regs.x[0] = RAM;
        Ok(Self {
            regs,
            balloon: Default::default(),
            sys: Sys {
                daif: 0x3c0,
                ..Default::default()
            },
            hyp: None,
            stage2: false,
            ticks: 0,
            #[cfg(not(kakuji_probe))]
            clock: None,
            #[cfg(not(kakuji_probe))]
            sampled_counter: 0,
            counts: [0; 4],
            bytes,
            #[cfg(kernel_translation)]
            patches: Default::default(),
            reservation: None,
            gic: super::interrupt::Distributor::new(),
            uart: [0; 64],
            #[cfg(all(unix, not(kakuji_probe)))]
            shares: None,
            #[cfg(all(unix, not(kakuji_probe)))]
            links: Box::default(),
            #[cfg(all(unix, not(kakuji_probe)))]
            sound: None,
            #[cfg(all(unix, not(kakuji_probe)))]
            pending: None,
            disk: None,
            writable_disk: None,
            #[cfg(not(kakuji_probe))]
            console: None,
            #[cfg(not(kakuji_probe))]
            boot_log: Vec::new(),
            #[cfg(not(kakuji_probe))]
            wake_at: None,
            #[cfg(not(kakuji_probe))]
            executing_frame: batch::INVALID,
            #[cfg(kernel_translation)]
            cache: cache::Cache::new(),
        })
    }

    pub(super) fn attach(&mut self, disk: super::block::Block) {
        self.disk = Some(disk);
    }

    #[cfg(kakuji_probe)]
    pub(super) fn ram(&self) -> Vec<u8> {
        self.bytes.read(0..self.bytes.len()).into_owned()
    }

    fn table_word(&self, pa: GuestPhysicalAddress) -> Result<u64, Stop> {
        let base = pa.ram_offset();
        let Some(b) = self.bytes.window(base).and_then(|s| s.first_chunk()) else {
            return Err(Stop::Physical(pa.as_raw()));
        };
        Ok(u64::from_le_bytes(*b))
    }

    // The guest installs its own translation tables from the first instruction.
    // Keep translation hits in the dispatch loop without inlining the
    // page walk and any allocation needed to set a descriptor access bit.
    #[inline(always)]
    fn page(
        &mut self,
        va: GuestVirtualAddress,
        access: Access,
    ) -> Result<GuestPhysicalAddress, Stop> {
        #[cfg(kernel_translation)]
        {
            self.cached_page(va, access)
        }
        #[cfg(not(kernel_translation))]
        {
            self.walk(va, access)
        }
    }

    #[inline(never)]
    fn walk(
        &mut self,
        va: GuestVirtualAddress,
        access: Access,
    ) -> Result<GuestPhysicalAddress, Stop> {
        let mapping = self.translate_as(va, access, self.sys.user)?;
        if let Some(update) = mapping.mark_accessed {
            // Only this CPU can change guest RAM during a walk. A second
            // CPU would require an atomic descriptor update and retry.
            self.store_part(update.address, &update.value.to_le_bytes())?;
        }
        Ok(mapping.output)
    }

    // A diagnostic may inspect a mapping without recording a guest access.
    fn translate_as(
        &self,
        va: GuestVirtualAddress,
        access: Access,
        user: bool,
    ) -> Result<Translation<GuestPhysicalAddress>, Stop> {
        if self.stage2 {
            let Translation {
                output,
                mark_accessed,
            } = self.stage1::<true>(&self.sys, va, access, user)?;
            return Ok(Translation {
                output: self.translate_stage2(va, output, access, false)?,
                mark_accessed,
            });
        }
        let sys = match &self.hyp {
            Some(hyp) if hyp.active => &hyp.sys,
            _ => &self.sys,
        };
        let Translation {
            output,
            mark_accessed,
        } = self.stage1::<false>(sys, va, access, user)?;
        Ok(Translation {
            output: output.without_stage2(),
            mark_accessed,
        })
    }

    fn stage1<const STAGE2: bool>(
        &self,
        sys: &Sys,
        virtual_address: GuestVirtualAddress,
        access: Access,
        user: bool,
    ) -> Result<Translation<Stage1Address>, Stop> {
        let va = virtual_address.as_raw();
        if sys.sctlr & 1 == 0 {
            if user {
                return Err(Stop::Fault(va, access, 4));
            }
            return Ok(Translation {
                output: Stage1Address::from_raw(va),
                mark_accessed: None,
            });
        }
        let upper = (va >> 63) as usize;
        if user && upper != 0 {
            return Err(Stop::Fault(va, access, 4));
        }
        let tsz = (sys.tcr >> (16 * upper)) & 63;
        if !(16..=39).contains(&tsz) || (if upper == 1 { !va } else { va }) >> (64 - tsz) != 0 {
            return Err(Stop::Fault(va, access, 4));
        }
        let mut table = sys.ttbr[upper] & 0x0000_ffff_ffff_f000;
        let first = (tsz - 16) / 9;
        // FEAT_HPDS is absent. Keep restrictions inherited from every
        // intermediate table, including one replacing a block mapping.
        let mut hierarchy = 0;
        for level in first..4 {
            let shift = 39 - 9 * level;
            let index = (va >> shift)
                & if level == first {
                    (1u64 << (64 - tsz - shift)) - 1
                } else {
                    511
                };
            let descriptor = Stage1Address::from_raw(table + index * 8);
            let address = if STAGE2 {
                self.translate_stage2(virtual_address, descriptor, access, true)?
            } else {
                descriptor.without_stage2()
            };
            let pte = match self.table_word(address) {
                Ok(pte) => pte,
                // External abort reading an inner page table (e.g. MMIO).
                Err(Stop::Physical(_)) if STAGE2 => {
                    return Err(Stop::Fault(va, access, 20 + level as u8));
                }
                Err(error) => return Err(error),
            };
            if pte & 1 == 0 || level == 3 && pte & 2 == 0 {
                return Err(Stop::Fault(va, access, level as u8 + 4));
            }
            table = pte & 0x0000_ffff_ffff_f000;
            if level != 3 && pte & 2 != 0 {
                hierarchy |= pte;
                continue;
            }
            let clear = pte & PTE_AF == 0;
            if clear && (sys.tcr & TCR_HA == 0 || STAGE2) {
                return Err(Stop::Fault(va, access, level as u8 + 8));
            }
            // AP and APTable govern data access. EL0 can fetch execute-only
            // code even if neither descriptor permits an EL0 data read.
            let readable = !user || (pte & PTE_USER != 0 && hierarchy & TABLE_NO_USER_DATA == 0);
            let writable = readable && pte & PTE_RDONLY == 0 && hierarchy & TABLE_RDONLY == 0;
            let allowed = match access {
                Access::Read => readable,
                Access::Write => writable,
                Access::Execute if writable && sys.sctlr & SCTLR_WXN != 0 => false,
                Access::Execute if user => pte & PTE_UXN == 0 && hierarchy & TABLE_UXN == 0,
                Access::Execute => {
                    // An EL0-writable leaf implies PXN before table restrictions.
                    pte & PTE_PXN == 0
                        && hierarchy & TABLE_PXN == 0
                        && pte & (PTE_USER | PTE_RDONLY) != PTE_USER
                }
            };
            if !allowed {
                return Err(Stop::Fault(va, access, level as u8 + 12));
            }
            let offset = (1u64 << shift) - 1;
            // Linux still handles write protection, including copy-on-write.
            return Ok(Translation {
                output: Stage1Address::from_raw((table & !offset) | (va & offset)),
                mark_accessed: clear.then_some(DescriptorUpdate {
                    address,
                    value: pte | PTE_AF,
                }),
            });
        }
        Err(Stop::Fault(va, access, 4))
    }

    fn fetch(&mut self, pc: u64) -> Result<(u32, GuestPhysicalAddress), Stop> {
        if pc & 3 != 0 {
            return Err(Stop::MisalignedPc(pc));
        }
        let pc = GuestVirtualAddress::from_raw(pc);
        let pa = self.page(pc, Access::Execute)?;
        let offset = pa.ram_offset();
        let Some(word) = self.bytes.window(offset).and_then(|s| s.first_chunk()) else {
            return Err(self.bus_fault(pc, Access::Execute, Stop::Physical(pa.as_raw())));
        };
        Ok((u32::from_le_bytes(*word), pa))
    }

    // Observation must not touch MMIO, acknowledge interrupts or clear
    // reservations. Only inspect contiguous bytes within a single RAM page.
    fn inspect<const N: usize>(&self, va: u64, access: Access) -> Option<[u8; N]> {
        self.inspect_as(va, access, self.sys.user)
    }

    fn inspect_as<const N: usize>(&self, va: u64, access: Access, user: bool) -> Option<[u8; N]> {
        if (va & PAGE_MASK) as usize + N > 4096 {
            return None;
        }
        let pa = self
            .translate_as(GuestVirtualAddress::from_raw(va), access, user)
            .ok()?
            .output;
        self.bytes.window(pa.ram_offset())?.first_chunk().copied()
    }

    fn observed_instruction(&self) -> u32 {
        if self.regs.pc & 3 != 0 {
            return 0;
        }
        self.inspect(self.regs.pc, Access::Execute)
            .map_or(0, u32::from_le_bytes)
    }

    fn load_scalar(&mut self, address: u64, bytes: usize) -> Result<u64, Stop> {
        match bytes {
            1 => self.load_bytes::<1>(address).map(|b| u64::from(b[0])),
            2 => self
                .load_bytes(address)
                .map(|b| u64::from(u16::from_le_bytes(b))),
            4 => self
                .load_bytes(address)
                .map(|b| u64::from(u32::from_le_bytes(b))),
            8 => self.load_bytes(address).map(u64::from_le_bytes),
            _ => {
                let mut data = [0; 8];
                self.load(address, &mut data[..bytes])?;
                Ok(u64::from_le_bytes(data))
            }
        }
    }

    #[inline(always)]
    fn load_bytes<const N: usize>(&mut self, address: u64) -> Result<[u8; N], Stop> {
        if N <= 4096 - (address & PAGE_MASK) as usize {
            let pa = self.page(GuestVirtualAddress::from_raw(address), Access::Read)?;
            let pos = pa.ram_offset();
            if let Some(bytes) = self.bytes.window(pos).and_then(|v| v.first_chunk()) {
                return Ok(*bytes);
            }
        }
        let mut bytes = [0; N];
        self.load(address, &mut bytes)?;
        Ok(bytes)
    }

    // A vCPU can issue accesses to physical interfaces mapped by KVM
    // (notably GICV) that the device cannot service. Deliver a synchronous
    // external abort at the inner VA, without terminating the outer Linux.
    #[cold]
    fn bus_fault(&self, va: GuestVirtualAddress, access: Access, error: Stop) -> Stop {
        match error {
            Stop::Device(_) | Stop::Physical(_) if self.stage2 => {
                Stop::Fault(va.as_raw(), access, 0x10)
            }
            error => error,
        }
    }

    fn load(&mut self, address: u64, data: &mut [u8]) -> Result<(), Stop> {
        let count = data.len().min(4096 - (address & PAGE_MASK) as usize);
        let va = GuestVirtualAddress::from_raw(address);
        let pa = self.page(va, Access::Read)?;
        let pos = pa.ram_offset();
        if let Some(bytes) = self.bytes.window(pos).and_then(|v| v.get(..count)) {
            data[..count].copy_from_slice(bytes);
        } else if count <= 4 {
            let result = self
                .device(pa, count, None)
                .map_err(|error| self.bus_fault(va, Access::Read, error))?;
            data[..count].copy_from_slice(&result.to_le_bytes()[..count]);
        } else {
            return Err(self.bus_fault(va, Access::Read, Stop::Physical(pa.as_raw())));
        }
        if count < data.len() {
            self.load(address.wrapping_add(count as u64), &mut data[count..])?;
        }
        Ok(())
    }

    #[inline(always)]
    fn store(&mut self, address: u64, data: &[u8]) -> Result<(), Stop> {
        let va = GuestVirtualAddress::from_raw(address);
        let pa = self.page(va, Access::Write)?;
        let count = 4096 - (address & PAGE_MASK) as usize;
        if data.len() > count {
            return self.store_split(va, pa, data, count);
        }
        self.store_part(pa, data)
            .map_err(|error| self.bus_fault(va, Access::Write, error))
    }

    #[inline(never)]
    fn store_split(
        &mut self,
        va: GuestVirtualAddress,
        pa: GuestPhysicalAddress,
        data: &[u8],
        count: usize,
    ) -> Result<(), Stop> {
        // Check the next page before committing any bytes of this store.
        let next = va.as_raw().wrapping_add(count as u64);
        self.page(GuestVirtualAddress::from_raw(next), Access::Write)?;
        self.store_part(pa, &data[..count])
            .map_err(|error| self.bus_fault(va, Access::Write, error))?;
        self.store(next, &data[count..])
    }

    #[inline(always)]
    fn store_part(&mut self, pa: GuestPhysicalAddress, data: &[u8]) -> Result<(), Stop> {
        let pos = pa.ram_offset();
        if pos < self.bytes.len() && data.len() <= self.bytes.len() - pos {
            self.bytes.window_mut(pos)?[..data.len()].copy_from_slice(data);
            #[cfg(not(kakuji_probe))]
            if pa.frame().as_raw() == self.executing_frame {
                self.executing_frame = batch::INVALID;
            }
        } else if data.len() <= 4 {
            let mut v = [0; 4];
            v[..data.len()].copy_from_slice(data);
            self.device(pa, data.len(), Some(u32::from_le_bytes(v)))?;
        } else {
            return Err(Stop::Physical(pa.as_raw()));
        }
        self.reservation = None;
        Ok(())
    }

    #[cfg(all(unix, not(kakuji_probe)))]
    pub(super) fn attach_pending(&mut self) -> Result<(), super::MachineError> {
        if let Some((stream, notice)) = self.pending.take() {
            let root = stream.finish().map_err(super::MachineError::Image)?;
            let disk = super::Disk::new(root).map_err(super::MachineError::Disk)?;
            self.attach(super::block::Block::from_image(disk));
            super::validated(notice)?;
        }
        Ok(())
    }

    fn device(
        &mut self,
        pa: GuestPhysicalAddress,
        count: usize,
        write: Option<u32>,
    ) -> Result<u32, Stop> {
        let pa = pa.as_raw();
        // Device accesses can change both RAM and pending interrupts.
        #[cfg(not(kakuji_probe))]
        {
            self.executing_frame = batch::INVALID;
            // Boot may overlap archive extraction. No virtio device can
            // exchange data with the host before all layers are validated.
            #[cfg(unix)]
            if self.pending.is_some() && super::virtio_address(pa, self.links.len()) {
                self.attach_pending()
                    .map_err(|e| Stop::Loading(Box::new(e)))?;
            }
        }
        match pa {
            #[cfg(not(kakuji_probe))]
            0x0a00_1000..=0x0a00_1fff => {
                let console = self.console.as_mut().ok_or(Stop::Device(pa))?;
                let result = console.access(pa, count, write, RAM, &mut self.bytes);
                self.gic.set_line(super::console::IRQ, console.irq());
                result
            }
            0x0a00_3000..=0x0a00_3fff => {
                #[cfg(all(unix, not(kakuji_probe)))]
                if let Some(shares) = &mut self.shares {
                    let result = shares.access(pa, count, write, RAM, &mut self.bytes);
                    self.gic.set_line(super::shares::IRQ, shares.irq());
                    return result;
                }
                Ok(super::virtio::empty_slot(pa))
            }
            #[cfg(all(unix, not(kakuji_probe)))]
            super::LINK_MMIO..=0x0a00_ffff => {
                let index = ((pa - super::LINK_MMIO) / 0x1000) as usize;
                let link = self.links.get_mut(index).ok_or(Stop::Device(pa))?;
                let value = link.access(pa, count, write)?;
                self.gic
                    .set_line(super::net::FIRST_IRQ.offset(index), link.irq());
                Ok(value)
            }
            0x0a00_5000..=0x0a00_5fff => {
                #[cfg(all(unix, not(kakuji_probe)))]
                if let Some(sound) = &mut self.sound {
                    let result = sound.access(pa, count, write, RAM, &mut self.bytes);
                    self.gic.set_line(super::sound::IRQ, sound.irq());
                    return result;
                }
                Ok(super::virtio::empty_slot(pa))
            }
            0x0a00_4000..=0x0a00_4fff => {
                let Some(disk) = &mut self.writable_disk else {
                    return Ok(super::virtio::empty_slot(pa));
                };
                let result = disk.access(pa, count, write, RAM, &mut self.bytes);
                self.gic.set_line(super::block::SCRATCH_IRQ, disk.irq());
                result
            }
            0x0a00_2000..=0x0a00_2fff => {
                let result = self.balloon.access(pa, count, write, RAM, &mut self.bytes);
                self.gic.set_line(super::balloon::IRQ, self.balloon.irq());
                result
            }
            0x0a00_0000..=0x0a00_0fff => {
                let Some(disk) = self.disk.as_mut() else {
                    return Err(Stop::Device(pa));
                };
                let result = disk.access(pa, count, write, RAM, &mut self.bytes);
                self.gic.set_line(super::block::IRQ, disk.irq());
                result
            }
            0x08000000..=0x0801ffff => self.gic.access(pa, count, write, self.counter()),
            0x0802_0000..=0x0803_1fff if self.hyp.is_some() => {
                let hyp = self.hyp.as_deref_mut().expect("EL2 device");
                let value = hyp.gic.access(pa, count, write, &mut self.gic)?;
                self.gic.maintenance(hyp.gic.maintenance());
                Ok(value)
            }
            0x9000000..=0x9000fff => {
                let index = ((pa & 4095) >> 2) as usize;
                if let Some(value) = write {
                    if index == 0 {
                        #[cfg(not(kakuji_probe))]
                        {
                            // Kernel diagnostics must never enter the application's output.
                            self.boot_log.push(value as u8);
                            if self.boot_log.len() > 8192 {
                                self.boot_log.drain(..4096);
                            }
                        }
                        #[cfg(kakuji_probe)]
                        std::io::stdout()
                            .write_all(&[value as u8])
                            .map_err(Stop::Serial)?;
                    } else if index < 64 {
                        self.uart[index] = value;
                    }
                }
                Ok(match index {
                    6 => 0x90,
                    1016..=1023 => [0x11, 0x10, 0x14, 0, 0x0d, 0xf0, 0x05, 0xb1][index - 1016],
                    0..64 => self.uart[index],
                    _ => 0,
                })
            }
            _ => Err(Stop::Device(pa)),
        }
    }

    #[inline(always)]
    fn atomic(&mut self, atomic: Atomic, pc: u64) -> Result<(), Stop> {
        let address = self.value(atomic.base, Width::Double);
        let bytes = u64::from(atomic.bytes) * if atomic.second.is_some() { 2 } else { 1 };
        let load = matches!(atomic.mode, AtomicMode::Read | AtomicMode::LoadExclusive);
        if address & (bytes - 1) != 0 {
            let access = if load { Access::Read } else { Access::Write };
            return Err(Stop::Fault(address, access, ALIGNMENT_FAULT));
        }
        if let AtomicMode::StoreExclusive(status) = atomic.mode
            && self.reservation.take() != Some((address, bytes))
        {
            self.set(status, Width::Word, 1);
            return Ok(());
        }
        self.transfer(
            Transfer {
                address: Address::Offset(atomic.base, Operand::Immediate(0)),
                first: DataReg::General(atomic.first),
                second: atomic.second.map(DataReg::General),
                bytes: atomic.bytes,
                load,
                sign: None,
            },
            pc,
        )?;
        match atomic.mode {
            AtomicMode::LoadExclusive => self.reservation = Some((address, bytes)),
            AtomicMode::StoreExclusive(s) => self.set(s, Width::Word, 0),
            AtomicMode::Read | AtomicMode::Write => {}
        }
        Ok(())
    }

    fn counter(&self) -> u64 {
        #[cfg(not(kakuji_probe))]
        if let Some(start) = self.clock {
            return elapsed_counter(start.elapsed());
        }
        self.ticks / 16
    }

    // Sample IRQs once per bounded batch, not each time a branch ends a
    // block. Guest reads of the counter and WFI always use current time.
    fn irq_counter(&self) -> u64 {
        #[cfg(not(kakuji_probe))]
        if self.clock.is_some() {
            return self.sampled_counter;
        }
        self.ticks / 16
    }

    fn system(&mut self, r: Reg, reg: SystemReg, read: bool) {
        if read {
            let value = match reg {
                SystemReg::Tls => self.regs.tpidr_el0,
                SystemReg::ReadOnlyTls => self.sys.tpidrro,
                SystemReg::Flags => self.regs.nzcv as u64,
                SystemReg::FpControl => self.regs.fpcr as u64,
                SystemReg::FpStatus => self.regs.fpsr as u64,
                SystemReg::BlockZeroId => 4,
                // CTR_EL0.IDC and DIC. Instruction fetches observe writes
                // through any alias without explicit guest cache maintenance.
                SystemReg::CacheType => 0xb444_c004,
                SystemReg::CounterFrequency => CLOCK,
                SystemReg::VirtualCounter => self.counter().wrapping_sub(self.gic.timers[1].offset),
            };
            self.set(r, Width::Double, value);
        } else {
            let v = self.value(r, Width::Double);
            match reg {
                SystemReg::Tls => self.regs.tpidr_el0 = v,
                SystemReg::Flags => self.regs.nzcv = v as u32 & (N | Z | C | V),
                SystemReg::FpControl => self.regs.fpcr = v as u32,
                SystemReg::FpStatus => self.regs.fpsr = v as u32,
                _ => unreachable!("read-only register"),
            }
        }
    }

    fn privileged(&mut self, word: u32, pc: u64) -> Result<u64, Stop> {
        // Return to the interrupt and translation checks after system state changes.
        #[cfg(not(kakuji_probe))]
        {
            self.executing_frame = batch::INVALID;
        }
        let next = pc.wrapping_add(4);
        let r = match word & 31 {
            31 => Reg::Zero,
            i => Reg::X(i as u8),
        };
        let v = self.value(r, Width::Double);
        match word {
            _ if word & !0x1fffe0 == 0xd4000002 && self.hyp.is_some() => {
                return Ok(self.el2_entry(next, Some(0x5a000000 | u64::from(word >> 5 & 65535))));
            }
            0xd4000002 | 0xd4000003
                if matches!(
                    (word, &self.hyp),
                    (0xd4000002, None) | (0xd4000003, Some(_))
                ) && !self.stage2 =>
            {
                // PSCI v0.2, as advertised by the virtual board.
                self.regs.x[0] = match self.regs.x[0] {
                    0x84000000 => 2,
                    0x84000006 => 2,
                    0x84000008 => return Err(Stop::PowerOff),
                    0x84000009 => return Err(Stop::Reset),
                    _ => u64::MAX,
                };
            }
            0xd69f03e0 if self.hyp.as_ref().is_some_and(|h| h.active) => {
                return self.el2_return(word);
            }
            0xd69f03e0 => {
                match self.sys.spsr & 15 {
                    0 => {
                        self.sys.sp_el1 = self.regs.sp;
                        self.regs.sp = self.sys.sp_el0;
                        self.sys.user = true;
                    }
                    5 => {}
                    _ => return Err(Stop::Register(word)),
                }
                self.sys.daif = self.sys.spsr & 0x3c0;
                self.regs.nzcv = self.sys.spsr as u32 & (N | Z | C | V);
                return Ok(self.sys.elr);
            }
            _ if word & 0xffff_f0ff == 0xd50340df => self.sys.daif |= ((word >> 2) & 0x3c0) as u64,
            _ if word & 0xffff_f0ff == 0xd50340ff => {
                self.sys.daif &= !(((word >> 2) & 0x3c0) as u64)
            }
            // Conservatively invalidate this entire CPU on every TLBI.
            _ if word & 0xffff_f000 == 0xd508_8000
                || word & 0xffff_f000 == 0xd50c_8000
                    && self.hyp.as_ref().is_some_and(|h| h.active) =>
            {
                #[cfg(kernel_translation)]
                self.cache.clear_pages();
            }
            _ if word & !31 == 0xd508_7800 && self.hyp.as_ref().is_some_and(|h| h.active) => {
                self.at_s1e1r(v);
            }
            _ if word & 0xffff_f000 == 0xd508_7000
                || word & 0xffff_ffe0 == 0xd50b_7a20
                || word & 0xffff_ffe0 == 0xd50b_7e20 => {}
            _ if word & 0xffd0_0000 == 0xd510_0000 => {
                let read = word & (1 << 21) != 0;
                let key = word & 0x001f_ffe0;
                if self.hyp.is_some() && self.hyp_register(key, read, r, v) {
                    return Ok(next);
                }
                #[cfg(kernel_translation)]
                if !read && matches!(key, 0x181000 | 0x182000 | 0x182020 | 0x182040) {
                    self.cache.clear_pages();
                }
                if matches!(
                    key,
                    0x1be200 | 0x1be220 | 0x1be240 | 0x1be300 | 0x1be320 | 0x1be340
                ) {
                    let now = self.counter();
                    let timer = &mut self.gic.timers[((key >> 8) & 1) as usize];
                    let control = key & 0xff == 0x20;
                    let relative = key & 0xff == 0;
                    if read {
                        let result = if control {
                            timer.status(now)
                        } else if relative {
                            timer.deadline().wrapping_sub(now) & 0xffff_ffff
                        } else {
                            timer.compare
                        };
                        self.set(r, Width::Double, result);
                    } else if control {
                        timer.ctrl = v & 3
                    } else if relative {
                        timer.compare = now
                            .wrapping_sub(timer.offset)
                            .wrapping_add_signed(v as i32 as i64);
                    } else {
                        timer.compare = v;
                    }
                    return Ok(next);
                }
                let reg = match key {
                    0x181000 => &mut self.sys.sctlr,
                    0x181040 => &mut self.sys.cpacr,
                    0x182000 => &mut self.sys.ttbr[0],
                    0x182020 => &mut self.sys.ttbr[1],
                    0x182040 => &mut self.sys.tcr,
                    0x184000 => &mut self.sys.spsr,
                    0x184020 => &mut self.sys.elr,
                    0x184100 => &mut self.sys.sp_el0,
                    0x185200 => &mut self.sys.esr,
                    0x186000 => &mut self.sys.far,
                    0x18a200 => &mut self.sys.mair,
                    0x18c000 => &mut self.sys.vbar,
                    0x18d080 => &mut self.sys.tpidr,
                    0x18e100 => &mut self.sys.cntkctl,
                    0x1b4220 => &mut self.sys.daif,
                    0x1bd060 => &mut self.sys.tpidrro,
                    0x100240 => &mut self.sys.mdscr,
                    0x1b9e00 => &mut self.sys.pmuserenr,
                    0x101380 => &mut self.sys.osdlr,
                    0x101080 => &mut self.sys.oslar,
                    _ if read => {
                        let value = match key {
                            0x180000 => 0x411f_d070, // Cortex-A57
                            0x1800a0 => 0x80000000,
                            0x180400 => 0x11,
                            0x180500 => 0x1030_5106,
                            0x180600 => 0x2100, // ID_AA64ISAR0_EL1: SHA-1, SHA-256, SHA-512
                            0x180700 => 5,
                            0x180720 => 1, // ID_AA64MMFR1_EL1.HAFDBS: access flags only
                            // ID_AA64MMFR2_EL1.BBM. Each hit supplies one checked
                            // 4 KiB translation, even if Linux split or merged
                            // the original block before its final TLBI.
                            0x180740 => 3 << 52,
                            0x180020..=0x1807e0 => 0, // Absent ID features.
                            0x184240 => 4,
                            0x190020 => 0x0a20_0023,
                            0x1900e0 => 0,
                            0x1be020 => self.counter(),
                            _ => return Err(Stop::Register(word)),
                        };
                        self.set(r, Width::Double, value);
                        return Ok(next);
                    }
                    _ => return Err(Stop::Register(word)),
                };
                if read {
                    let value = *reg;
                    self.set(r, Width::Double, value);
                } else {
                    *reg = v;
                }
            }
            _ => return Err(Stop::Illegal(word)),
        }
        Ok(next)
    }

    fn exception(&mut self, return_pc: u64, syndrome: Option<u64>) {
        let mut vector = if self.sys.user { 0x400 } else { 0x200 };
        self.sys.spsr = self.regs.nzcv as u64 | self.sys.daif | if self.sys.user { 0 } else { 5 };
        if let Some(esr) = syndrome {
            self.sys.esr = esr;
        } else {
            vector += 0x80;
        }
        self.sys.elr = return_pc;
        if self.sys.user {
            self.sys.sp_el0 = self.regs.sp;
            self.regs.sp = self.sys.sp_el1;
            self.sys.user = false;
        }
        self.sys.daif = 0x3c0;
        self.regs.pc = self.sys.vbar.wrapping_add(vector);
        self.reservation = None;
    }

    fn execute<const TRACE: bool>(&mut self) -> Result<(), Stop> {
        if self.stage2 {
            self.nested_irq();
        } else if self.sys.daif & 0x80 == 0 && self.gic.pending(self.irq_counter()).is_some() {
            self.exception(self.regs.pc, None);
        }
        let result = self.instruction::<TRACE>();
        self.finish_instruction(result)
    }

    fn finish_instruction(&mut self, result: Result<(), Stop>) -> Result<(), Stop> {
        match result {
            Ok(()) => {}
            // Both single stepping and the decoded batch path can reject an
            // instruction at execution time (for example, an unsupported FPCR).
            Err(Stop::Stage2(fault)) => self.take_stage2_fault(&fault),
            // A vCPU program can issue arbitrary EL1 instructions. Unsupported
            // system registers are undefined in that VM, not CPU failures.
            Err(Stop::Register(_)) if self.stage2 => {
                self.exception(self.regs.pc, Some(1 << 25));
            }
            Err(Stop::Illegal(_)) if self.sys.user || self.stage2 => {
                self.exception(self.regs.pc, Some(1 << 25));
            }
            Err(Stop::Breakpoint(word)) if self.sys.user || self.stage2 => {
                let comment = u64::from((word >> 5) & 65535);
                self.exception(self.regs.pc, Some(0xf2000000 | comment));
            }
            Err(Stop::MisalignedPc(pc)) if self.stage2 || self.sys.user && self.sys.vbar != 0 => {
                // EC 0x22 selects Linux's PC alignment handler. No instruction
                // was fetched, so both FAR_EL1 and ELR_EL1 name the target.
                self.sys.far = pc;
                self.exception(pc, Some(0x22 << 26 | 1 << 25));
            }
            Err(Stop::Fault(va, access, status)) if self.hyp.as_ref().is_some_and(|h| h.active) => {
                let hyp = self.hyp.as_deref_mut().expect("EL2 enabled");
                if hyp.sys.vbar == 0 {
                    return Err(Stop::Fault(va, access, status));
                }
                hyp.sys.far = va;
                let class = if access == Access::Execute {
                    0x21
                } else {
                    0x25
                };
                let write = u64::from(access == Access::Write);
                self.regs.pc = self.el2_entry(
                    self.regs.pc,
                    Some(class << 26 | 1 << 25 | write << 6 | u64::from(status)),
                );
            }
            Err(Stop::Fault(va, access, status)) if self.stage2 || self.sys.vbar != 0 => {
                let class = if access == Access::Execute {
                    0x20
                } else {
                    0x24
                } + u64::from(!self.sys.user);
                let write = u64::from(access == Access::Write);
                self.sys.far = va;
                self.exception(
                    self.regs.pc,
                    Some(class << 26 | 1 << 25 | write << 6 | u64::from(status)),
                );
            }
            Err(e) => return Err(e),
        }
        self.ticks += 1;
        Ok(())
    }

    fn wait_for_interrupt(&mut self, now: u64) {
        let deadline = self
            .gic
            .timers
            .iter()
            .filter(|t| t.ctrl & 3 == 1 && t.deadline() > now)
            .map(|t| t.deadline().saturating_mul(16))
            .min();
        // An attached machine can wake on host I/O before the timer.
        #[cfg(not(kakuji_probe))]
        if self.console.is_some() {
            self.wake_at = Some(deadline.unwrap_or(u64::MAX));
            return;
        }
        // Standalone instruction tests have no external event source.
        if let Some(time) = deadline {
            self.ticks = time;
        }
    }

    fn instruction<const TRACE: bool>(&mut self) -> Result<(), Stop> {
        let pc = self.regs.pc;
        let (word, _pa) = self.fetch(pc)?;
        if self.stage2 {
            self.regs.pc = self.nested_instruction(word, pc)?;
            return Ok(());
        }
        if !self.sys.user && word == WFI {
            let now = self.counter();
            if self.gic.pending(now).is_none() {
                self.wait_for_interrupt(now);
            }
        }
        #[cfg(kernel_translation)]
        if !self.sys.user {
            self.regs.pc = self.compiled::<TRACE>(pc, word, _pa)?;
            return Ok(());
        }
        if TRACE {
            self.counts[if self.sys.user { 2 } else { 1 }] += 1;
        }
        #[cfg(kernel_translation)]
        let op = self.cache.user_op(word);
        #[cfg(not(kernel_translation))]
        let op = decode(word);
        self.regs.pc = match op {
            Op::Supervisor if self.sys.user => {
                self.exception(
                    pc.wrapping_add(4),
                    Some(0x56000000 | u64::from((word >> 5) & 65535)),
                );
                return Ok(());
            }
            Op::Illegal(_) if !self.sys.user => self.privileged(word, pc)?,
            _ => self.step(&op, pc)?,
        };
        Ok(())
    }

    #[cfg(kakuji_probe)]
    pub(super) fn run(&mut self, limit: u64) -> Stop {
        for _ in 0..limit {
            if let Err(stop) = self.execute::<false>() {
                return stop;
            }
        }
        Stop::Budget
    }
}

#[cfg(test)]
#[path = "test/mod.rs"]
mod test;

#[cfg(not(kakuji_probe))]
impl Interpreter {
    pub(super) fn boot(
        &mut self,
        console: super::console::Console,
        diagnostics: &mut Diagnostics,
    ) -> Result<u8, Stop> {
        self.clock = Some(std::time::Instant::now());
        self.console = Some(console);
        let mut code = batch::Code::new();
        diagnostics.ready();
        // Switch at I/O boundaries. The usual instruction loop is compiled
        // without diagnostic hooks until an observation is requested.
        loop {
            let result = if diagnostics.enabled() {
                self.run_mode::<true>(&mut code, diagnostics)
            } else {
                self.run_mode::<false>(&mut code, diagnostics)
            };
            match result {
                Ok(None) => continue,
                Ok(Some(status)) => return Ok(status),
                Err(stop) => return Err(stop),
            }
        }
    }

    fn run_mode<const OBSERVE: bool>(
        &mut self,
        code: &mut batch::Code,
        diagnostics: &mut Diagnostics,
    ) -> Result<Option<u8>, Stop> {
        loop {
            self.sampled_counter = self.counter();
            let mut remaining = 32768;
            while remaining > 0 {
                let user = self.sys.user;
                match self.advance(code, remaining) {
                    Ok(count) => {
                        remaining -= count;
                        if OBSERVE {
                            diagnostics.steps(self, user, count);
                        }
                        if !user && self.wake_at.is_some() {
                            break;
                        }
                    }
                    Err(Stop::PowerOff) => {
                        return self
                            .console
                            .as_ref()
                            .and_then(|c| c.status)
                            .ok_or(Stop::PowerOff)
                            .map(Some);
                    }
                    Err(e) => return Err(e),
                }
            }
            code.adjust_capacity(self.sampled_counter * 16);
            let deadline = self
                .wake_at
                .take()
                .map(|end| idle_timeout(end.saturating_sub(self.counter().saturating_mul(16))));
            #[cfg(unix)]
            let deadline = deadline.map(|timeout| self.playback_timeout(timeout));
            // The console cannot have any queues before its first MMIO.
            // Do not poll host input or wait for I/O while validation runs.
            #[cfg(unix)]
            if self.pending.is_some() {
                if deadline.is_none() {
                    continue;
                }
                self.attach_pending()
                    .map_err(|e| Stop::Loading(Box::new(e)))?;
            }
            let console = self.console.as_mut().expect("attached at boot");
            if OBSERVE {
                diagnostics.before_poll(console);
            }
            if let Some(timeout) = deadline {
                #[cfg(unix)]
                let changes = self.shares.as_ref().and_then(|shares| shares.wake_fd());
                console.wait_for_io(
                    RAM,
                    &mut self.bytes,
                    timeout,
                    #[cfg(unix)]
                    diagnostics.poll_control(),
                    #[cfg(unix)]
                    changes,
                    #[cfg(unix)]
                    &self.links,
                    #[cfg(unix)]
                    None,
                )?;
            }
            #[cfg(unix)]
            if let Some(shares) = &mut self.shares
                && shares.take_change()?
            {
                self.gic.set_line(super::shares::IRQ, true);
            }
            console.poll(RAM, &mut self.bytes)?;
            if OBSERVE {
                diagnostics.after_poll(console, deadline.is_some());
            }
            self.gic.set_line(super::console::IRQ, console.irq());
            #[cfg(unix)]
            self.poll_links()?;
            #[cfg(unix)]
            self.poll_playback()?;
            #[cfg(unix)]
            if diagnostics.service_control() && diagnostics.enabled() != OBSERVE {
                return Ok(None);
            }
        }
    }

    #[cfg(unix)]
    fn poll_links(&mut self) -> Result<(), Stop> {
        for (index, link) in self.links.iter_mut().enumerate() {
            link.poll(&mut super::virtio::Memory {
                base: RAM,
                data: &mut self.bytes,
            })?;
            self.gic
                .set_line(super::net::FIRST_IRQ.offset(index), link.irq());
        }
        Ok(())
    }

    #[cfg(unix)]
    fn playback_timeout(&self, limit: std::time::Duration) -> std::time::Duration {
        self.sound.as_ref().map_or(limit, |s| s.timeout(limit))
    }

    #[cfg(unix)]
    fn poll_playback(&mut self) -> Result<(), Stop> {
        if let Some(sound) = &mut self.sound
            && sound.poll(RAM, &mut self.bytes)?
        {
            self.gic.set_line(super::sound::IRQ, sound.irq());
        }
        Ok(())
    }

    pub(super) fn failure(&self, error: Stop) -> super::MachineError {
        let log = String::from_utf8_lossy(&self.boot_log);
        let tail = log.lines().rev().take(4).collect::<Vec<_>>();
        let status = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
        #[cfg(host_hvf)]
        if self.bytes.is_hvf() {
            return super::MachineError::Hvf(format!(
                "{error}. Guest console: {}",
                status.escape_default()
            ));
        }
        #[cfg(host_kvm)]
        if self.bytes.is_shared() {
            return super::MachineError::Kvm {
                reason: error.to_string(),
                status: status.escape_default().to_string(),
            };
        }
        super::MachineError::Stopped {
            pc: self.regs.pc,
            word: self.observed_instruction(),
            error: error.to_string(),
            status: status.escape_default().to_string(),
        }
    }
}
