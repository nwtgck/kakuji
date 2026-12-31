//! One CPU interface, 64 interrupt IDs and the two EL1 architected timers.
use super::Stop;
use std::num::NonZeroU32;

// Shared peripheral interrupts have GIC INTIDs 32..64 on this board. The
// software distributor and the KVM and HVF level masks use bits 0..32.
const FIRST_SPI_ID: u32 = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SpiInterruptId(u32);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SpiIndex(u32);

impl SpiInterruptId {
    pub(super) const fn new(id: u32) -> Self {
        assert!(id >= FIRST_SPI_ID && id < FIRST_SPI_ID + u32::BITS);
        Self(id)
    }

    #[cfg(all(unix, not(kakuji_probe)))]
    pub(super) const fn first_of(id: u32, slots: usize) -> Self {
        let first = Self::new(id);
        assert!(slots > 0 && slots <= (FIRST_SPI_ID + u32::BITS - id) as usize);
        first
    }

    pub(crate) fn as_raw(self) -> u32 {
        let Self(id) = self;
        id
    }

    #[cfg(all(unix, not(kakuji_probe)))]
    pub(super) fn offset(self, slot: usize) -> Self {
        // first_of checks the board layout. The device slice bounds the slot.
        Self(self.as_raw() + slot as u32)
    }

    fn index(self) -> SpiIndex {
        SpiIndex(self.as_raw() - FIRST_SPI_ID)
    }
}

impl SpiIndex {
    pub(crate) fn first_set(bits: u32) -> Option<Self> {
        NonZeroU32::new(bits).map(|bits| Self(bits.trailing_zeros()))
    }

    pub(crate) fn interrupt_id(self) -> SpiInterruptId {
        let Self(index) = self;
        SpiInterruptId(FIRST_SPI_ID + index)
    }

    pub(crate) fn mask(self) -> u32 {
        let Self(index) = self;
        1 << index
    }
}

#[derive(Default)]
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
pub(super) struct Timer {
    pub ctrl: u64,
    pub compare: u64,
    pub offset: u64,
}

impl Timer {
    pub fn deadline(&self) -> u64 {
        self.compare.wrapping_add(self.offset)
    }

    pub fn status(&self, now: u64) -> u64 {
        self.ctrl & 3
            | (u64::from(self.ctrl & 1 != 0 && now.wrapping_sub(self.offset) >= self.compare) << 2)
    }
}

#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
pub(super) struct Distributor {
    regs: [u32; 1024],
    cpu: [u32; 64],
    active: Option<u32>,
    lines: u32,
    pub timers: [Timer; 2],
}

impl Distributor {
    pub fn new() -> Self {
        let mut g = Self {
            regs: [0; 1024],
            cpu: [0; 64],
            active: None,
            lines: 0,
            timers: Default::default(),
        };
        g.regs[1] = 1;
        g.regs[2] = 0x0200043b;
        g.regs[0x100 / 4] = 0xffff;
        g.regs[0x800 / 4..0x820 / 4].fill(0x01010101);
        g.cpu[0xfc / 4] = 0x0202043b;
        g
    }

    pub fn set_line(&mut self, id: SpiInterruptId, high: bool) {
        let bit = id.index().mask();
        if high {
            self.lines |= bit;
        } else {
            self.lines &= !bit;
        }
    }

    #[cfg(any(host_kvm, host_hvf))]
    pub fn level_lines(&self) -> u32 {
        self.lines
    }

    pub fn deactivate(&mut self, id: u32) {
        if id < 64 {
            self.regs[0x300 / 4 + (id / 32) as usize] &= !(1 << (id % 32));
        }
    }

    pub fn maintenance(&mut self, high: bool) {
        let bit = 1 << 25;
        self.regs[0x200 / 4] = (self.regs[0x200 / 4] & !bit) | if high { bit } else { 0 };
    }

    pub fn pending(&self, now: u64) -> Option<u32> {
        if self.active.is_some() || self.regs[0] & self.cpu[0] & 1 == 0 {
            return None;
        }
        let mask = self.regs[0x100 / 4] & !self.regs[0x300 / 4];
        let software = mask & self.regs[0x200 / 4] & (0xffff | 1 << 25);
        if software != 0 {
            return Some(software.trailing_zeros());
        }
        let external = self.lines & self.regs[0x104 / 4] & !self.regs[0x304 / 4];
        if let Some(spi) = SpiIndex::first_set(external) {
            let id = spi.interrupt_id().as_raw();
            let prio = (self.regs[0x400 / 4 + (id / 4) as usize] >> ((id % 4) * 8)) & 255;
            if prio < self.cpu[1] {
                return Some(id);
            }
        }
        for (n, id) in [30u32, 27].into_iter().enumerate() {
            let prio = (self.regs[0x400 / 4 + (id / 4) as usize] >> ((id % 4) * 8)) & 255;
            if mask & (1 << id) != 0 && self.timers[n].status(now) == 5 && prio < self.cpu[1] {
                return Some(id);
            }
        }
        None
    }

    pub fn access(
        &mut self,
        pa: u64,
        bytes: usize,
        write: Option<u32>,
        now: u64,
    ) -> Result<u32, Stop> {
        let offset = (pa & 0xffff) as usize;
        let index = offset / 4;
        // GICD_IPRIORITYR and GICD_ITARGETSR allow byte lane accesses.
        if pa < 0x0801_0000 && matches!(offset,0x400..=0x43f|0x800..=0x83f) && bytes == 1 {
            let shift = (offset & 3) * 8;
            let reg = &mut self.regs[index];
            if let Some(v) = write
                && !(0x800..0x820).contains(&offset)
            {
                *reg = (*reg & !(0xff << shift)) | ((v & 0xff) << shift);
            }
            return Ok(*reg >> shift & 255);
        }
        if offset & 3 != 0 || bytes != 4 {
            return Err(Stop::Device(pa));
        }
        if pa < 0x0801_0000 && index < 1024 {
            if let Some(v) = write {
                match offset {
                    0xf00 => {
                        let route = (v >> 24) & 3;
                        if route == 2 || (route == 0 && v & (1 << 16) != 0) {
                            self.regs[0x200 / 4] |= 1 << (v & 15);
                        }
                    }
                    0x100 | 0x104 | 0x300 | 0x304 => self.regs[index] |= v,
                    0x180 | 0x184 => self.regs[index - 0x80 / 4] &= !v,
                    0x280 | 0x284 | 0x380 | 0x384 => self.regs[index - 0x80 / 4] &= !v,
                    0x800..=0x81f => {}
                    _ => self.regs[index] = v,
                }
            }
            return Ok(self.regs[match offset {
                0x180 | 0x184 | 0x280 | 0x284 | 0x380 | 0x384 => index - 0x80 / 4,
                _ => index,
            }]);
        }
        if pa < 0x0801_0000 {
            return Err(Stop::Device(pa));
        }
        match (offset, write) {
            (0x0c, None) => {
                let id = self.pending(now);
                if let Some(id) = id {
                    if id < 16 {
                        self.regs[0x200 / 4] &= !(1 << id);
                    }
                    self.regs[0x300 / 4 + (id / 32) as usize] |= 1 << (id % 32);
                    self.active = Some(id);
                }
                Ok(id.unwrap_or(1023))
            }
            (0x10 | 0x1000, Some(id)) => {
                // In split mode EOIR drops priority. The interrupt stays
                // active until DIR or a hardware-backed virtual EOI.
                if offset == 0x1000 || self.cpu[0] & 512 == 0 {
                    self.deactivate(id & 1023);
                }
                if offset == 0x10 && self.active == Some(id & 1023) {
                    self.active = None;
                }
                Ok(0)
            }
            _ if index < 64 => {
                if let Some(v) = write {
                    self.cpu[index] = v;
                }
                Ok(self.cpu[index])
            }
            _ => Err(Stop::Device(pa)),
        }
    }
}

#[test]
fn spi_line_bits_round_trip_to_gic_interrupt_ids() {
    assert_eq!(SpiIndex::first_set(0), None);
    for (id, mask) in [(32, 1), (48, 1 << 16), (63, 1 << 31)] {
        let interrupt = SpiInterruptId::new(id);
        let mut gic = Distributor::new();
        gic.set_line(interrupt, true);
        assert_eq!(gic.lines, mask);
        let spi = SpiIndex::first_set(gic.lines).unwrap();
        assert_eq!(spi.interrupt_id(), interrupt);
        assert_eq!(spi.mask(), mask);
        gic.set_line(interrupt, false);
        assert_eq!(gic.lines, 0);
    }
}
