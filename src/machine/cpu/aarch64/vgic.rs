//! GICv2 hardware virtualization extensions. Linux programs the list
//! registers and owns the virtual distributor. The vCPU only sees GICV.
use super::Stop;

const LRS: usize = 8;
const PENDING: u32 = 1 << 28;
const ACTIVE: u32 = 1 << 29;
const HW: u32 = 1 << 31;
const EOI: u32 = 1 << 19;

#[derive(Default)]
pub(super) struct VirtualInterface {
    hcr: u32,
    vmcr: u32,
    apr: u32,
    lr: [u32; LRS],
}

impl VirtualInterface {
    fn empty(&self) -> u32 {
        self.lr.iter().enumerate().fold(0, |set, (i, lr)| {
            set | (u32::from(lr & (ACTIVE | PENDING) == 0) << i)
        })
    }

    fn eoi(&self) -> u32 {
        self.lr.iter().enumerate().fold(0, |set, (i, lr)| {
            set | (u32::from(lr & (HW | EOI | ACTIVE | PENDING) == EOI) << i)
        })
    }

    fn status(&self) -> u32 {
        if self.hcr & 1 == 0 {
            return 0;
        }
        let empty = self.empty().count_ones() as usize;
        let mut status = u32::from(self.eoi() != 0);
        if empty + 1 >= LRS {
            status |= self.hcr & 2;
        }
        if self.hcr >> 27 != 0 {
            status |= self.hcr & 4;
        }
        if !self.lr.iter().any(|lr| lr & PENDING != 0) {
            status |= self.hcr & 8;
        }
        status
            | (self.hcr & if self.vmcr & 1 != 0 { 16 } else { 32 })
            | (self.hcr & if self.vmcr & 2 != 0 { 64 } else { 128 })
    }

    pub(super) fn maintenance(&self) -> bool {
        self.status() != 0
    }

    pub(super) fn access(
        &mut self,
        pa: u64,
        count: usize,
        write: Option<u32>,
        distributor: &mut super::super::interrupt::Distributor,
    ) -> Result<u32, Stop> {
        if count != 4 || pa & 3 != 0 {
            return Err(Stop::Device(pa));
        }
        let offset = (pa & 0xffff) as usize;
        if pa < 0x0803_0000 {
            let register = match offset {
                0 => &mut self.hcr,
                4 => return Ok((4 << 29) | (4 << 26) | (LRS as u32 - 1)),
                8 => &mut self.vmcr,
                0x10 => return Ok(self.status()),
                0x20 => return Ok(self.eoi()),
                0x30 => return Ok(self.empty()),
                0x24 | 0x34 => return Ok(0),
                0xf0 => &mut self.apr,
                0x100.. if offset < 0x100 + 4 * LRS => &mut self.lr[(offset - 0x100) / 4],
                _ => return Err(Stop::Device(pa)),
            };
            if let Some(value) = write {
                *register = value;
            }
            return Ok(*register);
        }
        match offset {
            0 | 4 | 8 | 0x1c => {
                let (shift, mask) = match offset {
                    0 => (0, 0x21f),
                    4 => (24, 0xf8),
                    8 => (21, 7),
                    _ => (18, 7),
                };
                if let Some(value) = write {
                    self.vmcr = (self.vmcr & !(mask << shift)) | ((value & mask) << shift);
                }
                Ok((self.vmcr >> shift) & mask)
            }
            0xc | 0x18 if write.is_none() => {
                let Some(i) = self.candidate() else {
                    return Ok(1023);
                };
                let lr = self.lr[i];
                if offset == 0xc {
                    self.lr[i] = (lr & !PENDING) | ACTIVE;
                    self.apr |= 1 << ((lr >> 23) & 31);
                }
                Ok(lr & if lr & 1023 < 16 { 8191 } else { 1023 })
            }
            0x10 | 0x1000 => {
                if let Some(value) = write {
                    if offset == 0x10 {
                        self.apr &= self.apr.wrapping_sub(1);
                    }
                    if offset == 0x1000 || self.vmcr & 512 == 0 {
                        if let Some(lr) = self
                            .lr
                            .iter_mut()
                            .find(|lr| **lr & (ACTIVE | 1023) == ACTIVE | (value & 1023))
                        {
                            *lr &= !ACTIVE;
                            if *lr & HW != 0 {
                                distributor.deactivate((*lr >> 10) & 1023);
                            }
                        } else {
                            self.hcr = self.hcr.wrapping_add(1 << 27);
                        }
                    }
                }
                Ok(0)
            }
            0x14 => Ok((self.apr.trailing_zeros() * 8).min(255)),
            0xd0 => {
                if let Some(value) = write {
                    self.apr = value;
                }
                Ok(self.apr)
            }
            0xd4..=0xdc => Ok(0),
            0xfc => Ok(0x0202043b),
            // Reserved GICV registers read as zero and ignore writes.
            _ => Ok(0),
        }
    }

    fn candidate(&self) -> Option<usize> {
        if self.hcr & 1 == 0 || self.vmcr & 3 == 0 {
            return None;
        }
        let threshold = (self.vmcr >> 27).min(self.apr.trailing_zeros());
        self.lr
            .iter()
            .enumerate()
            .filter(|(_, lr)| {
                let group = (*lr >> 30) & 1;
                *lr & (PENDING | ACTIVE) == PENDING
                    && self.vmcr & (1 << group) != 0
                    && (*lr >> 23) & 31 < threshold
            })
            .min_by_key(|(_, lr)| (*lr >> 23) & 31)
            .map(|(i, _)| i)
    }

    pub(super) fn pending(&self) -> bool {
        self.candidate().is_some()
    }
}
