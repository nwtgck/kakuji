//! Virtio MMIO v2 with split virtqueues. DMA is limited to this guest's RAM.
use super::Stop;
use super::ram::Ram;
use std::ops::Range;
#[cfg(host_kvm)]
use std::sync::atomic::{Ordering, fence};
pub(super) const NEXT: u16 = 1;
pub(super) const WRITE: u16 = 2;

// An empty virtio-mmio slot still reports the transport with device ID 0.
pub(super) fn empty_slot(addr: u64) -> u32 {
    match addr & 0xfff {
        0 => 0x7472_6976,
        4 => 2,
        _ => 0,
    }
}

#[derive(Debug)]
pub(super) enum QueueError {
    UnsupportedFlags,
    InvalidChain,
    DescriptorDirection,
    RequestLayout,
    TransferSize,
    NotReady,
    Overrun,
}

#[derive(Default)]
pub(super) struct Queue {
    pub size: u16,
    pub ready: bool,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    pub seen: u16,
}

pub(super) struct Transport<const N: usize> {
    pub status: u32,
    pub selector: u32,
    pub feature_selector: u32,
    pub driver_selector: u32,
    pub requested: [u32; 2],
    pub irq: bool,
    pub queues: [Queue; N],
}

pub(super) struct Memory<'a> {
    pub base: u64,
    pub data: &'a mut Ram,
}

impl Memory<'_> {
    fn range(&self, addr: u64, size: usize) -> Result<Range<usize>, Stop> {
        let Some(pos) = addr
            .checked_sub(self.base)
            .and_then(|delta| usize::try_from(delta).ok())
        else {
            return Err(Stop::Physical(addr));
        };
        if pos > self.data.len() || size > self.data.len() - pos {
            return Err(Stop::Physical(addr));
        }
        Ok(pos..pos + size)
    }
    fn read<const N: usize>(&self, addr: u64) -> Result<[u8; N], Stop> {
        self.data.dma_array(self.range(addr, N)?)
    }
}

fn add(addr: u64, offset: u64) -> Result<u64, Stop> {
    addr.checked_add(offset).ok_or(Stop::Physical(addr))
}

impl Queue {
    pub fn chain(&self, mem: &Memory<'_>, head: u16) -> Result<Vec<(Range<usize>, bool)>, Stop> {
        let mut chain = Vec::new();
        self.chain_into(mem, head, &mut chain)?;
        Ok(chain)
    }

    // Keep the same validation for devices that reuse descriptor storage.
    pub fn chain_into(
        &self,
        mem: &Memory<'_>,
        mut head: u16,
        chain: &mut Vec<(Range<usize>, bool)>,
    ) -> Result<(), Stop> {
        chain.clear();
        let mut seen = 0u128;
        while head < self.size && seen & (1 << head) == 0 {
            seen |= 1 << head;
            let desc = add(self.desc, 16 * u64::from(head))?;
            let raw = mem.read::<16>(desc)?;
            let addr = u64::from_le_bytes(raw[..8].try_into().expect("address"));
            let len = u32::from_le_bytes(raw[8..12].try_into().expect("length"));
            let flags = u16::from_le_bytes([raw[12], raw[13]]);
            if flags & !(NEXT | WRITE) != 0 {
                return Err(Stop::Queue(QueueError::UnsupportedFlags));
            }
            chain.push((mem.range(addr, len as usize)?, flags & WRITE != 0));
            if flags & NEXT == 0 {
                return Ok(());
            }
            head = u16::from_le_bytes([raw[14], raw[15]]);
        }
        Err(Stop::Queue(QueueError::InvalidChain))
    }
}

pub(super) struct Pending {
    pub head: u16,
    elem: usize,
    idx: usize,
    flags: Range<usize>,
}
pub(super) enum Action {
    Value(u32),
    Notify(usize),
}

impl<const N: usize> Default for Transport<N> {
    fn default() -> Self {
        Self {
            status: 0,
            selector: 0,
            feature_selector: 0,
            driver_selector: 0,
            requested: [0; 2],
            irq: false,
            queues: std::array::from_fn(|_| Queue::default()),
        }
    }
}
impl<const N: usize> Transport<N> {
    pub fn pending(&self, mem: &Memory<'_>, queue: usize) -> Result<Option<Pending>, Stop> {
        let q = &self.queues[queue];
        if !q.ready || q.size == 0 || self.status & 4 == 0 {
            return Err(Stop::Queue(QueueError::NotReady));
        }
        let count = u16::from_le_bytes(mem.read(add(q.avail, 2)?)?).wrapping_sub(q.seen);
        if count > q.size {
            return Err(Stop::Queue(QueueError::Overrun));
        }
        if count == 0 {
            return Ok(None);
        }
        // Only KVM can run the driver concurrently with DMA. The driver
        // publishes the descriptor chain before advancing avail.idx.
        #[cfg(host_kvm)]
        if mem.data.is_shared() {
            fence(Ordering::Acquire);
        }
        let slot = u64::from(q.seen % q.size);
        let head = u16::from_le_bytes(mem.read(add(q.avail, 4 + slot * 2)?)?);
        Ok(Some(Pending {
            head,
            elem: mem.range(add(q.used, 4 + slot * 8)?, 8)?.start,
            idx: mem.range(add(q.used, 2)?, 2)?.start,
            flags: mem.range(q.avail, 2)?,
        }))
    }
    pub fn finish(
        &mut self,
        mem: &mut Memory<'_>,
        queue: usize,
        item: Pending,
        written: u32,
    ) -> Result<(), Stop> {
        let q = &mut self.queues[queue];
        let mut bytes = [0u8; 8];
        bytes[..4].copy_from_slice(&u32::from(item.head).to_le_bytes());
        bytes[4..].copy_from_slice(&written.to_le_bytes());
        mem.data.write(item.elem, &bytes)?;
        q.seen = q.seen.wrapping_add(1);
        // Publish the payload and ring entry before the completion index.
        #[cfg(host_kvm)]
        if mem.data.is_shared() {
            fence(Ordering::Release);
        }
        mem.data.write(item.idx, &q.seen.to_le_bytes())?;
        // Linux re-enables notifications and then rechecks used.idx.
        // Order our store before sampling avail.flags, or both sides can
        // miss the other's update and leave a completed request asleep.
        #[cfg(host_kvm)]
        if mem.data.is_shared() {
            fence(Ordering::SeqCst);
        }
        self.irq |= u16::from_le_bytes(mem.data.dma_array(item.flags)?) & 1 == 0;
        Ok(())
    }
    pub fn access(
        &mut self,
        addr: u64,
        bytes: usize,
        write: Option<u32>,
        device: u32,
        features: [u32; 2],
        limit: u16,
    ) -> Result<Action, Stop> {
        let off = addr & 0xfff;
        let b = self;
        let queue = b.queues.get_mut(b.selector as usize);
        if bytes != 4 || off & 3 != 0 {
            return Err(Stop::Device(addr));
        }
        if let Some(v) = write {
            match off {
                0x14 => b.feature_selector = v,
                0x24 => b.driver_selector = v,
                0x20 if b.driver_selector < 2 => b.requested[b.driver_selector as usize] = v,
                0x30 => b.selector = v,
                0x38 if v.is_power_of_two() && v <= u32::from(limit) => {
                    queue.filter(|q| !q.ready).ok_or(Stop::Device(addr))?.size = v as u16
                }
                0x44 if v <= 1 => queue.ok_or(Stop::Device(addr))?.ready = v == 1,
                0x50 if (v as usize) < N => return Ok(Action::Notify(v as usize)),
                0x64 => b.irq &= v & 1 == 0,
                0x70 if v == 0 => *b = Transport::default(),
                0x70 => {
                    b.status = v;
                    if b.requested[1] != 1 || b.requested[0] & !features[0] != 0 {
                        b.status &= !8;
                    }
                }
                0x80 | 0x84 | 0x90 | 0x94 | 0xa0 | 0xa4 => {
                    let q = queue.filter(|q| !q.ready).ok_or(Stop::Device(addr))?;
                    let target = match off >> 4 {
                        8 => &mut q.desc,
                        9 => &mut q.avail,
                        _ => &mut q.used,
                    };
                    let shift = (off & 4) * 8;
                    *target = (*target & !(0xffff_ffff << shift)) | (u64::from(v) << shift);
                }
                _ => return Err(Stop::Device(addr)),
            }
            return Ok(Action::Value(0));
        }
        Ok(Action::Value(match off {
            8 => device,
            12 => 0,
            0x10 => features
                .get(b.feature_selector as usize)
                .copied()
                .unwrap_or(0),
            0x34 if queue.is_some() => u32::from(limit),
            0x44 => u32::from(queue.is_some_and(|q| q.ready)),
            0x60 => u32::from(b.irq),
            0x70 => b.status,
            _ => empty_slot(addr),
        }))
    }
}

#[cfg(test)]
#[path = "test/virtio.rs"]
mod test;
