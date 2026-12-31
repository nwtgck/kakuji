//! One split-queue virtio-net device per point-to-point Ethernet link.
//! The worker owns the MAC and the carrier. The peer supplies only Ethernet bytes.
mod link;

use super::Stop;
use super::interrupt::SpiInterruptId;
use super::virtio::{Action, Memory, QueueError, Transport};
pub(super) use link::{Link, devices};
use std::ops::Range;

pub(super) const FIRST_IRQ: SpiInterruptId = SpiInterruptId::first_of(54, super::LINK_SLOTS);

const RX: usize = 0;
const TX: usize = 1;
const DEVICE_NET: u32 = 1;
const LIMIT: u16 = 128;
const BATCH: usize = 32;
const F_STATUS: u32 = 1 << 16;
const FEATURES: [u32; 2] = [(1 << 3) | (1 << 5) | F_STATUS, 1]; // MTU, MAC, STATUS, VERSION_1
const MAX_MTU: u16 = 1500;
const HEADER: usize = 12; // virtio_net_hdr_v1, even without mergeable RX
const ETHERNET: usize = 14;
const MAX_FRAME: usize = ETHERNET + 4 + MAX_MTU as usize; // one VLAN tag, no FCS

#[derive(Clone, Copy, PartialEq, Eq)]
enum Carrier {
    Waiting,
    Up,
    Closed,
}

#[derive(Debug, PartialEq, Eq)]
enum Receive {
    Delivered,
    NoBuffer,
    Dropped,
}

/// The wire adapter either owns the whole frame or has not consumed a byte.
/// Partial stream writes and their offsets belong to that adapter.
enum Enqueue {
    Accepted,
    Full,
    Disconnected,
}

#[derive(Debug, PartialEq, Eq)]
enum Transmit {
    Idle,
    WaitWritable,
    Reschedule,
}

struct Ethernet {
    bus: Transport<2>,
    mac: [u8; 6],
    mtu: u16,
    carrier: Carrier,
    generation: u8,
    config_irq: bool,
    descriptors: Vec<(Range<usize>, bool)>,
    tx: [u8; HEADER + MAX_FRAME],
    tx_len: usize,
    tx_work: bool,
}

impl Ethernet {
    // A slot can serve at most one peer in its lifetime.
    fn new(mac: [u8; 6], mtu: u16) -> Self {
        Self {
            bus: Transport::default(),
            mac,
            mtu,
            carrier: Carrier::Waiting,
            generation: 0,
            config_irq: false,
            descriptors: Vec::with_capacity(usize::from(LIMIT)),
            tx: [0; HEADER + MAX_FRAME],
            tx_len: 0,
            tx_work: false,
        }
    }

    fn running(&self) -> bool {
        // ACKNOWLEDGE | DRIVER | DRIVER_OK | FEATURES_OK
        self.bus.status == 15
            && self.bus.requested[1] == 1
            && self.bus.requested[0] & !FEATURES[0] == 0
    }

    fn connect(&mut self) -> bool {
        if self.carrier != Carrier::Waiting {
            return false;
        }
        self.carrier = Carrier::Up;
        self.changed();
        true
    }

    fn disconnect(&mut self) {
        if std::mem::replace(&mut self.carrier, Carrier::Closed) == Carrier::Up {
            self.tx_len = 0;
            self.changed();
        }
    }

    fn changed(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        if self.running() && self.bus.requested[0] & F_STATUS != 0 {
            self.config_irq = true;
        }
    }

    fn irq(&self) -> bool {
        self.bus.irq || self.config_irq
    }

    fn config(&self) -> [u8; 12] {
        let mut data = [0; 12];
        data[..6].copy_from_slice(&self.mac);
        data[6] = u8::from(self.carrier == Carrier::Up);
        data[10..].copy_from_slice(&self.mtu.to_le_bytes());
        data
    }

    fn access(&mut self, addr: u64, bytes: usize, write: Option<u32>) -> Result<u32, Stop> {
        let off = (addr & 0xfff) as usize;
        if off >= 0x100 {
            if write.is_some() || !matches!(bytes, 1 | 2 | 4) || !off.is_multiple_of(bytes) {
                return Err(Stop::Device(addr));
            }
            let mut value = [0; 4];
            let config = self.config();
            let start = off - 0x100;
            let Some(part) = config.get(start..start + bytes) else {
                return Err(Stop::Device(addr));
            };
            value[..bytes].copy_from_slice(part);
            return Ok(u32::from_le_bytes(value));
        }
        match self
            .bus
            .access(addr, bytes, write, DEVICE_NET, FEATURES, LIMIT)?
        {
            Action::Value(value) => match (off, write) {
                (0x60, None) => Ok(value | (u32::from(self.config_irq) << 1)),
                (0xfc, None) => Ok(u32::from(self.generation)),
                (0x64, Some(mask)) => {
                    self.config_irq &= mask & 2 == 0;
                    Ok(value)
                }
                (0x70, Some(0)) => {
                    self.config_irq = false;
                    self.tx_len = 0;
                    self.tx_work = false;
                    Ok(value)
                }
                (0x44, Some(0)) if self.bus.selector == TX as u32 => {
                    self.tx_len = 0;
                    self.tx_work = false;
                    Ok(value)
                }
                _ => Ok(value),
            },
            Action::Notify(queue) => {
                // The caller polls RX credit and services TX after MMIO.
                self.tx_work |= queue == TX;
                Ok(0)
            }
        }
    }

    fn ready(&self, queue: usize) -> bool {
        self.running() && self.bus.queues[queue].ready
    }

    fn wants_receive(&self, mem: &Memory<'_>) -> Result<bool, Stop> {
        if self.carrier != Carrier::Up || !self.ready(RX) {
            return Ok(false);
        }
        Ok(self.bus.pending(mem, RX)?.is_some())
    }

    // Validate the whole chain once before writing any of the guest buffers.
    fn capacity(&mut self, mem: &Memory<'_>, queue: usize, head: u16) -> Result<usize, Stop> {
        self.bus.queues[queue].chain_into(mem, head, &mut self.descriptors)?;
        let mut size = 0usize;
        for (range, writable) in &self.descriptors {
            if *writable != (queue == RX) {
                return Err(Stop::Queue(QueueError::DescriptorDirection));
            }
            size = size.saturating_add(range.len());
        }
        Ok(size)
    }

    fn receive(&mut self, mem: &mut Memory<'_>, frame: &[u8]) -> Result<Receive, Stop> {
        if self.carrier != Carrier::Up || !(ETHERNET..=MAX_FRAME).contains(&frame.len()) {
            return Ok(Receive::Dropped);
        }
        if !self.ready(RX) {
            return Ok(Receive::NoBuffer);
        }
        let Some(item) = self.bus.pending(mem, RX)? else {
            return Ok(Receive::NoBuffer);
        };
        let written = HEADER + frame.len();
        if self.capacity(mem, RX, item.head)? < written {
            // An oversized peer frame cannot stop a VM with a small RX buffer.
            self.bus.finish(mem, RX, item, 0)?;
            return Ok(Receive::Dropped);
        }
        let mut zeros = HEADER;
        let mut rest = frame;
        for (range, _) in &self.descriptors {
            let h = range.len().min(zeros);
            if h != 0 {
                mem.data.write(range.start, &[0; HEADER][..h])?;
                zeros -= h;
            }
            let n = rest.len().min(range.len() - h);
            if n != 0 {
                mem.data.write(range.start + h, &rest[..n])?;
                rest = &rest[n..];
            }
            if rest.is_empty() {
                break;
            }
        }
        self.bus.finish(mem, RX, item, written as u32)?;
        Ok(Receive::Delivered)
    }

    fn transmit(
        &mut self,
        mem: &mut Memory<'_>,
        mut enqueue: impl FnMut(&[u8]) -> Enqueue,
    ) -> Result<Transmit, Stop> {
        if !self.tx_work || !self.ready(TX) {
            return Ok(Transmit::Idle);
        }
        for _ in 0..BATCH {
            if self.tx_len == 0 {
                let Some(item) = self.bus.pending(mem, TX)? else {
                    self.tx_work = false;
                    return Ok(Transmit::Idle);
                };
                let len = self.capacity(mem, TX, item.head)?;
                let send = self.carrier == Carrier::Up
                    && (HEADER + ETHERNET..=self.tx.len()).contains(&len);
                if send {
                    let mut offset = 0;
                    for (range, _) in &self.descriptors {
                        let end = offset + range.len();
                        mem.data
                            .dma_read_into(range.start, &mut self.tx[offset..end])?;
                        offset = end;
                    }
                }
                // TX used length is zero. A copied frame survives guest reuse.
                self.bus.finish(mem, TX, item, 0)?;
                if !send || self.tx[0] != 0 || self.tx[1] != 0 {
                    // Drop malformed frames and requests for unsupported offloads.
                    // Non-mergeable Linux drivers need not clear num_buffers.
                    continue;
                }
                self.tx_len = len;
            }
            match enqueue(&self.tx[HEADER..self.tx_len]) {
                Enqueue::Accepted => self.tx_len = 0,
                Enqueue::Full => return Ok(Transmit::WaitWritable),
                Enqueue::Disconnected => {
                    self.disconnect();
                    return Ok(Transmit::Reschedule);
                }
            }
        }
        Ok(Transmit::Reschedule)
    }
}

#[cfg(test)]
#[path = "test/net.rs"]
mod test;
