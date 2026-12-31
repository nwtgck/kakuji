//! virtio-balloon with a fixed target of zero. Linux isolates unused pages,
//! submits them to the reporting queue and can reuse them on completion.
//! The guest's advertised memory size never changes.
use super::Stop;
use super::interrupt::SpiInterruptId;
use super::ram::Ram;
use super::virtio::{Action, Memory, QueueError, Transport};

pub(super) const IRQ: SpiInterruptId = SpiInterruptId::new(50);
const REPORTING: u32 = 1 << 5;
const MAX_QUEUE: u16 = 32;
// virtio-mmio numbers the negotiated queues consecutively. Inflate and
// deflate precede reporting. Statistics and free-page hints are absent.
const REPORT_QUEUE: usize = 2;

#[derive(Default)]
pub(super) struct Balloon {
    bus: Transport<3>,
}

impl Balloon {
    pub fn irq(&self) -> bool {
        self.bus.irq
    }

    pub fn access(
        &mut self,
        addr: u64,
        size: usize,
        write: Option<u32>,
        base: u64,
        data: &mut Ram,
    ) -> Result<u32, Stop> {
        match (addr & 0xfff, size, write) {
            (0x100 | 0x104, 4, None) | (0x104, 4, Some(0)) => return Ok(0),
            _ => {}
        }
        match self
            .bus
            .access(addr, size, write, 5, [REPORTING, 1], MAX_QUEUE)?
        {
            Action::Value(value) => return Ok(value),
            Action::Notify(REPORT_QUEUE) if self.bus.requested[0] & REPORTING != 0 => {}
            Action::Notify(_) => return Err(Stop::Queue(QueueError::RequestLayout)),
        }
        let mut mem = Memory { base, data };
        for _ in 0..MAX_QUEUE {
            let Some(item) = self.bus.pending(&mem, REPORT_QUEUE)? else {
                break;
            };
            let chain = self.bus.queues[REPORT_QUEUE].chain(&mem, item.head)?;
            // Validate the entire report before relinquishing any page.
            if chain.iter().any(|(_, writable)| !writable) {
                return Err(Stop::Queue(QueueError::DescriptorDirection));
            }
            for (range, _) in chain {
                mem.data.release(range)?;
            }
            self.bus.finish(&mut mem, REPORT_QUEUE, item, 0)?;
        }
        Ok(0)
    }
}

#[cfg(test)]
#[path = "test/balloon.rs"]
mod test;
