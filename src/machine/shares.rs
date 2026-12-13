//! One virtio-fs export for explicit shares and redirected regular input.
//! Linux mounts the entries and owns namespace, permission and VFS state.
mod fuse;
mod wire;

use super::Stop;
use super::ram::Ram;
use super::virtio::{Action, Memory, QueueError, Transport};
use crate::host::mount::Mount;
use std::fs::File;
use std::rc::Rc;

pub(super) struct RegularInput {
    file: Rc<File>,
    readable: bool,
    position: u64,
    write_only_pending: bool,
}

impl RegularInput {
    pub(super) fn new(file: Rc<File>, readable: bool, position: u64) -> Self {
        Self {
            file,
            readable,
            position,
            write_only_pending: !readable,
        }
    }

    pub(super) fn settings(&self) -> [u8; 9] {
        let mut bytes = [0; 9];
        bytes[0] = u8::from(self.readable);
        bytes[1..].copy_from_slice(&self.position.to_le_bytes());
        bytes
    }
}

pub(super) const IRQ: u32 = 51;
const QUEUE_SIZE: u16 = 128;
const MAX_IO: usize = 128 * 1024;

pub(super) struct Device {
    // Queue 0 handles high-priority requests, queue 1 ordinary requests.
    bus: Transport<2>,
    export: fuse::Export,
}

impl Device {
    pub(super) fn new(roots: Vec<Rc<Mount>>, input: Option<RegularInput>) -> Self {
        Self {
            bus: Transport::default(),
            export: fuse::Export::new(roots, input),
        }
    }

    pub(super) fn irq(&self) -> bool {
        self.bus.irq
    }

    pub(super) fn access(
        &mut self,
        addr: u64,
        bytes: usize,
        write: Option<u32>,
        base: u64,
        data: &mut Ram,
    ) -> Result<u32, Stop> {
        match (addr & 0xfff, write) {
            (off @ 0x100..=0x127, None) if matches!(bytes, 1 | 2 | 4) => {
                // virtio_fs_config: 36-byte mount tag and one request queue.
                let mut config = [0u8; 40];
                config[..6].copy_from_slice(b"shares");
                config[36] = 1;
                let mut word = [0; 4];
                let offset = (off - 0x100) as usize;
                word[..bytes].copy_from_slice(
                    config
                        .get(offset..offset + bytes)
                        .ok_or(Stop::Device(addr))?,
                );
                return Ok(u32::from_le_bytes(word));
            }
            (0xac, Some(_)) => return Ok(0),
            (0xb0 | 0xb4, None) => return Ok(u32::MAX), // No DAX window
            (0x70, Some(0)) => self.export.reset(),
            _ => {}
        }
        match self
            .bus
            .access(addr, bytes, write, 26, [0, 1], QUEUE_SIZE)?
        {
            Action::Value(value) => Ok(value),
            Action::Notify(queue) => {
                let mut mem = Memory { base, data };
                for _ in 0..QUEUE_SIZE {
                    let Some(item) = self.bus.pending(&mem, queue)? else {
                        break;
                    };
                    let written = self.request(&mut mem, queue, item.head)?;
                    self.bus.finish(&mut mem, queue, item, written)?;
                }
                Ok(0)
            }
        }
    }

    fn request(&mut self, mem: &mut Memory<'_>, queue: usize, head: u16) -> Result<u32, Stop> {
        let chain = self.bus.queues[queue].chain(mem, head)?;
        let mut input = Vec::new();
        let mut capacity = 0;
        let mut output = false;
        for (range, writable) in &chain {
            if *writable {
                output = true;
                capacity += range.len();
            } else if output {
                return Err(Stop::Queue(QueueError::DescriptorDirection));
            } else {
                if range.len() > MAX_IO + 4096 - input.len() {
                    return Err(Stop::Queue(QueueError::TransferSize));
                }
                input.extend_from_slice(&mem.data.read(range.clone()));
            }
        }
        let response = self.export.request(&input, capacity);
        let mut bytes = response.as_slice();
        for (range, _) in chain.into_iter().filter(|(_, writable)| *writable) {
            if bytes.is_empty() {
                break;
            }
            let count = range.len().min(bytes.len());
            mem.data.write(range.start, &bytes[..count])?;
            bytes = &bytes[count..];
        }
        Ok(response.len() as u32)
    }
}
