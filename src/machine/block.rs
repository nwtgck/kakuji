//! Read-only virtio-mmio v2 block device with one split virtqueue.
//! Only guest physical RAM can back descriptors and buffers.
use super::Stop;
use super::ram::Ram;
use super::virtio::*;
#[cfg(kakuji_probe)]
use std::fs::File;
#[cfg(kakuji_probe)]
use std::os::unix::fs::FileExt as _;

pub(super) const BASE: u64 = 0x0a00_0000;
pub(super) const IRQ: u32 = 48;
const MAX_QUEUE: u16 = 128;

const SECTOR: u64 = 512;
// Linux limits one request by the advertised segment size and count.
const MAX_SEGMENT: usize = 64 * 1024;
const MAX_SEGMENTS: usize = 16;
const MAX_TRANSFER: usize = MAX_SEGMENT * MAX_SEGMENTS;
// SIZE_MAX, SEG_MAX, RO, BLK_SIZE, TOPOLOGY and VERSION_1.
const FEATURES: [u32; 2] = [(1 << 1) | (1 << 2) | (1 << 5) | (1 << 6) | (1 << 10), 1];

// One EROFS block is 4 KiB. A single 64 KiB segment is the preferred
// transfer. Without a topology Linux assumes a rotational disk and bases
// readahead on its maximum request size, overfetching large executables.
const PHYSICAL_EXP: u32 = 3;
const MIN_SECTORS: u32 = 1 << PHYSICAL_EXP;
const OPT_SECTORS: u32 = (MAX_SEGMENT as u64 / SECTOR) as u32;

pub(super) struct Block {
    #[cfg(kakuji_probe)]
    file: File,
    #[cfg(not(kakuji_probe))]
    file: crate::image::disk::Disk,
    sectors: u64,
    bus: Transport<1>,
    pub reads: u64,
    pub bytes: u64,
}

impl Block {
    #[cfg(not(kakuji_probe))]
    pub fn from_image(file: crate::image::disk::Disk) -> Self {
        Self {
            sectors: file.size() / SECTOR,
            file,
            bus: Transport::default(),
            reads: 0,
            bytes: 0,
        }
    }
    #[cfg(kakuji_probe)]
    pub fn open(file: File) -> std::io::Result<Self> {
        let len = file.metadata()?.len();
        if len == 0 || len % SECTOR != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Expected a whole number of disk sectors",
            ));
        }
        Ok(Self {
            file,
            sectors: len / SECTOR,
            bus: Default::default(),
            reads: 0,
            bytes: 0,
        })
    }
    pub fn irq(&self) -> bool {
        self.bus.irq
    }
    fn request(&mut self, mem: &mut Memory<'_>, head: u16) -> Result<u32, Stop> {
        let chain = self.bus.queues[0].chain(mem, head)?;
        let [(header, false), buffers @ .., (status, true)] = chain.as_slice() else {
            return Err(Stop::Queue(QueueError::DescriptorDirection));
        };
        if header.len() != 16 || status.len() != 1 {
            return Err(Stop::Queue(QueueError::RequestLayout));
        }
        let raw = mem.data.read(header.clone());
        let kind = u32::from_le_bytes(raw[0..4].try_into().expect("opcode"));
        let sector = u64::from_le_bytes(raw[8..16].try_into().expect("sector"));
        if kind != 0 {
            mem.data.write(status.start, &[2])?; // VIRTIO_BLK_S_UNSUPP
            return Ok(1);
        }
        let mut total = 0;
        for (range, writable) in buffers {
            if !writable {
                return Err(Stop::Queue(QueueError::DescriptorDirection));
            }
            if range.len() > MAX_SEGMENT
                || buffers.len() > MAX_SEGMENTS
                || range.len() > MAX_TRANSFER - total
            {
                return Err(Stop::Queue(QueueError::TransferSize));
            }
            total += range.len();
        }
        if total as u64 % SECTOR != 0
            || sector > self.sectors
            || total as u64 / SECTOR > self.sectors - sector
        {
            mem.data.write(status.start, &[1])?;
            return Ok(1);
        }
        let mut offset = sector * SECTOR;
        for (range, _) in buffers {
            let mut start = range.start;
            while start < range.end {
                let window = mem.data.window_mut(start)?;
                let count = window.len().min(range.end - start);
                if self
                    .file
                    .read_exact_at(&mut window[..count], offset)
                    .is_err()
                {
                    mem.data.write(status.start, &[1])?; // VIRTIO_BLK_S_IOERR
                    return Ok(1);
                }
                start += count;
                offset += count as u64;
            }
        }
        self.reads += 1;
        self.bytes += total as u64;
        mem.data.write(status.start, &[0])?;
        Ok(total as u32 + 1)
    }

    pub fn access(
        &mut self,
        addr: u64,
        bytes: usize,
        write: Option<u32>,
        base: u64,
        data: &mut Ram,
    ) -> Result<u32, Stop> {
        if write.is_none() && addr >= BASE + 0x100 {
            return match (addr - BASE, bytes) {
                (0x100, 4) => Ok(self.sectors as u32),
                (0x104, 4) => Ok((self.sectors >> 32) as u32),
                (0x108, 4) => Ok(MAX_SEGMENT as u32),
                (0x10c, 4) => Ok(MAX_SEGMENTS as u32),
                (0x114, 4) => Ok(SECTOR as u32),
                (0x118, 1) => Ok(PHYSICAL_EXP),
                (0x119, 1) => Ok(0),
                (0x11a, 2) => Ok(MIN_SECTORS),
                (0x11c, 4) => Ok(OPT_SECTORS),
                (_, 4) => Ok(0),
                _ => Err(Stop::Device(addr)),
            };
        }
        match self
            .bus
            .access(addr, bytes, write, 2, FEATURES, MAX_QUEUE)?
        {
            Action::Value(v) => Ok(v),
            Action::Notify(queue) => {
                let mut mem = Memory { base, data };
                for _ in 0..MAX_QUEUE {
                    let Some(item) = self.bus.pending(&mem, queue)? else {
                        break;
                    };
                    let written = self.request(&mut mem, item.head)?;
                    self.bus.finish(&mut mem, queue, item, written)?;
                }
                Ok(0)
            }
        }
    }
}
#[cfg(test)]
#[path = "test/block.rs"]
mod test;
