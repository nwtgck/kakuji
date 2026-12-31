//! Virtio-mmio v2 block devices with one split virtqueue per disk.
//! Only guest physical RAM can back descriptors and buffers.
mod position;
use super::Stop;
use super::interrupt::SpiInterruptId;
use super::ram::Ram;
use super::virtio::*;
#[cfg(windows)]
use crate::host::FileExt as _;
pub(crate) use position::DiskByteOffset;
use position::{SectorCount, SectorIndex};
use std::fs::File;
use std::ops::Range;
#[cfg(unix)]
use std::os::unix::fs::FileExt as _;

pub(super) const IRQ: SpiInterruptId = SpiInterruptId::new(48);
pub(super) const SCRATCH_IRQ: SpiInterruptId = SpiInterruptId::new(52);
const MAX_QUEUE: u16 = 128;

const SECTOR: u64 = 512;
// Linux limits one request by the advertised segment size and count.
const MAX_SEGMENT: usize = 64 * 1024;
const MAX_SEGMENTS: usize = 16;
const MAX_TRANSFER: usize = MAX_SEGMENT * MAX_SEGMENTS;
const MAX_DISCARD_SECTORS: u32 = 256 * 1024;
// SIZE_MAX, SEG_MAX, BLK_SIZE and TOPOLOGY. Both disks use VERSION_1.
const FEATURES: u32 = (1 << 1) | (1 << 2) | (1 << 6) | (1 << 10);
const READ_ONLY: u32 = 1 << 5;
const FLUSH: u32 = 1 << 9;
const DISCARD: u32 = 1 << 13;
const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const T_DISCARD: u32 = 11;

// One filesystem block is 4 KiB. A single 64 KiB segment is the preferred
// transfer. Without a topology Linux assumes a rotational disk and bases
// readahead on its maximum request size, overfetching large executables.
const PHYSICAL_EXP: u32 = 3;
const MIN_SECTORS: u32 = 1 << PHYSICAL_EXP;
const OPT_SECTORS: u32 = (MAX_SEGMENT as u64 / SECTOR) as u32;

enum Storage {
    Raw(File),
    #[cfg(not(kakuji_probe))]
    Image(crate::image::disk::Disk),
    #[cfg(not(kakuji_probe))]
    Writable {
        file: File,
        features: u32,
    },
}

impl Storage {
    fn read_exact_at(&self, dst: &mut [u8], offset: DiskByteOffset) -> std::io::Result<()> {
        match self {
            Self::Raw(file) => file.read_exact_at(dst, offset.as_raw()),
            #[cfg(not(kakuji_probe))]
            Self::Image(image) => image.read_exact_at(dst, offset),
            #[cfg(not(kakuji_probe))]
            Self::Writable { file, .. } => file.read_exact_at(dst, offset.as_raw()),
        }
    }

    fn writable(&self) -> Option<&File> {
        match self {
            Self::Raw(_) => None,
            #[cfg(not(kakuji_probe))]
            Self::Image(_) => None,
            #[cfg(not(kakuji_probe))]
            Self::Writable { file, .. } => Some(file),
        }
    }

    // Raw and synthesized lower layers are read-only at the device level.
    fn features(&self) -> u32 {
        match self {
            Self::Raw(_) => FEATURES | READ_ONLY,
            #[cfg(not(kakuji_probe))]
            Self::Image(_) => FEATURES | READ_ONLY,
            #[cfg(not(kakuji_probe))]
            Self::Writable { features, .. } => *features,
        }
    }
}

#[cfg(all(target_os = "linux", not(kakuji_probe)))]
fn punch_hole(file: &File, offset: DiskByteOffset, count: SectorCount) -> bool {
    use rustix::fs::{FallocateFlags, fallocate};
    fallocate(
        file,
        FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
        offset.as_raw(),
        count.as_raw() * SECTOR,
    )
    .is_ok()
}

#[cfg(any(not(target_os = "linux"), kakuji_probe))]
fn punch_hole(_: &File, _: DiskByteOffset, _: SectorCount) -> bool {
    false
}

pub(super) struct Block {
    file: Storage,
    sectors: SectorCount,
    bus: Transport<1>,
    pub reads: u64,
    pub bytes: u64,
}

// Ordinary disk errors go back to Linux through the status descriptor.
// Invalid DMA or queue structure is a machine error.
enum Completion {
    Ok(u32),
    IoError,
    Unsupported,
}

impl Block {
    fn new(file: Storage, len: u64) -> Self {
        Self {
            file,
            sectors: SectorCount::from_bytes(len),
            bus: Transport::default(),
            reads: 0,
            bytes: 0,
        }
    }

    #[cfg(not(kakuji_probe))]
    pub fn from_image(file: crate::image::disk::Disk) -> Self {
        let len = file.size();
        Self::new(Storage::Image(file), len)
    }

    pub fn open(file: File) -> std::io::Result<Self> {
        #[cfg(any(windows, kakuji_probe))]
        let len = file.metadata()?.len();
        #[cfg(all(unix, not(kakuji_probe)))]
        let len = rustix::fs::fstat(&file)?.st_size as u64;
        if len == 0 || len % SECTOR != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Expected a whole number of disk sectors",
            ));
        }
        Ok(Self::new(Storage::Raw(file), len))
    }

    #[cfg(not(kakuji_probe))]
    pub fn writable(file: File, persistent: bool) -> std::io::Result<Self> {
        #[cfg(windows)]
        let len = file.metadata()?.len() as i64;
        #[cfg(unix)]
        let len = rustix::fs::fstat(&file)?.st_size;
        if len <= 0 || len % SECTOR as i64 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Expected a whole number of disk sectors",
            ));
        }
        let len = len as u64;
        // Probe past EOF so that the formatted filesystem is untouched.
        let mut features = FEATURES;
        if punch_hole(
            &file,
            DiskByteOffset::from_raw(len),
            SectorCount::from_raw(MIN_SECTORS),
        ) {
            features |= DISCARD;
        }
        // A persisted disk has a host write cache. Let Linux order its
        // commits and fsync requests. Never flush a disposable disk.
        if persistent {
            features |= FLUSH;
        }
        Ok(Self::new(Storage::Writable { file, features }, len))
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
        let raw = mem.data.dma_array::<16>(header.clone())?;
        let kind = u32::from_le_bytes(raw[0..4].try_into().expect("opcode"));
        let sector =
            SectorIndex::from_raw(u64::from_le_bytes(raw[8..16].try_into().expect("sector")));
        let completion = match kind {
            T_IN | T_OUT => self.transfer(mem.data, kind, sector, buffers)?,
            T_FLUSH if self.file.features() & FLUSH != 0 => match self.file.writable() {
                Some(file) if buffers.is_empty() && file.sync_data().is_ok() => Completion::Ok(0),
                _ => Completion::IoError,
            },
            T_DISCARD => self.discard(mem.data, buffers),
            _ => Completion::Unsupported,
        };
        let (result, written) = match completion {
            Completion::Ok(bytes) => (0, bytes),
            Completion::IoError => (1, 0),
            Completion::Unsupported => (2, 0),
        };
        mem.data.write(status.start, &[result])?;
        Ok(written + 1)
    }

    fn transfer(
        &mut self,
        ram: &mut Ram,
        kind: u32,
        sector: SectorIndex,
        buffers: &[(Range<usize>, bool)],
    ) -> Result<Completion, Stop> {
        let dest = if kind == T_OUT {
            let Some(file) = self.file.writable() else {
                return Ok(Completion::Unsupported);
            };
            Some(file)
        } else {
            None
        };
        let mut total = 0;
        for (range, writable) in buffers {
            if *writable != (kind == T_IN) {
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
        if total as u64 % SECTOR != 0 {
            return Ok(Completion::IoError);
        }
        let count = SectorCount::from_bytes(total as u64);
        let Some(mut offset) = self.sectors.checked_offset(sector, count) else {
            return Ok(Completion::IoError);
        };
        for (range, _) in buffers {
            let mut start = range.start;
            while start < range.end {
                let count = if let Some(file) = dest {
                    let remaining = super::ram::REGION - start % super::ram::REGION;
                    let count = remaining.min(range.end - start);
                    let data = ram.dma_read(start..start + count)?;
                    if file.write_all_at(&data, offset.as_raw()).is_err() {
                        return Ok(Completion::IoError);
                    }
                    count
                } else {
                    match ram.dma_fill(start..range.end, |data| {
                        self.file.read_exact_at(data, offset).map(|()| data.len())
                    })? {
                        Ok(count) => count,
                        Err(_) => return Ok(Completion::IoError),
                    }
                };
                start += count;
                offset.advance(count);
            }
        }
        if kind == T_IN {
            self.reads += 1;
            self.bytes += total as u64;
            Ok(Completion::Ok(total as u32))
        } else {
            Ok(Completion::Ok(0))
        }
    }

    fn discard(&self, ram: &Ram, buffers: &[(Range<usize>, bool)]) -> Completion {
        let Some(file) = self.file.writable() else {
            return Completion::Unsupported;
        };
        if self.file.features() & DISCARD == 0 {
            return Completion::Unsupported;
        }
        // Advertise a single contiguous range, described in the payload
        // rather than by the sector in the common request header.
        let [(range, false)] = buffers else {
            return Completion::IoError;
        };
        if range.len() != 16 {
            return Completion::IoError;
        }
        let Ok(raw) = ram.dma_array::<16>(range.clone()) else {
            return Completion::IoError;
        };
        let sector =
            SectorIndex::from_raw(u64::from_le_bytes(raw[0..8].try_into().expect("sector")));
        let count = u32::from_le_bytes(raw[8..12].try_into().expect("sector count"));
        if raw[12..] != [0; 4] {
            return Completion::Unsupported;
        }
        if count == 0
            || count > MAX_DISCARD_SECTORS
            || !count.is_multiple_of(MIN_SECTORS)
            || !sector.is_aligned(MIN_SECTORS)
        {
            return Completion::IoError;
        }
        let count = SectorCount::from_raw(count);
        let Some(offset) = self.sectors.checked_offset(sector, count) else {
            return Completion::IoError;
        };
        if punch_hole(file, offset, count) {
            Completion::Ok(0)
        } else {
            Completion::IoError
        }
    }

    pub fn access(
        &mut self,
        addr: u64,
        bytes: usize,
        write: Option<u32>,
        base: u64,
        data: &mut Ram,
    ) -> Result<u32, Stop> {
        let offset = addr & 0xfff;
        let features = self.file.features();
        if write.is_none() && offset >= 0x100 {
            return match (offset, bytes) {
                (0x100, 4) => Ok(self.sectors.as_raw() as u32),
                (0x104, 4) => Ok((self.sectors.as_raw() >> 32) as u32),
                (0x108, 4) => Ok(MAX_SEGMENT as u32),
                (0x10c, 4) => Ok(MAX_SEGMENTS as u32),
                (0x114, 4) => Ok(SECTOR as u32),
                (0x118, 1) => Ok(PHYSICAL_EXP),
                (0x119, 1) => Ok(0),
                (0x11a, 2) => Ok(MIN_SECTORS),
                (0x11c, 4) => Ok(OPT_SECTORS),
                (0x124, 4) if features & DISCARD != 0 => Ok(MAX_DISCARD_SECTORS),
                (0x128, 4) if features & DISCARD != 0 => Ok(1),
                (0x12c, 4) if features & DISCARD != 0 => Ok(MIN_SECTORS),
                (_, 4) => Ok(0),
                _ => Err(Stop::Device(addr)),
            };
        }
        match self
            .bus
            .access(addr, bytes, write, 2, [features, 1], MAX_QUEUE)?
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
