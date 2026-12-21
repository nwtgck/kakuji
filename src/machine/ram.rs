//! Guest physical memory. A zero read needs no allocation. The first write
//! maps a private region, populated one host page at a time. Dropping a
//! whole mapping releases it without applying advice to a borrowed slice.
use super::Stop;
use std::borrow::Cow;
use std::ops::Range;
#[cfg(host_kvm)]
use std::os::unix::fs::FileExt as _;

// Match the board's minimum free-page reporting order (64 Linux pages).
// CPU accesses split at 4 KiB. Device descriptors can span several regions.
pub(super) const REGION: usize = 256 * 1024;
static ZERO: [u8; REGION] = [0; REGION];

#[cfg(not(kakuji_probe))]
type Mapping = memmap2::MmapMut;
// The standalone kernel translator is built directly with rustc.
#[cfg(kakuji_probe)]
type Mapping = Box<[u8]>;

pub(super) struct Ram {
    len: usize,
    regions: Box<[Region]>,
    // Only DMA and the boot loader share this backend. Translated CPU
    // instructions continue to use private windows directly.
    #[cfg(host_kvm)]
    shared: Option<std::fs::File>,
}

#[derive(Default)]
struct Region {
    version: u64,
    mapping: Option<Mapping>,
}

impl Region {
    fn invalidate(&mut self) {
        self.version = self.version.saturating_add(1);
    }
}

impl Ram {
    pub fn new(len: usize) -> Self {
        let regions = std::iter::repeat_with(Region::default)
            .take(len.div_ceil(REGION))
            .collect();
        Self {
            len,
            regions,
            #[cfg(host_kvm)]
            shared: None,
        }
    }

    #[cfg(host_kvm)]
    pub fn shared(file: std::fs::File, len: usize) -> Self {
        Self {
            len,
            regions: Box::default(),
            shared: Some(file),
        }
    }

    #[cfg(host_kvm)]
    pub fn is_shared(&self) -> bool {
        self.shared.is_some()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    // Every mutable borrow, including DMA, is confined to one region.
    // An exhausted version permanently forces byte comparisons.
    #[cfg(not(kakuji_probe))]
    #[inline(always)]
    pub fn version(&self, offset: usize) -> Option<u64> {
        Some(self.regions.get(offset / REGION)?.version)
    }

    // The returned slice ends at the next region boundary or the end of RAM.
    #[inline(always)]
    pub fn window(&self, offset: usize) -> Option<&[u8]> {
        let slot = self.regions.get(offset / REGION)?;
        match &slot.mapping {
            Some(bytes) => bytes.get(offset % REGION..),
            None => self.zero(offset),
        }
    }

    #[cold]
    fn zero(&self, offset: usize) -> Option<&[u8]> {
        let end = (self.len - (offset & !(REGION - 1))).min(REGION);
        ZERO.get(offset % REGION..end)
    }

    #[cold]
    fn allocate(slot: &mut Option<Mapping>, remaining: usize) -> Result<&mut [u8], Stop> {
        let size = remaining.min(REGION);
        #[cfg(not(kakuji_probe))]
        let mapping = Mapping::map_anon(size).map_err(Stop::Mapping)?;
        #[cfg(kakuji_probe)]
        let mapping = vec![0; size].into_boxed_slice();
        Ok(slot.insert(mapping))
    }

    // A translated loop can only commit to already mapped memory. Leave
    // allocation and its failure at the precise individual store.
    #[cfg(not(kakuji_probe))]
    #[inline(always)]
    pub fn mapped_mut<const N: usize>(&mut self, offset: usize) -> Option<&mut [u8; N]> {
        let region = self.regions.get_mut(offset / REGION)?;
        let out = region.mapping.as_mut()?.get_mut(offset % REGION..)?.first_chunk_mut()?;
        region.version = region.version.saturating_add(1);
        Some(out)
    }

    // The caller has already checked the physical address. Only map the
    // region that contains it, even for a large input buffer.
    #[inline(always)]
    pub fn window_mut(&mut self, offset: usize) -> Result<&mut [u8], Stop> {
        let region = &mut self.regions[offset / REGION];
        region.invalidate();
        let slot = &mut region.mapping;
        let bytes = match slot {
            Some(mapping) => &mut mapping[..],
            None => Self::allocate(slot, self.len - (offset & !(REGION - 1)))?,
        };
        Ok(&mut bytes[offset % REGION..])
    }

    // Ranges here come from the bounds-checked virtqueue or boot loader.
    pub fn read(&self, range: Range<usize>) -> Cow<'_, [u8]> {
        if range.is_empty() {
            return Cow::Borrowed(&[]);
        }
        let first = self.window(range.start).expect("validated RAM range");
        if range.len() <= first.len() {
            return Cow::Borrowed(&first[..range.len()]);
        }
        let mut data = Vec::with_capacity(range.len());
        let mut offset = range.start;
        while offset < range.end {
            let part = self.window(offset).expect("validated RAM range");
            let count = part.len().min(range.end - offset);
            data.extend_from_slice(&part[..count]);
            offset += count;
        }
        Cow::Owned(data)
    }

    // A guest can update shared memory while the device worker is running.
    // Snapshot a bounded descriptor/payload before parsing or validating it.
    pub fn dma_array<const N: usize>(&self, range: Range<usize>) -> Result<[u8; N], Stop> {
        debug_assert_eq!(range.len(), N);
        #[cfg(host_kvm)]
        if let Some(file) = &self.shared {
            let mut bytes = [0; N];
            file.read_exact_at(&mut bytes, range.start as u64)
                .map_err(Stop::Mapping)?;
            return Ok(bytes);
        }
        Ok(self.read(range).as_ref().try_into().expect("DMA length"))
    }

    pub fn dma_read(&self, range: Range<usize>) -> Result<Cow<'_, [u8]>, Stop> {
        #[cfg(host_kvm)]
        if let Some(file) = &self.shared {
            let mut data = vec![0; range.len()];
            file.read_exact_at(&mut data, range.start as u64)
                .map_err(Stop::Mapping)?;
            return Ok(Cow::Owned(data));
        }
        Ok(self.read(range))
    }

    // Distinguish an I/O result (e.g. EAGAIN) from loss of the RAM backing.
    // For private memory, the device still writes directly to the page.
    pub fn dma_fill(
        &mut self,
        range: Range<usize>,
        read: impl FnOnce(&mut [u8]) -> std::io::Result<usize>,
    ) -> Result<std::io::Result<usize>, Stop> {
        #[cfg(host_kvm)]
        if let Some(file) = &self.shared {
            let mut buf = vec![0; range.len().min(REGION)];
            let count = match read(&mut buf) {
                Ok(n) => n,
                Err(error) => return Ok(Err(error)),
            };
            file.write_all_at(&buf[..count], range.start as u64)
                .map_err(Stop::Mapping)?;
            return Ok(Ok(count));
        }
        let window = self.window_mut(range.start)?;
        let count = range.len().min(window.len());
        Ok(read(&mut window[..count]))
    }

    pub fn write(&mut self, mut offset: usize, mut bytes: &[u8]) -> Result<(), Stop> {
        if offset > self.len || bytes.len() > self.len - offset {
            return Err(Stop::Physical(offset as u64));
        }
        #[cfg(host_kvm)]
        if let Some(file) = &self.shared {
            return file
                .write_all_at(bytes, offset as u64)
                .map_err(Stop::Mapping);
        }
        while !bytes.is_empty() {
            let part = self.window_mut(offset)?;
            let count = bytes.len().min(part.len());
            part[..count].copy_from_slice(&bytes[..count]);
            offset += count;
            bytes = &bytes[count..];
        }
        Ok(())
    }

    // Only release complete mappings inside the reported interval. Never
    // round outwards, even when Linux changes the report order at runtime.
    pub fn release(&mut self, range: Range<usize>) {
        #[cfg(host_kvm)]
        if let Some(file) = &self.shared {
            use rustix::fs::{FallocateFlags, fallocate};
            // A free-page report is a hint. A refused discard retains RAM.
            let _ = fallocate(
                file,
                FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
                range.start as u64,
                range.len() as u64,
            );
            return;
        }
        let start = range.start.div_ceil(REGION);
        let end = if range.end == self.len {
            self.regions.len()
        } else {
            range.end / REGION
        };
        if start < end {
            for region in &mut self.regions[start..end] {
                region.invalidate();
                region.mapping = None;
            }
        }
    }
}

#[cfg(test)]
#[path = "test/ram.rs"]
mod test;
