//! Guest RAM starts as shared zeroes or immutable slices of the embedded kernel.
//! The first write makes a region private. Releasing a whole region drops
//! its mapping and restores zeroes, even if it originally held kernel code.
use super::Stop;
use Backing::{Initial, Private};
use std::borrow::Cow;
use std::ops::Range;
#[cfg(host_kvm)]
use std::os::unix::fs::FileExt as _;

#[cfg(any(host_hvf, all(test, not(kakuji_probe))))]
mod hvf;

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
    #[cfg(host_hvf)]
    hvf: Option<Box<hvf::Sparse<applevisor::memory::Memory>>>,
}

struct Region {
    version: u64,
    backing: Backing,
}

enum Backing {
    Private(Mapping),
    // Either the shared zeroes or a region of the immutable kernel.
    Initial(&'static [u8]),
}

impl Backing {
    #[inline(always)]
    fn bytes(&self) -> &[u8] {
        match self {
            Private(bytes) => bytes,
            Initial(bytes) => bytes,
        }
    }
}

impl Region {
    fn invalidate(&mut self) {
        self.version = self.version.saturating_add(1);
    }
}

// Keep partial mappings alive even if Linux lowers the free-page reporting
// order. The last mapping may be shorter than REGION.
fn complete_regions(range: Range<usize>, len: usize) -> Range<usize> {
    let end = if range.end == len {
        len.div_ceil(REGION)
    } else {
        range.end / REGION
    };
    range.start.div_ceil(REGION).min(end)..end
}

impl Ram {
    pub fn new(len: usize) -> Self {
        let regions = (0..len)
            .step_by(REGION)
            .map(|start| Region {
                version: 0,
                backing: Initial(&ZERO[..(len - start).min(REGION)]),
            })
            .collect();
        Self {
            len,
            regions,
            #[cfg(host_kvm)]
            shared: None,
            #[cfg(host_hvf)]
            hvf: None,
        }
    }

    // The embedded kernel is immutable. Share whole regions until the guest
    // writes (e.g. Linux alternatives). Keep the partial tail in ordinary RAM.
    #[cfg(not(kakuji_probe))]
    pub fn load_image(&mut self, start: usize, image: &'static [u8]) -> Result<(), Stop> {
        // Hardware-backed RAM has no software regions.
        if self.regions.is_empty() || !start.is_multiple_of(REGION) {
            return self.write(start, image);
        }
        if start > self.len || image.len() > self.len - start {
            return Err(Stop::Physical(start as u64));
        }
        let (chunks, tail) = image.as_chunks::<REGION>();
        for (slot, data) in self.regions[start / REGION..].iter_mut().zip(chunks) {
            slot.invalidate();
            slot.backing = Initial(data);
        }
        self.write(start + chunks.len() * REGION, tail)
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

    #[cfg(host_hvf)]
    pub fn hvf(
        vm: applevisor::vm::VirtualMachineInstance<applevisor::vm::GicEnabled>,
        len: usize,
    ) -> Self {
        Self {
            len,
            regions: Box::default(),
            hvf: Some(Box::new(hvf::Sparse::new(vm, len))),
        }
    }

    #[cfg(host_hvf)]
    pub fn is_hvf(&self) -> bool {
        self.hvf.is_some()
    }

    #[cfg(host_hvf)]
    pub fn hvf_fault(&mut self, address: u64) -> Result<bool, Stop> {
        match &mut self.hvf {
            Some(ram) => ram.fault(address),
            None => Ok(false),
        }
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
        self.regions
            .get(offset / REGION)?
            .backing
            .bytes()
            .get(offset % REGION..)
    }

    #[cold]
    fn allocate(slot: &mut Backing) -> Result<&mut [u8], Stop> {
        let initial = slot.bytes();
        let size = initial.len();
        #[cfg(not(kakuji_probe))]
        let mut mapping = Mapping::map_anon(size).map_err(Stop::Mapping)?;
        #[cfg(kakuji_probe)]
        let mut mapping = vec![0; size].into_boxed_slice();
        // New anonymous mappings already read as zero. Copying ZERO would
        // fault in every host page for a single guest store.
        if !std::ptr::eq(initial, &ZERO[..size]) {
            mapping.copy_from_slice(initial);
        }
        *slot = Private(mapping);
        let Private(bytes) = slot else { unreachable!() };
        Ok(bytes)
    }

    // A translated loop can only commit to already mapped memory. Leave
    // allocation and its failure at the precise individual store.
    #[cfg(not(kakuji_probe))]
    #[inline(always)]
    pub fn mapped_mut<const N: usize>(&mut self, offset: usize) -> Option<&mut [u8; N]> {
        let region = self.regions.get_mut(offset / REGION)?;
        let Private(bytes) = &mut region.backing else {
            return None;
        };
        let out = bytes.get_mut(offset % REGION..)?.first_chunk_mut()?;
        region.version = region.version.saturating_add(1);
        Some(out)
    }

    // The caller has already checked the physical address. Only map the
    // region that contains it, even for a large input buffer.
    #[inline(always)]
    pub fn window_mut(&mut self, offset: usize) -> Result<&mut [u8], Stop> {
        let region = &mut self.regions[offset / REGION];
        region.invalidate();
        let slot = &mut region.backing;
        let bytes = match slot {
            Private(mapping) => &mut mapping[..],
            Initial(_) => Self::allocate(slot)?,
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
        #[cfg(host_hvf)]
        if let Some(ram) = &self.hvf {
            let mut bytes = [0; N];
            ram.read(range.start, &mut bytes)?;
            return Ok(bytes);
        }
        Ok(self.read(range).as_ref().try_into().expect("DMA length"))
    }

    // Snapshot a checked DMA range into a reusable device buffer.
    #[cfg(all(unix, not(kakuji_probe)))]
    pub fn dma_read_into(&self, mut start: usize, mut bytes: &mut [u8]) -> Result<(), Stop> {
        if start > self.len || bytes.len() > self.len - start {
            return Err(Stop::Physical(start as u64));
        }
        #[cfg(host_kvm)]
        if let Some(file) = &self.shared {
            return file
                .read_exact_at(bytes, start as u64)
                .map_err(Stop::Mapping);
        }
        #[cfg(host_hvf)]
        if let Some(ram) = &self.hvf {
            return ram.read(start, bytes);
        }
        while !bytes.is_empty() {
            let region = self.window(start).expect("validated DMA range");
            let n = bytes.len().min(region.len());
            bytes[..n].copy_from_slice(&region[..n]);
            start += n;
            bytes = &mut bytes[n..];
        }
        Ok(())
    }

    pub fn dma_read(&self, range: Range<usize>) -> Result<Cow<'_, [u8]>, Stop> {
        #[cfg(host_kvm)]
        if let Some(file) = &self.shared {
            let mut data = vec![0; range.len()];
            file.read_exact_at(&mut data, range.start as u64)
                .map_err(Stop::Mapping)?;
            return Ok(Cow::Owned(data));
        }
        #[cfg(host_hvf)]
        if let Some(ram) = &self.hvf {
            let mut data = vec![0; range.len()];
            ram.read(range.start, &mut data)?;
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
        let indirect = self.is_shared();
        #[cfg(host_hvf)]
        let indirect = self.is_hvf();
        #[cfg(any(host_kvm, host_hvf))]
        if indirect {
            let mut buf = vec![0; range.len().min(REGION)];
            let count = match read(&mut buf) {
                Ok(n) => n,
                Err(error) => return Ok(Err(error)),
            };
            self.write(range.start, &buf[..count])?;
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
        #[cfg(host_hvf)]
        if let Some(ram) = &mut self.hvf {
            return ram.write(offset, bytes);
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

    // The virtqueue validated the entire report before we release any RAM.
    pub fn release(&mut self, range: Range<usize>) -> Result<(), Stop> {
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
            return Ok(());
        }
        #[cfg(host_hvf)]
        if let Some(ram) = &mut self.hvf {
            return ram.release(range);
        }
        for region in &mut self.regions[complete_regions(range, self.len)] {
            region.invalidate();
            region.backing = Initial(&ZERO[..region.backing.bytes().len()]);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "test/ram.rs"]
mod test;
