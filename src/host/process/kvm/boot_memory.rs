//! Reduce first-touch faults in KVM's stage-2 page tables. A host with
//! 4 KiB pages can map 512 guest pages with one 2 MiB entry if both the
//! address and the underlying shared memory are suitable.
use crosvm_kvm::base::{self, MappedRegion, MmapError};
use crosvm_kvm::vm_memory::{GuestAddress, GuestMemory, GuestMemoryError, MemoryRegionOptions};
use rustix::io::Errno;
use std::time::{Duration, Instant};

const BLOCK: usize = 2 << 20;
// Linux UAPI, asm-generic/mman-common.h. Not exposed by all libc targets.
const MADV_COLLAPSE: i32 = 25;

// On this board Linux loads at +2 MiB and uses the first ~22 MiB for the
// image and early allocations. At the upper end it initializes struct page
// (64 bytes per 4 KiB), page tables and caches. These are only hints. Keep
// the middle sparse and bound the work even for a 64 GiB guest.
fn boot_blocks(bytes: usize) -> impl Iterator<Item = usize> {
    let end = bytes / BLOCK;
    let low = end.min(11);
    let high = ((bytes / 64 + bytes / 256).div_ceil(BLOCK) + 2).min(42);
    (0..low)
        .chain(end.saturating_sub(high).max(low)..end)
        .map(|block| block * BLOCK)
}

pub(super) fn allocate(start: GuestAddress, size: u64) -> Result<GuestMemory, GuestMemoryError> {
    if base::pagesize() != 4096 {
        return GuestMemory::new(&[(start, size)]);
    }
    let options = MemoryRegionOptions::new().align(BLOCK as u64);
    let Ok(memory) = GuestMemory::new_with_options(&[(start, size, options)]) else {
        // Alignment temporarily reserves an extra block of address space.
        return GuestMemory::new(&[(start, size)]);
    };
    let (mapping, _, _) = memory.find_region(start)?;
    let began = Instant::now();
    for offset in boot_blocks(size as usize) {
        // Avoid repeated synchronous compaction on a fragmented host.
        if began.elapsed() >= Duration::from_millis(80) {
            break;
        }
        // Linux cannot collapse a completely empty memfd range. Fault just
        // one byte, before handing the RAM to the loader. The pages remain
        // reclaimable through the regular virtio free-page reporting path.
        let addr = GuestAddress(start.0 + offset as u64);
        if memory.read_obj_from_addr_volatile::<u8>(addr).is_err() {
            break;
        }
        match <dyn MappedRegion>::madvise(mapping, offset, BLOCK, MADV_COLLAPSE) {
            Ok(()) => {}
            Err(MmapError::SystemCallFailed(error))
                if matches!(
                    Errno::from_raw_os_error(error.errno()),
                    Errno::NOMEM | Errno::AGAIN
                ) =>
            {
                // A different block may still succeed. Never retry this one.
            }
            // Unsupported, refused or unsuitable. Regular pages still work.
            Err(_) => break,
        }
    }
    Ok(memory)
}

#[cfg(test)]
#[path = "test/boot_memory.rs"]
mod test;
