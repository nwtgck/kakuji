use super::*;
use std::fs::File;
use std::os::unix::fs::MetadataExt as _;

#[test]
fn boot_hints_are_bounded_and_skip_partial_and_repeated_blocks() {
    for bytes in [
        64 << 20,
        (64 << 20) + 4096,
        4083128 << 10,
        4 << 30,
        64 << 30,
    ] {
        let hints: Vec<_> = boot_blocks(bytes).collect();
        assert!(hints.len() <= 53);
        assert_eq!(hints.first(), Some(&0));
        assert_eq!(hints.last(), Some(&((bytes / BLOCK - 1) * BLOCK)));
        assert!(hints.windows(2).all(|pair| pair[0] < pair[1]));
        for offset in hints {
            assert_eq!(offset % BLOCK, 0);
            assert!(offset + BLOCK <= bytes);
            assert!(offset < 22 << 20 || bytes - offset < 86 << 20);
            assert!(!(offset..offset + BLOCK).contains(&(bytes / 2)));
        }
    }
}

#[test]
fn guest_memory_stays_sparse_and_can_release_part_of_a_block() -> anyhow::Result<()> {
    use rustix::fs::{FallocateFlags, fallocate};

    let start = GuestAddress(crate::machine::KVM_RAM);
    let size = (128 << 20) + base::pagesize() as u64;
    let memory = allocate(start, size)?;
    let file = File::from(base::clone_descriptor(memory.shm_region(start)?)?);
    assert_eq!(file.metadata()?.len(), size);
    assert!(file.metadata()?.blocks() * 512 < size / 2);

    // Return only the middle range, as virtio free-page reporting does.
    let offset = 256 << 10;
    let addr = |delta| GuestAddress(start.0 + delta);
    memory.write_obj_at_addr(1u8, addr(offset - 1))?;
    memory.write_obj_at_addr(2u8, addr(offset))?;
    memory.write_obj_at_addr(3u8, addr(2 * offset))?;
    let flags = FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE;
    fallocate(&file, flags, offset, offset)?;
    let read = |delta| memory.read_obj_from_addr_volatile::<u8>(addr(delta));
    assert_eq!(read(offset - 1)?, 1);
    assert_eq!(read(offset)?, 0);
    assert_eq!(read(2 * offset)?, 3);
    Ok(())
}
