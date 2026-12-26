use super::*;

#[cfg(not(kakuji_probe))]
static IMAGE: [u8; 2 * REGION + 1] = [42; 2 * REGION + 1];

#[cfg(not(kakuji_probe))]
#[test]
fn kernel_writes_are_private_and_release_forgets_the_image() {
    let mut a = Ram::new(3 * REGION + 2);
    let mut b = Ram::new(a.len());
    let edge = 2 * REGION;
    for ram in [&mut a, &mut b] {
        ram.load_image(REGION, &IMAGE).unwrap();
        assert!(std::ptr::eq(ram.window(REGION).unwrap(), &IMAGE[..REGION]));
        assert_eq!(ram.window(3 * REGION).unwrap(), [42, 0]);
    }
    let original = a.version(REGION);
    assert!(a.mapped_mut::<1>(REGION).is_none());
    assert_eq!(a.version(REGION), original);
    a.write(edge - 1, &[1, 2]).unwrap();
    assert_ne!(a.version(REGION), original);
    assert_eq!(a.read(edge - 2..edge + 2).as_ref(), [42, 1, 2, 42]);
    assert_eq!(b.read(edge - 2..edge + 2).as_ref(), [42; 4]);
    assert_eq!(&IMAGE[REGION - 2..REGION + 2], &[42; 4]);
    a.mapped_mut::<1>(REGION).unwrap()[0] = 3;
    assert_eq!(b.window(REGION).unwrap()[0], 42);
    for ram in [&mut a, &mut b] {
        let version = ram.version(REGION);
        ram.release(REGION..edge).unwrap();
        assert_ne!(ram.version(REGION), version);
        assert!(ram.window(REGION).unwrap().iter().all(|&b| b == 0));
        ram.write(REGION, &[4]).unwrap();
        assert_eq!(&ram.window(REGION).unwrap()[..2], [4, 0]);
    }
}

#[cfg(not(kakuji_probe))]
#[test]
fn dma_detaches_only_the_written_image_region() {
    let image = &IMAGE[..2 * REGION];
    let mut ram = Ram::new(2 * REGION);
    assert!(ram.load_image(REGION, image).is_err());
    assert_eq!(ram.window(REGION).unwrap()[0], 0);
    ram.load_image(0, image).unwrap();
    let version = ram.version(REGION);
    let count = ram
        .dma_fill(REGION - 1..REGION + 1, |out| {
            out.fill(5);
            Ok(out.len())
        })
        .unwrap()
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        ram.dma_array::<3>(REGION - 2..REGION + 1).unwrap(),
        [42, 5, 42]
    );
    assert_eq!(image[REGION - 1], 42);
    assert_eq!(ram.version(REGION), version);
    assert!(std::ptr::eq(ram.window(REGION).unwrap(), &image[REGION..]));
}

#[test]
#[cfg(not(kakuji_probe))]
fn writes_and_release_invalidate_only_affected_regions_without_wrapping() {
    let mut ram = Ram::new(3 * REGION);
    ram.write(REGION - 1, &[1, 2]).unwrap();
    let untouched = ram.version(2 * REGION);
    let first = ram.version(0);
    let second = ram.version(REGION);
    assert_ne!(first, untouched);
    assert_ne!(second, untouched);
    ram.release(1..2 * REGION).unwrap();
    assert_eq!(ram.version(0), first);
    assert_ne!(ram.version(REGION), second);
    assert_eq!(ram.version(2 * REGION), untouched);
    ram.regions[1].version = u64::MAX - 1;
    ram.window_mut(REGION).unwrap()[0] = 3;
    ram.release(REGION..2 * REGION).unwrap();
    assert_eq!(ram.version(REGION), Some(u64::MAX));
}

#[test]
fn absent_regions_are_zero_and_never_allocated_by_reads() {
    let mut a = Ram::new(3 * REGION + 4096);
    let b = Ram::new(a.len());
    let tail = a.len() - 1;
    assert_eq!(a.window(tail).unwrap(), [0]);
    assert!(a.window(tail + 1).unwrap().is_empty());
    assert!(a.window(usize::MAX).is_none());
    assert_eq!(a.read(REGION - 1..REGION + 1).as_ref(), [0, 0]);
    assert!(a.regions.iter().all(|r| matches!(r.backing, Initial(_))));
    a.write(tail, &[2]).unwrap();
    assert!(a.write(tail, &[3, 4]).is_err());
    assert_eq!(a.window(tail).unwrap(), [2]);
    assert_eq!(b.window(tail).unwrap(), [0]);
    assert!(
        a.regions[..3]
            .iter()
            .all(|r| matches!(r.backing, Initial(_)))
    );
    assert!(matches!(a.regions[3].backing, Private(_)));
    a.release(3 * REGION..tail).unwrap();
    assert_eq!(a.window(tail).unwrap(), [2]);
    a.release(3 * REGION..a.len()).unwrap();
    assert_eq!(a.window(tail).unwrap(), [0]);
    assert!(a.regions.iter().all(|r| matches!(r.backing, Initial(_))));
}

#[test]
fn unaligned_reports_do_not_touch_neighbours_and_reuse_is_zeroed() {
    let mut ram = Ram::new(REGION * 3);
    ram.write(REGION - 2, &[1, 2, 3, 4]).unwrap();
    ram.write(REGION * 2 - 2, &[5, 6, 7, 8]).unwrap();
    ram.release(1..3 * REGION - 1).unwrap();
    assert!(matches!(ram.regions[1].backing, Initial(_)));
    assert_eq!(ram.read(REGION - 2..REGION + 2).as_ref(), [1, 2, 0, 0]);
    assert_eq!(
        ram.read(2 * REGION - 2..2 * REGION + 2).as_ref(),
        [0, 0, 7, 8]
    );
    ram.write(REGION + 4, &[9]).unwrap();
    assert_eq!(ram.read(REGION..REGION + 5).as_ref(), [0, 0, 0, 0, 9]);
}

#[cfg(host_kvm)]
#[test]
fn shared_ram_snapshots_descriptors_and_discards_only_reported_pages() -> std::io::Result<()> {
    use rustix::fs::{MemfdFlags, memfd_create};
    use std::fs::File;
    use std::os::unix::fs::MetadataExt as _;

    let cpu = File::from(memfd_create("ram", MemfdFlags::CLOEXEC)?);
    cpu.set_len((REGION * 3) as u64)?;
    let mut ram = Ram::shared(cpu.try_clone()?, 3 * REGION);
    assert_eq!(cpu.metadata()?.blocks(), 0);
    ram.load_image(REGION, &IMAGE[..REGION]).unwrap();
    assert_eq!(ram.dma_array::<1>(REGION..REGION + 1).unwrap(), [42]);
    ram.write(REGION - 1, &[1, 2, 3, 4]).unwrap();
    ram.write(REGION * 2, &[5]).unwrap();
    let snapshot = ram.dma_read(REGION - 1..REGION + 3).unwrap();
    cpu.write_all_at(&[7], REGION as u64)?;
    assert_eq!(snapshot.as_ref(), &[1, 2, 3, 4]);
    assert_eq!(
        ram.dma_array::<4>(REGION - 1..REGION + 3).unwrap(),
        [1, 7, 3, 4]
    );
    let blocks = cpu.metadata()?.blocks();
    ram.release(REGION..2 * REGION).unwrap();
    assert!(cpu.metadata()?.blocks() < blocks);
    assert_eq!(
        ram.dma_array::<4>(REGION - 1..REGION + 3).unwrap(),
        [1, 0, 0, 0]
    );
    assert_eq!(ram.dma_array::<1>(2 * REGION..2 * REGION + 1).unwrap(), [5]);

    let input = REGION..REGION + 3;
    ram.dma_fill(input.clone(), |buf| {
        buf.fill(8);
        Ok(1)
    })
    .unwrap()?;
    let mut read = [0; 3];
    cpu.read_exact_at(&mut read, REGION as u64)?;
    assert_eq!(read, [8, 0, 0]);
    let refused = ram
        .dma_fill(input, |buf| {
            buf.fill(9);
            Err(std::io::ErrorKind::WouldBlock.into())
        })
        .unwrap();
    assert_eq!(refused.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    cpu.read_exact_at(&mut read, REGION as u64)?;
    assert_eq!(read, [8, 0, 0]);
    Ok(())
}
