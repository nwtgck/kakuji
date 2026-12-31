use super::*;

const RAM: u64 = 0x4000_0000;
const BASE: u64 = 0x0a00_0000;
const AVAIL: usize = 80;
const USED: usize = 112;
const HEADER: usize = 160;
const STATUS: usize = 200;
const DATA: usize = 256;

fn descriptor(memory: &mut [u8], idx: usize, addr: u64, len: u32, flags: u16, next: u16) {
    let d = &mut memory[16 * idx..16 * (idx + 1)];
    d[..8].copy_from_slice(&addr.to_le_bytes());
    d[8..12].copy_from_slice(&len.to_le_bytes());
    d[12..14].copy_from_slice(&flags.to_le_bytes());
    d[14..].copy_from_slice(&next.to_le_bytes());
}

fn queue() -> (Transport<1>, Ram) {
    let mut data = vec![0; 1024];
    descriptor(&mut data, 0, RAM + HEADER as u64, 16, NEXT, 1);
    descriptor(&mut data, 1, RAM + DATA as u64, 512, NEXT | WRITE, 2);
    descriptor(&mut data, 2, RAM + STATUS as u64, 1, WRITE, 0);
    data[STATUS] = 255;
    data[AVAIL + 2] = 1;
    let q = Queue {
        size: 4,
        ready: true,
        desc: RAM,
        avail: RAM + AVAIL as u64,
        used: RAM + USED as u64,
        seen: 0,
    };
    let bus = Transport {
        status: 15,
        queues: [q],
        ..Default::default()
    };
    let mut ram = Ram::new(data.len());
    ram.write(0, &data).unwrap();
    (bus, ram)
}

fn fixture() -> (Block, Ram) {
    let (bus, ram) = queue();
    let block = Block {
        #[cfg(kakuji_probe)]
        file: Storage::Raw(File::open("linux.bin").unwrap()),
        #[cfg(not(kakuji_probe))]
        file: Storage::Image(crate::image::disk::test_disk()),
        sectors: SectorCount::from_raw(1),
        bus,
        reads: 0,
        bytes: 0,
    };
    (block, ram)
}

fn kick(disk: &mut Block, bytes: &mut Ram) -> Result<(), Stop> {
    disk.access(BASE + 0x50, 4, Some(0), RAM, bytes).map(|_| ())
}

#[test]
fn read_completes_once_and_acknowledging_drops_the_line() {
    let (mut disk, mut data) = fixture();
    let mut sector = [0; 512];
    disk.file
        .read_exact_at(&mut sector, DiskByteOffset::from_raw(0))
        .unwrap();
    kick(&mut disk, &mut data).unwrap();
    assert_eq!(&data.window(0).unwrap()[DATA..DATA + 512], sector);
    assert_eq!(data.window(0).unwrap()[STATUS], 0);
    assert_eq!(data.window(0).unwrap()[USED + 2], 1);
    assert_eq!(
        &data.window(0).unwrap()[USED + 8..USED + 12],
        513u32.to_le_bytes()
    );
    assert!(disk.irq());
    disk.access(BASE + 0x64, 4, Some(1), RAM, &mut data)
        .unwrap();
    assert!(!disk.irq());
    kick(&mut disk, &mut data).unwrap();
    assert!(!disk.irq());
    assert_eq!(disk.reads, 1);
}

#[test]
fn sector_read_can_cross_a_ram_mapping_boundary() {
    use super::super::ram::REGION;
    let (mut disk, initial) = fixture();
    let mut ram = Ram::new(2 * REGION);
    ram.write(0, initial.window(0).unwrap()).unwrap();
    let start = REGION - 256;
    ram.write(start - 1, &[0xab; 514]).unwrap();
    descriptor(
        ram.window_mut(0).unwrap(),
        1,
        RAM + start as u64,
        512,
        NEXT | WRITE,
        2,
    );
    let mut sector = [0; 512];
    disk.file
        .read_exact_at(&mut sector, DiskByteOffset::from_raw(0))
        .unwrap();
    kick(&mut disk, &mut ram).unwrap();
    assert_eq!(ram.read(start..start + 512).as_ref(), sector);
    assert_eq!(ram.window(start - 1).unwrap()[0], 0xab);
    assert_eq!(ram.window(start + 512).unwrap()[0], 0xab);
    assert_eq!(ram.window(STATUS).unwrap()[0], 0);
    assert_eq!(disk.reads, 1);
}

#[test]
fn out_of_range_and_unsupported_requests_complete_as_guest_errors() {
    for (op, sector, status) in [(0, 1, 1), (1, 0, 2)] {
        let (mut disk, mut data) = fixture();
        data.window_mut(0).unwrap()[HEADER] = op;
        data.window_mut(0).unwrap()[HEADER + 8] = sector;
        kick(&mut disk, &mut data).unwrap();
        assert_eq!(data.window(0).unwrap()[STATUS], status);
        assert_eq!(disk.reads, 0);
        assert_eq!(data.window(0).unwrap()[USED + 2], 1);
        assert!(data.window(0).unwrap()[DATA..].iter().all(|&x| x == 0));
    }
}

#[test]
fn sector_ranges_are_checked_before_converting_to_byte_offsets() {
    let bytes = u64::MAX - (SECTOR - 1);
    let capacity = SectorCount::from_bytes(bytes);
    let start = SectorIndex::from_raw(bytes / SECTOR - 3);
    assert_eq!(
        capacity.checked_offset(start, SectorCount::from_raw(3)),
        Some(DiskByteOffset::from_raw(bytes - 3 * SECTOR))
    );
    assert_eq!(
        capacity.checked_offset(start, SectorCount::from_raw(4)),
        None
    );
    assert_eq!(
        capacity.checked_offset(SectorIndex::from_raw(u64::MAX), SectorCount::from_raw(1)),
        None
    );
}

#[test]
fn malformed_chains_do_not_change_buffers_or_advance_the_queue() {
    for (idx, addr, len, flags, next) in [
        (1, RAM + DATA as u64, 512, NEXT | WRITE, 0),
        (1, RAM - 1, 512, NEXT | WRITE, 2),
        (2, RAM + 1024, 1, WRITE, 0),
        (2, RAM + STATUS as u64, 1, 0, 0),
    ] {
        let (mut disk, mut data) = fixture();
        descriptor(data.window_mut(0).unwrap(), idx, addr, len, flags, next);
        let before = data.window(0).unwrap().to_vec();
        assert!(matches!(
            kick(&mut disk, &mut data),
            Err(Stop::Physical(_) | Stop::Queue(_))
        ));
        assert_eq!(data.window(0).unwrap(), before);
        assert!(!disk.irq());
        assert_eq!(disk.bus.queues[0].seen, 0);
    }
}

#[test]
fn transfer_limits_are_advertised_before_the_driver_chooses_segment_sizes() {
    let (mut disk, mut data) = fixture();
    let mut read = |off| disk.access(BASE + off, 4, None, RAM, &mut data).unwrap();
    assert_eq!(read(0x10) & 0x26, 0x26);
    assert_eq!(read(0x108) * read(0x10c), MAX_TRANSFER as u32);
}

#[test]
fn topology_reports_physical_blocks_and_a_single_segment_as_optimal() {
    let (mut disk, mut data) = fixture();
    let mut read = |offset, size| disk.access(BASE + offset, size, None, RAM, &mut data);
    let topology = (1 << 6) | (1 << 10);
    assert_eq!(read(0x10, 4).unwrap() & topology, topology);
    let logical = read(0x114, 4).unwrap();
    assert_eq!(logical, 512);
    assert_eq!(logical << read(0x118, 1).unwrap(), 4096);
    assert_eq!(read(0x119, 1).unwrap(), 0);
    assert_eq!(logical * read(0x11a, 2).unwrap(), 4096);
    assert_eq!(logical * read(0x11c, 4).unwrap(), read(0x108, 4).unwrap());
    assert!(matches!(read(0x11c, 1), Err(Stop::Device(_))));
    assert_eq!(disk.reads, 0);
    assert!(!disk.irq());
}

#[cfg(not(kakuji_probe))]
mod scratch {
    use super::*;

    const SCRATCH: u64 = 0x0a00_4000;
    const SIZE: usize = 3 * 4096;

    fn setup() -> (Block, Ram, File) {
        let file = tempfile::tempfile().unwrap();
        file.set_len(SIZE as u64).unwrap();
        let mut disk = Block::writable(file.try_clone().unwrap(), false).unwrap();
        let (bus, ram) = queue();
        disk.bus = bus;
        (disk, ram, file)
    }

    #[test]
    fn only_persisted_writable_disks_offer_flush() -> anyhow::Result<()> {
        let file = tempfile::tempfile()?;
        file.set_len(SIZE as u64)?;
        for (mut disk, flush) in [
            (Block::open(file.try_clone()?)?, false),
            (Block::writable(file.try_clone()?, false)?, false),
            (Block::writable(file, true)?, true),
        ] {
            let (bus, mut ram) = queue();
            disk.bus = bus;
            assert_eq!(disk.file.features() & FLUSH != 0, flush);
            let data = ram.window_mut(0).unwrap();
            data[HEADER] = T_FLUSH as u8;
            descriptor(data, 0, RAM + HEADER as u64, 16, NEXT, 2);
            kick(&mut disk, &mut ram).unwrap();
            assert_eq!(ram.window(STATUS).unwrap()[0], if flush { 0 } else { 2 });
        }
        Ok(())
    }

    #[test]
    fn raw_sources_reject_writes_even_with_a_writable_descriptor() -> anyhow::Result<()> {
        let file = tempfile::tempfile()?;
        file.write_all_at(&[42; 512], 0)?;
        let mut disk = Block::open(file.try_clone()?)?;
        let (bus, mut ram) = queue();
        disk.bus = bus;
        assert_eq!(disk.file.features(), FEATURES | READ_ONLY);
        let data = ram.window_mut(0).unwrap();
        data[HEADER] = T_OUT as u8;
        descriptor(data, 1, RAM + DATA as u64, 512, NEXT, 2);
        kick(&mut disk, &mut ram).unwrap();
        assert_eq!(ram.window(STATUS).unwrap()[0], 2);
        let mut sector = [0; 512];
        file.read_exact_at(&mut sector, 0)?;
        assert_eq!(sector, [42; 512]);
        Ok(())
    }

    #[test]
    fn scratch_writes_and_reads_across_ram_regions() {
        use super::super::super::ram::REGION;
        let (mut disk, initial, file) = setup();
        let mut ram = Ram::new(2 * REGION);
        ram.write(0, initial.window(0).unwrap()).unwrap();
        assert_eq!(
            disk.access(SCRATCH + 0x10, 4, None, RAM, &mut ram).unwrap() & READ_ONLY,
            0
        );
        assert_eq!(
            disk.access(SCRATCH + 0x100, 4, None, RAM, &mut ram)
                .unwrap(),
            SIZE as u32 / 512
        );

        let start = REGION - 123;
        let source = [0xa5; 512];
        ram.write(start, &source).unwrap();
        let data = ram.window_mut(0).unwrap();
        data[HEADER] = T_OUT as u8;
        data[HEADER + 8] = 8;
        descriptor(data, 1, RAM + start as u64, 512, NEXT, 2);
        kick(&mut disk, &mut ram).unwrap();
        assert_eq!(ram.window(STATUS).unwrap()[0], 0);
        assert_eq!(ram.read(USED + 8..USED + 12).as_ref(), 1u32.to_le_bytes());
        let mut sector = [0; 512];
        file.read_exact_at(&mut sector, 4096).unwrap();
        assert_eq!(sector, source);

        ram.write(start, &[0; 512]).unwrap();
        let data = ram.window_mut(0).unwrap();
        data[AVAIL + 2] = 2;
        data[HEADER] = T_IN as u8;
        descriptor(data, 1, RAM + start as u64, 512, NEXT | WRITE, 2);
        kick(&mut disk, &mut ram).unwrap();
        assert_eq!(ram.window(STATUS).unwrap()[0], 0);
        assert_eq!(ram.read(start..start + 512).as_ref(), source);
    }

    #[test]
    fn invalid_writes_never_extend_the_host_file() {
        for sector in [SIZE as u64 / SECTOR, u64::MAX] {
            let (mut disk, mut ram, file) = setup();
            let data = ram.window_mut(0).unwrap();
            data[HEADER] = T_OUT as u8;
            data[HEADER + 8..HEADER + 16].copy_from_slice(&sector.to_le_bytes());
            descriptor(data, 1, RAM + DATA as u64, 512, NEXT, 2);
            kick(&mut disk, &mut ram).unwrap();
            assert_eq!(ram.window(STATUS).unwrap()[0], 1);
            assert_eq!(file.metadata().unwrap().len(), SIZE as u64);
        }
    }

    #[test]
    fn discard_obeys_the_advertised_granularity_and_capacity() {
        for (start, count, expected) in [
            (8, 8, 0),
            (16, 8, 0),
            (8, 16, 0),
            (7, 8, 1),
            (16, 16, 1),
            (u64::MAX, 8, 1),
        ] {
            let (mut disk, mut ram, file) = setup();
            file.write_all_at(&[0x5a; SIZE], 0).unwrap();
            let supported =
                disk.access(SCRATCH + 0x10, 4, None, RAM, &mut ram).unwrap() & DISCARD != 0;
            if supported {
                assert_eq!(
                    disk.access(SCRATCH + 0x128, 4, None, RAM, &mut ram)
                        .unwrap(),
                    1
                );
                assert_eq!(
                    disk.access(SCRATCH + 0x12c, 4, None, RAM, &mut ram)
                        .unwrap(),
                    8
                );
            }
            let data = ram.window_mut(0).unwrap();
            data[HEADER] = T_DISCARD as u8;
            descriptor(data, 1, RAM + DATA as u64, 16, NEXT, 2);
            data[DATA..DATA + 8].copy_from_slice(&start.to_le_bytes());
            data[DATA + 8..DATA + 12].copy_from_slice(&u32::to_le_bytes(count));
            kick(&mut disk, &mut ram).unwrap();
            assert_eq!(
                ram.window(STATUS).unwrap()[0],
                if supported { expected } else { 2 }
            );
            assert_eq!(file.metadata().unwrap().len(), SIZE as u64);
            let mut bytes = [0; SIZE];
            file.read_exact_at(&mut bytes, 0).unwrap();
            let mut want = [0x5a; SIZE];
            if supported && expected == 0 {
                let first = start as usize * 512;
                want[first..first + count as usize * 512].fill(0);
            }
            assert_eq!(bytes, want);
        }
    }
}
