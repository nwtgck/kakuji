use super::*;

const RAM: u64 = 0x4000_0000;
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

fn fixture() -> (Block, Ram) {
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
    let block = Block {
        #[cfg(kakuji_probe)]
        file: File::open("linux.bin").unwrap(),
        #[cfg(not(kakuji_probe))]
        file: crate::image::disk::test_disk(),
        sectors: 1,
        bus,
        reads: 0,
        bytes: 0,
    };
    let mut ram = Ram::new(data.len());
    ram.write(0, &data).unwrap();
    (block, ram)
}

fn kick(disk: &mut Block, bytes: &mut Ram) -> Result<(), Stop> {
    disk.access(BASE + 0x50, 4, Some(0), RAM, bytes).map(|_| ())
}

#[test]
fn read_completes_once_and_acknowledging_drops_the_line() {
    let (mut disk, mut data) = fixture();
    let mut sector = [0; 512];
    disk.file.read_exact_at(&mut sector, 0).unwrap();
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
    disk.file.read_exact_at(&mut sector, 0).unwrap();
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
