use super::super::ram::REGION;
use super::super::virtio::{NEXT, Queue, WRITE};
use super::*;

const BASE: u64 = 0x4000_0000;
const MMIO: u64 = 0x0a00_2000;
const AVAIL: usize = 64;
const USED: usize = 96;

fn descriptor(ram: &mut Ram, index: usize, start: usize, flags: u16) {
    let mut desc = [0; 16];
    desc[..8].copy_from_slice(&(BASE + start as u64).to_le_bytes());
    desc[8..12].copy_from_slice(&(REGION as u32).to_le_bytes());
    desc[12..14].copy_from_slice(&flags.to_le_bytes());
    desc[14..].copy_from_slice(&1u16.to_le_bytes());
    ram.write(index * 16, &desc).unwrap();
}

fn fixture() -> (Balloon, Ram) {
    let mut balloon = Balloon::default();
    balloon.bus.status = 15;
    balloon.bus.requested = [REPORTING, 1];
    balloon.bus.queues[REPORT_QUEUE] = Queue {
        size: 4,
        ready: true,
        desc: BASE,
        avail: BASE + AVAIL as u64,
        used: BASE + USED as u64,
        seen: 0,
    };
    let mut ram = Ram::new(REGION * 4);
    ram.write(AVAIL + 2, &[1]).unwrap();
    ram.write(REGION, &[1]).unwrap();
    ram.write(2 * REGION, &[2]).unwrap();
    ram.write(3 * REGION, &[3]).unwrap();
    descriptor(&mut ram, 0, REGION, WRITE | NEXT);
    descriptor(&mut ram, 1, 3 * REGION, WRITE);
    (balloon, ram)
}

fn report(balloon: &mut Balloon, ram: &mut Ram) -> Result<u32, Stop> {
    balloon.access(MMIO + 0x50, 4, Some(REPORT_QUEUE as u32), BASE, ram)
}

#[test]
fn only_reported_ranges_are_released_before_completion() {
    let (mut balloon, mut ram) = fixture();
    assert_eq!(
        balloon
            .access(MMIO + 0x100, 4, None, BASE, &mut ram)
            .unwrap(),
        0
    );
    report(&mut balloon, &mut ram).unwrap();
    assert!(balloon.irq());
    assert_eq!(ram.read(USED + 2..USED + 4).as_ref(), [1, 0]);
    assert_eq!(ram.window(REGION).unwrap()[0], 0);
    assert_eq!(ram.window(2 * REGION).unwrap()[0], 2);
    assert_eq!(ram.window(3 * REGION).unwrap()[0], 0);
    ram.write(REGION, &[4]).unwrap();
    balloon
        .access(MMIO + 0x64, 4, Some(1), BASE, &mut ram)
        .unwrap();
    report(&mut balloon, &mut ram).unwrap();
    assert!(!balloon.irq());
    assert_eq!(ram.window(REGION).unwrap()[0], 4);
}

#[test]
fn malformed_or_unnegotiated_reports_never_discard_the_first_region() {
    for (request, offset, flags) in [
        (0, 2 * REGION, WRITE),
        (REPORTING, REGION, 0),
        (REPORTING, 4 * REGION, WRITE),
        (REPORTING, REGION, NEXT | WRITE),
    ] {
        let (mut balloon, mut ram) = fixture();
        balloon.bus.requested[0] = request;
        descriptor(&mut ram, 1, offset, flags);
        assert!(matches!(
            report(&mut balloon, &mut ram),
            Err(Stop::Queue(_) | Stop::Physical(_))
        ));
        assert_eq!(ram.window(REGION).unwrap()[0], 1);
        assert_eq!(balloon.bus.queues[REPORT_QUEUE].seen, 0);
        assert!(!balloon.irq());
    }
}
