// Exercises the actual transport, split rings, RAM and software IRQ distributor.
use super::super::Stop;
use super::super::interrupt::Distributor;
use super::super::ram::{REGION, Ram};
use super::super::virtio::{Memory, NEXT, QueueError, WRITE};
use super::{
    BATCH, Enqueue, Ethernet, F_STATUS, FEATURES, HEADER, LIMIT, MAX_FRAME, RX, Receive, TX,
    Transmit,
};

const IO: u64 = 0x0a00_6000;
const IRQ: u32 = 54;
const BASE: u64 = 0x1_4000_0000; // exercise both address halves
const A: usize = 0x4000;
const B: usize = 0x8000;
const LEN: usize = 2 * REGION;

fn desc(q: usize) -> usize {
    q * 0x2000
}
fn avail(q: usize) -> usize {
    desc(q) + 0x800
}
fn used(q: usize) -> usize {
    desc(q) + 0xa00
}

struct Guest {
    nic: Ethernet,
    ram: Ram,
}

impl Guest {
    fn new(id: u8) -> Self {
        Self {
            nic: Ethernet::new([2, 1, 2, 3, 4, id], 1500),
            ram: Ram::new(LEN),
        }
    }

    fn running(id: u8) -> Self {
        let mut g = Self::new(id);
        g.setup(LIMIT, FEATURES[0]);
        assert!(g.nic.connect());
        assert_eq!(g.read(0x60), 2);
        g.write(0x64, 2);
        g
    }

    fn read(&mut self, reg: u64) -> u32 {
        self.nic.access(IO + reg, 4, None).unwrap()
    }

    fn write(&mut self, reg: u64, val: u32) {
        assert_eq!(self.nic.access(IO + reg, 4, Some(val)).unwrap(), 0);
    }

    fn setup(&mut self, size: u16, features: u32) {
        self.write(0x70, 0);
        self.write(0x70, 1);
        self.write(0x70, 3);
        self.write(0x24, 1);
        self.write(0x20, 1);
        self.write(0x24, 0);
        self.write(0x20, features);
        self.write(0x70, 11);
        assert_eq!(self.read(0x70), 11);
        for q in [RX, TX] {
            self.write(0x30, q as u32);
            self.write(0x38, u32::from(size));
            for (reg, offset) in [(0x80, desc(q)), (0x90, avail(q)), (0xa0, used(q))] {
                let address = BASE + offset as u64;
                self.write(reg, address as u32);
                self.write(reg + 4, (address >> 32) as u32);
            }
            self.write(0x44, 1);
        }
        self.write(0x70, 15);
    }

    fn descriptor(&mut self, q: usize, idx: u16, offset: usize, len: usize, flags: u16, next: u16) {
        let addr = desc(q) + usize::from(idx) * 16;
        self.ram
            .write(addr, &(BASE + offset as u64).to_le_bytes())
            .unwrap();
        self.ram
            .write(addr + 8, &(len as u32).to_le_bytes())
            .unwrap();
        self.ram.write(addr + 12, &flags.to_le_bytes()).unwrap();
        self.ram.write(addr + 14, &next.to_le_bytes()).unwrap();
    }

    fn chain(&mut self, q: usize, parts: &[(usize, usize)]) {
        for (i, &(offset, len)) in parts.iter().enumerate() {
            let mut flags = if q == RX { WRITE } else { 0 };
            if i + 1 < parts.len() {
                flags |= NEXT;
            }
            self.descriptor(q, i as u16, offset, len, flags, i as u16 + 1);
        }
        self.offer(q, 0);
    }

    fn word(&self, addr: usize) -> u16 {
        u16::from_le_bytes(self.ram.dma_array(addr..addr + 2).unwrap())
    }

    fn offer(&mut self, q: usize, head: u16) {
        let n = self.word(avail(q) + 2);
        let slot = n % self.nic.bus.queues[q].size;
        self.ram
            .write(avail(q) + 4 + usize::from(slot) * 2, &head.to_le_bytes())
            .unwrap();
        self.ram
            .write(avail(q) + 2, &n.wrapping_add(1).to_le_bytes())
            .unwrap();
        self.write(0x50, q as u32);
    }

    fn completion(&self, q: usize, slot: usize) -> (u32, u32) {
        let i = used(q) + 4 + 8 * slot;
        (
            u32::from_le_bytes(self.ram.dma_array(i..i + 4).unwrap()),
            u32::from_le_bytes(self.ram.dma_array(i + 4..i + 8).unwrap()),
        )
    }

    fn receive(&mut self, data: &[u8]) -> Result<Receive, Stop> {
        self.nic.receive(
            &mut Memory {
                base: BASE,
                data: &mut self.ram,
            },
            data,
        )
    }

    fn credit(&mut self) -> bool {
        self.nic
            .wants_receive(&Memory {
                base: BASE,
                data: &mut self.ram,
            })
            .unwrap()
    }

    fn transmit(&mut self, f: impl FnMut(&[u8]) -> Enqueue) -> Result<Transmit, Stop> {
        self.nic.transmit(
            &mut Memory {
                base: BASE,
                data: &mut self.ram,
            },
            f,
        )
    }
}

#[test]
fn mmio_features_and_read_only_config_use_linux_widths() {
    let mut g = Guest::new(5);
    assert_eq!(g.read(0), 0x74726976);
    assert_eq!(g.read(4), 2);
    assert_eq!(g.read(8), 1);
    assert_eq!(g.read(0x10), 0x10028);
    g.write(0x14, 1);
    assert_eq!(g.read(0x10), 1);
    g.write(0x14, 2);
    assert_eq!(g.read(0x10), 0);
    for (i, b) in [2, 1, 2, 3, 4, 5].into_iter().enumerate() {
        assert_eq!(g.nic.access(IO + 0x100 + i as u64, 1, None).unwrap(), b);
    }
    assert_eq!(g.read(0x100), 0x03020102);
    assert_eq!(g.nic.access(IO + 0x106, 2, None).unwrap(), 0);
    assert_eq!(g.nic.access(IO + 0x10a, 2, None).unwrap(), 1500);
    for (off, bytes, write) in [
        (0x100, 1, Some(1)),
        (0x101, 2, None),
        (0x10c, 4, None),
        (0x100, 8, None),
        (0x60, 1, None),
    ] {
        assert!(matches!(
            g.nic.access(IO + off, bytes, write),
            Err(Stop::Device(_))
        ));
    }
    assert_eq!(g.read(0x34), 128);
    g.write(0x30, 2);
    assert_eq!(g.read(0x34), 0);
    for (off, val) in [(0x38, 128), (0x50, 2), (0x44, 1)] {
        assert!(matches!(
            g.nic.access(IO + off, 4, Some(val)),
            Err(Stop::Device(_))
        ));
    }
    g.write(0x30, 1);
    for size in [0, 3, 256] {
        assert!(matches!(
            g.nic.access(IO + 0x38, 4, Some(size)),
            Err(Stop::Device(_))
        ));
    }
}

#[test]
fn unnegotiated_features_cannot_activate_dma() {
    for (lo, hi) in [
        (FEATURES[0], 0),
        (FEATURES[0] | 1, 1),
        (FEATURES[0] | 1 << 15, 1),
    ] {
        let mut g = Guest::running(1);
        g.write(0x70, 0);
        g.write(0x24, 1);
        g.write(0x20, hi);
        g.write(0x24, 0);
        g.write(0x20, lo);
        g.write(0x70, 15);
        assert_eq!(g.read(0x70) & 8, 0);
        g.write(0x44, 1);
        assert!(!g.credit());
        assert_eq!(g.receive(&[1; 64]).unwrap(), Receive::NoBuffer);
    }
}

#[test]
fn linux_split_headers_and_vlan_frame_cross_both_ram_boundaries() {
    let mut a = Guest::running(1);
    let mut b = Guest::running(2);
    let mut frame: Vec<u8> = (0..MAX_FRAME).map(|i| i as u8).collect();
    frame[12..14].copy_from_slice(&[0x81, 0x00]);
    let mut packet = vec![0; HEADER];
    packet[10..].fill(0xab); // num_buffers is unused on TX
    packet.extend_from_slice(&frame);
    a.ram.write(A, &packet[..7]).unwrap();
    a.ram.write(REGION - 9, &packet[7..]).unwrap();
    a.chain(TX, &[(A, 7), (REGION - 9, packet.len() - 7)]);
    b.ram.write(B, &[0xee; 8]).unwrap();
    b.ram.write(REGION - 13, &[0xee; 1600]).unwrap();
    b.chain(RX, &[(B, 5), (B + 5, 0), (REGION - 13, 1600)]);
    assert!(b.credit());
    let mut delivered = 0;
    let tx = a
        .transmit(|bytes| {
            assert_eq!(bytes, frame);
            assert_eq!(b.receive(bytes).unwrap(), Receive::Delivered);
            delivered += 1;
            Enqueue::Accepted
        })
        .unwrap();
    assert_eq!(tx, Transmit::Idle);
    assert_eq!(delivered, 1);
    assert_eq!(a.completion(TX, 0), (0, 0));
    assert_eq!(a.word(used(TX) + 2), 1);
    assert_eq!(b.completion(RX, 0), (0, packet.len() as u32));
    assert_eq!(b.word(used(RX) + 2), 1);
    assert_eq!(&*b.ram.read(B..B + 6), &[0, 0, 0, 0, 0, 0xee]);
    assert_eq!(&*b.ram.read(REGION - 13..REGION - 6), &[0; 7]);
    assert_eq!(&*b.ram.read(REGION - 6..REGION - 6 + frame.len()), frame);
    assert_eq!(b.ram.window(REGION - 6 + frame.len()).unwrap()[0], 0xee);
    assert!(!b.credit());
    assert!(a.nic.irq() && b.nic.irq());
}

#[test]
fn full_wire_retains_one_snapshot_and_reverse_rx_still_runs() {
    let mut g = Guest::running(3);
    for id in 0..2 {
        let start = A + usize::from(id) * 128;
        g.ram.write(start + HEADER, &[id as u8 + 7; 60]).unwrap();
        g.descriptor(TX, id, start, HEADER + 60, 0, 0);
        g.offer(TX, id);
    }
    assert_eq!(
        g.transmit(|_| Enqueue::Full).unwrap(),
        Transmit::WaitWritable
    );
    assert_eq!(g.word(used(TX) + 2), 1);
    g.ram.write(A + HEADER, &[9; 60]).unwrap();
    assert_eq!(
        g.transmit(|_| Enqueue::Full).unwrap(),
        Transmit::WaitWritable
    );
    assert_eq!(g.word(used(TX) + 2), 1);
    g.chain(RX, &[(B, 256)]);
    assert_eq!(g.receive(&[4; 42]).unwrap(), Receive::Delivered);
    let mut sent = Vec::new();
    assert_eq!(
        g.transmit(|bytes| {
            sent.push(bytes.to_vec());
            Enqueue::Accepted
        })
        .unwrap(),
        Transmit::Idle
    );
    assert_eq!(sent, [vec![7; 60], vec![8; 60]]);
    assert_eq!(g.word(used(TX) + 2), 2);
    assert_eq!(g.completion(TX, 1), (1, 0));
    assert_eq!(g.transmit(|_| panic!()).unwrap(), Transmit::Idle);
}

#[test]
fn down_is_terminal_even_across_driver_reset() {
    let mut g = Guest::running(4);
    g.chain(TX, &[(A, 80)]);
    g.chain(RX, &[(B, 256)]);
    assert_eq!(
        g.transmit(|_| Enqueue::Full).unwrap(),
        Transmit::WaitWritable
    );
    g.nic.disconnect();
    g.nic.disconnect();
    assert_eq!(g.read(0xfc), 2);
    assert_eq!(g.nic.access(IO + 0x106, 2, None).unwrap(), 0);
    assert!(!g.credit());
    assert_eq!(g.receive(&[1; 64]).unwrap(), Receive::Dropped);
    assert_eq!(g.word(used(RX) + 2), 0);
    assert_eq!(g.read(0x60), 3);
    g.offer(TX, 0);
    assert_eq!(g.transmit(|_| panic!()).unwrap(), Transmit::Idle);
    assert_eq!(g.word(used(TX) + 2), 2);
    g.write(0x70, 0);
    assert!(!g.nic.irq());
    assert!(!g.nic.connect());
    assert_eq!(g.read(0x44), 0);
}

#[test]
fn enqueue_disconnect_drops_the_pending_copy_and_drains_remaining_descriptors() {
    let mut g = Guest::running(1);
    g.chain(TX, &[(A, 80)]);
    g.descriptor(TX, 1, B, 80, 0, 0);
    g.offer(TX, 1);
    assert_eq!(
        g.transmit(|_| Enqueue::Disconnected).unwrap(),
        Transmit::Reschedule
    );
    assert_eq!(g.transmit(|_| panic!()).unwrap(), Transmit::Idle);
    assert_eq!(g.word(used(TX) + 2), 2);
    assert_eq!(g.read(0x60), 3);
    assert!(!g.nic.connect());
}

#[test]
fn driver_reset_forgets_unsent_bytes_and_keeps_the_physical_carrier() {
    let mut g = Guest::running(1);
    g.chain(TX, &[(A, 80)]);
    assert_eq!(
        g.transmit(|_| Enqueue::Full).unwrap(),
        Transmit::WaitWritable
    );
    g.write(0x70, 0);
    assert!(!g.nic.irq());
    assert_eq!(g.read(0x70), 0);
    assert_eq!(g.nic.access(IO + 0x106, 2, None).unwrap(), 1);
    assert_eq!(g.transmit(|_| panic!()).unwrap(), Transmit::Idle);
    g.ram = Ram::new(LEN);
    g.setup(4, FEATURES[0]);
    assert_eq!(g.transmit(|_| panic!()).unwrap(), Transmit::Idle);
}

#[test]
fn device_irq_reaches_gic_54_and_partial_ack_keeps_the_other_cause_asserted() {
    for first in [1, 2] {
        let mut g = Guest::running(5);
        let mut gic = Distributor::new();
        let dist = 0x0800_0000;
        let cpu = 0x0801_0000;
        for (addr, val) in [
            (dist, 1),
            (cpu, 1),
            (cpu + 4, 255),
            (dist + 0x104, 1 << (IRQ - 32)),
        ] {
            gic.access(addr, 4, Some(val), 0).unwrap();
        }
        g.chain(RX, &[(A, 80)]);
        assert_eq!(g.receive(&[3; 64]).unwrap(), Receive::Delivered);
        g.nic.disconnect();
        gic.set_line(super::FIRST_IRQ, g.nic.irq());
        assert_eq!(g.read(0x60), 3);
        assert_eq!(gic.access(cpu + 12, 4, None, 0).unwrap(), IRQ);
        g.write(0x64, first);
        gic.set_line(super::FIRST_IRQ, g.nic.irq());
        gic.access(cpu + 16, 4, Some(IRQ), 0).unwrap();
        assert_eq!(g.read(0x60), 3 ^ first);
        assert_eq!(gic.pending(0), Some(IRQ));
        g.write(0x64, 3 ^ first);
        gic.set_line(super::FIRST_IRQ, g.nic.irq());
        assert_eq!(gic.pending(0), None);
    }
}

#[test]
fn no_interrupt_flags_suppress_completions_only() {
    let mut g = Guest::running(1);
    for q in [RX, TX] {
        g.ram.write(avail(q), &[1, 0]).unwrap();
    }
    g.chain(RX, &[(A, 128)]);
    g.chain(TX, &[(B, 128)]);
    assert_eq!(g.transmit(|_| Enqueue::Accepted).unwrap(), Transmit::Idle);
    assert_eq!(g.receive(&[3; 14]).unwrap(), Receive::Delivered);
    assert!(!g.nic.irq());
    g.nic.disconnect();
    assert_eq!(g.read(0x60), 2);
}

#[test]
fn carrier_notification_requires_status_feature_and_ready_driver() {
    let mut g = Guest::new(1);
    assert!(g.nic.connect());
    assert!(!g.nic.irq());
    assert_eq!(g.read(0xfc), 1);
    g.setup(8, FEATURES[0] & !F_STATUS);
    g.nic.disconnect();
    assert_eq!(g.read(0xfc), 2);
    assert!(!g.nic.irq());
}

#[test]
fn no_rx_credit_or_invalid_peer_size_never_touches_guest_memory() {
    let mut g = Guest::running(1);
    assert_eq!(g.receive(&[1; 14]).unwrap(), Receive::NoBuffer);
    assert!(!g.credit());
    g.chain(RX, &[(A, 2048)]);
    for n in [0, 13, MAX_FRAME + 1, 65535] {
        assert_eq!(g.receive(&vec![1; n]).unwrap(), Receive::Dropped);
    }
    assert_eq!(g.word(used(RX) + 2), 0);
    assert_eq!(g.word(A), 0);
    assert!(!g.nic.irq());
    assert!(g.credit());
    assert_eq!(g.receive(&[2; 14]).unwrap(), Receive::Delivered);
    assert_eq!(g.receive(&[4; 14]).unwrap(), Receive::NoBuffer);
    assert_eq!(g.completion(RX, 0), (0, 26));
    assert_eq!(g.word(A + HEADER), 0x0202);
}

#[test]
fn malformed_rx_chains_never_write_even_the_first_segment() {
    for (offset, n, flags) in [
        (B, 32, 0),
        (B, 32, WRITE | NEXT),
        (B, 32, WRITE | 4),
        (LEN - 1, 32, WRITE),
    ] {
        let mut g = Guest::running(1);
        g.ram.write(A, &[0xa5; 20]).unwrap();
        g.descriptor(RX, 0, A, 20, WRITE | NEXT, 1);
        g.descriptor(RX, 1, offset, n, flags, 0);
        g.offer(RX, 0);
        let before = g.ram.read(0..LEN).into_owned();
        assert!(matches!(
            g.receive(&[5; 14]),
            Err(Stop::Queue(_) | Stop::Physical(_))
        ));
        assert_eq!(g.ram.read(0..LEN).as_ref(), before);
        assert!(!g.nic.irq());
    }
}

#[test]
fn invalid_tx_descriptor_never_reaches_wire_or_used_ring() {
    for (offset, n, flags) in [(A, 80, WRITE), (A, 80, NEXT), (A, 80, 4), (LEN, 1, 0)] {
        let mut g = Guest::running(1);
        g.descriptor(TX, 0, offset, n, flags, 0);
        g.offer(TX, 0);
        assert!(matches!(
            g.transmit(|_| panic!()),
            Err(Stop::Queue(_) | Stop::Physical(_))
        ));
        assert_eq!(g.word(used(TX) + 2), 0);
        assert!(!g.nic.irq());
    }
}

#[test]
fn malformed_tx_frame_size_or_offload_request_is_completed_and_dropped() {
    for (n, flags, gso) in [
        (0, 0, 0),
        (HEADER + 13, 0, 0),
        (HEADER + MAX_FRAME + 1, 0, 0),
        (80, 1, 0),
        (80, 0, 1),
    ] {
        let mut g = Guest::running(1);
        g.ram.write(A, &[flags, gso]).unwrap();
        g.chain(TX, &[(A, n)]);
        assert_eq!(g.transmit(|_| panic!()).unwrap(), Transmit::Idle);
        assert_eq!(g.word(used(TX) + 2), 1);
        assert_eq!(g.completion(TX, 0), (0, 0));
    }
}

#[test]
fn overrun_and_invalid_head_are_detected_before_dma() {
    let mut g = Guest::running(1);
    g.offer(RX, LIMIT);
    assert!(matches!(
        g.receive(&[1; 20]),
        Err(Stop::Queue(QueueError::InvalidChain))
    ));
    g.ram
        .write(avail(RX) + 2, &(LIMIT + 1).to_le_bytes())
        .unwrap();
    assert!(matches!(
        g.receive(&[1; 20]),
        Err(Stop::Queue(QueueError::Overrun))
    ));
    assert_eq!(g.word(used(RX) + 2), 0);
    assert!(!g.nic.irq());
}

#[test]
fn full_ring_yields_between_batches_without_requiring_another_kick() {
    let mut g = Guest::running(1);
    for i in 0..LIMIT {
        let offset = A + usize::from(i) * 32;
        g.ram.write(offset + HEADER, &[i as u8; 14]).unwrap();
        g.descriptor(TX, i, offset, 26, 0, 0);
        g.offer(TX, i);
    }
    let mut sent = 0;
    for _ in 0..usize::from(LIMIT) / BATCH {
        let before = sent;
        let progress = g
            .transmit(|f| {
                assert_eq!(f, &[sent as u8; 14]);
                sent += 1;
                Enqueue::Accepted
            })
            .unwrap();
        assert_eq!(progress, Transmit::Reschedule);
        assert_eq!(sent - before, BATCH);
    }
    assert_eq!(g.transmit(|_| panic!()).unwrap(), Transmit::Idle);
    assert_eq!(g.word(used(TX) + 2), LIMIT);
    assert_eq!(g.completion(TX, 127), (127, 0));
}

#[test]
fn last_descriptor_bit_and_wrapping_indices() {
    let mut g = Guest::running(1);
    for i in 0..LIMIT {
        g.descriptor(
            RX,
            i,
            A + usize::from(i),
            1,
            if i < 127 { WRITE | NEXT } else { WRITE },
            i + 1,
        );
    }
    g.nic.bus.queues[RX].seen = u16::MAX;
    for addr in [avail(RX), used(RX)] {
        g.ram.write(addr + 2, &u16::MAX.to_le_bytes()).unwrap();
    }
    g.offer(RX, 0);
    assert_eq!(g.receive(&[3; 116]).unwrap(), Receive::Delivered);
    assert_eq!(g.word(used(RX) + 2), 0);
    assert_eq!(g.completion(RX, 127), (0, 128));
    assert_eq!(g.ram.window(A + 127).unwrap()[0], 3);
    assert!(!g.credit());
    g.offer(RX, 0);
    assert_eq!(g.receive(&[5; 14]).unwrap(), Receive::Delivered);
    assert_eq!(g.word(used(RX) + 2), 1);
    assert_eq!(g.completion(RX, 0), (0, 26));
}

#[test]
fn short_rx_buffer_drops_only_that_frame() {
    let mut guest = Guest::running(1);
    guest.chain(RX, &[(A, 20)]);
    assert_eq!(guest.receive(&[3; 42]).unwrap(), Receive::Dropped);
    assert_eq!(guest.word(used(RX) + 2), 1);
    assert_eq!(guest.completion(RX, 0), (0, 0));
    assert_eq!(guest.word(A), 0);
    guest.chain(RX, &[(B, 128)]);
    assert_eq!(guest.receive(&[3; 42]).unwrap(), Receive::Delivered);
    assert_eq!(guest.completion(RX, 1), (0, 54));
}
