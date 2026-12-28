use super::super::virtio::{NEXT, Queue, WRITE};
use super::*;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;

const BASE: u64 = 0x4000_0000;
const MMIO: u64 = 0x0a00_5000;
const REQUEST: usize = 0x200;
const RESPONSE: usize = 0x220;
const INFO: usize = 0x230;
const HEADER: usize = 0x280;
const STATUS: usize = 0x290;
const SAMPLES: usize = 0x300;
const PERIOD: usize = CHUNK + 128;

struct Fixture {
    device: Playback,
    ram: Ram,
}

impl Fixture {
    fn new() -> (Self, UnixDatagram) {
        let (output, listener) = UnixDatagram::pair().unwrap();
        output.set_nonblocking(true).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut device = Playback::new(OwnedFd::from(output).into());
        device.bus.status = 15;
        for (id, start) in [(CONTROL, BASE), (TX, BASE + 256)] {
            device.bus.queues[id] = Queue {
                size: 8,
                ready: true,
                desc: start,
                avail: start + 128,
                used: start + 160,
                seen: 0,
            };
        }
        let ram = Ram::new(8192);
        (Self { device, ram }, listener)
    }

    fn submit(&mut self, id: usize, buffers: &[(usize, usize, u16)]) {
        let q = &self.device.bus.queues[id];
        for (i, &(start, len, mut flags)) in buffers.iter().enumerate() {
            let mut desc = [0; 16];
            desc[..8].copy_from_slice(&(BASE + start as u64).to_le_bytes());
            desc[8..12].copy_from_slice(&(len as u32).to_le_bytes());
            if i + 1 < buffers.len() {
                flags |= NEXT;
            }
            desc[12..14].copy_from_slice(&flags.to_le_bytes());
            desc[14..].copy_from_slice(&(i as u16 + 1).to_le_bytes());
            self.ram
                .write((q.desc - BASE) as usize + 16 * i, &desc)
                .unwrap();
        }
        self.ram
            .write((q.avail - BASE) as usize + 2, &(q.seen + 1).to_le_bytes())
            .unwrap();
        self.device
            .access(MMIO + 0x50, 4, Some(id as u32), BASE, &mut self.ram)
            .unwrap();
    }

    fn command(&mut self, words: &[u32]) -> u32 {
        for (i, word) in words.iter().enumerate() {
            self.ram
                .write(REQUEST + i * 4, &word.to_le_bytes())
                .unwrap();
        }
        let buffers = [
            (REQUEST, words.len() * 4, 0),
            (RESPONSE, 4, WRITE),
            (INFO, 32, WRITE),
        ];
        self.ram.write(RESPONSE, &[0; 4]).unwrap();
        let n = if words[0] == PCM_INFO { 3 } else { 2 };
        self.submit(CONTROL, &buffers[..n]);
        u32::from_le_bytes(self.ram.dma_array(RESPONSE..RESPONSE + 4).unwrap())
    }

    fn prepare(&mut self) {
        let period = PERIOD as u32;
        let encoding = u32::from_le_bytes([2, S16, RATE_48000, 0]);
        assert_eq!(
            self.command(&[SET_PARAMS, 0, 4 * period, period, 0, encoding]),
            OK
        );
        assert_eq!(self.command(&[PREPARE, 0]), OK);
    }

    fn queue_period(&mut self) {
        // Split a frame across two descriptors.
        self.ram.write(SAMPLES, &[17; 63]).unwrap();
        self.ram.write(SAMPLES + 64, &[23; PERIOD - 63]).unwrap();
        self.submit(
            TX,
            &[
                (HEADER, 4, 0),
                (SAMPLES, 63, 0),
                (SAMPLES + 64, PERIOD - 63, 0),
                (STATUS, 8, WRITE),
            ],
        );
    }

    fn tick(&mut self) -> bool {
        // Reach a scheduled deadline without wall-clock sleeps.
        assert!(self.device.pcm.deadline.is_some());
        self.device.pcm.deadline = Some(Instant::now());
        self.device.poll(BASE, &mut self.ram).unwrap()
    }
}

#[test]
fn only_stereo_playback_can_be_selected() {
    let (mut f, _) = Fixture::new();
    for (reg, val) in [(8, 25), (0x100, 0), (0x104, 1), (0x108, 0), (0x10c, 0)] {
        assert_eq!(
            f.device
                .access(MMIO + reg, 4, None, BASE, &mut f.ram)
                .unwrap(),
            val
        );
    }
    assert_eq!(f.command(&[PCM_INFO, 0, 1, 32]), OK);
    let mut expected = [0u8; 32];
    expected[8] = 1 << 5;
    expected[16] = 1 << 7;
    expected[25..27].fill(2);
    assert_eq!(f.ram.read(INFO..INFO + 32).as_ref(), expected);
    assert_eq!(f.command(&[PCM_INFO, 1, 1, 32]), BAD_MSG);
    assert_eq!(f.command(&[SET_PARAMS, 0, 4096, 2048, 0, 0]), NOT_SUPP);
    assert_eq!(f.command(&[START, 0]), BAD_MSG);
}

#[test]
fn split_period_is_clocked_only_while_running() {
    let (mut f, listener) = Fixture::new();
    let idle = Duration::from_secs(1);
    f.prepare();
    f.queue_period();
    assert_eq!(f.device.timeout(idle), idle);
    assert_eq!(f.command(&[START, 0]), OK);
    assert!(f.device.timeout(idle) <= Duration::from_millis(10));
    let mut packet = [0; 8 + CHUNK];
    assert!(!f.tick());
    assert_eq!(listener.recv(&mut packet).unwrap(), packet.len());
    assert_eq!(&packet[..8], &[0; 8]);
    assert_eq!(&packet[8..71], &[17; 63]);
    assert_eq!(&packet[71..], &[23; CHUNK - 63]);
    assert_eq!(f.device.bus.queues[TX].seen, 0);

    assert_eq!(f.command(&[STOP, 0]), OK);
    assert_eq!(f.device.timeout(idle), idle);
    assert_eq!(f.command(&[START, 0]), OK);
    assert!(f.tick());
    assert_eq!(listener.recv(&mut packet).unwrap(), 8 + PERIOD - CHUNK);
    assert_eq!(packet[..8], 480u64.to_le_bytes());
    assert_eq!(&packet[8..8 + PERIOD - CHUNK], &[23; PERIOD - CHUNK]);
    assert_eq!(f.device.bus.queues[TX].seen, 1);
    assert_eq!(
        f.ram.read(STATUS..STATUS + 8).as_ref(),
        u64::from(OK).to_le_bytes()
    );
    assert_eq!(f.device.timeout(idle), idle);
    f.queue_period();
    assert_eq!(f.command(&[STOP, 0]), OK);
    assert_eq!(f.command(&[RELEASE, 0]), OK);
    assert_eq!(f.device.bus.queues[TX].seen, 2);
    assert!(listener.recv(&mut packet).is_err());
}

#[test]
fn stalled_or_disconnected_receivers_cannot_delay_completion() {
    let (mut f, listener) = Fixture::new();
    f.prepare();
    assert_eq!(f.command(&[START, 0]), OK);
    // Saturate the datagram buffer without relying on its platform size.
    assert!((0..4096).any(|_| f.device.output.write(&[0; 8 + CHUNK]).is_err()));
    f.queue_period();
    assert!(!f.tick());
    assert!(f.tick());
    assert_eq!(f.device.position, 512);
    assert_eq!(f.device.bus.queues[TX].seen, 1);
    drop(listener);
    f.queue_period();
    assert!(!f.tick());
    assert!(f.tick());
    assert_eq!(f.device.position, 1024);
    assert_eq!(f.device.bus.queues[TX].seen, 2);
    assert!(f.device.pcm.deadline.is_none());
}
