use super::{Enqueue, GuestNic, Link, Output, PollFlags, devices, io};
use crate::machine::ram::Ram;
use crate::machine::virtio::{Memory, WRITE};
use std::fs::File;
use std::io::{Read as _, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

const MAC: [u8; 6] = [2, 4, 6, 8, 1, 3];

fn normal(channel: File) -> GuestNic {
    GuestNic {
        mac: MAC,
        mtu: 1500,
        channel,
    }
}

#[test]
fn virtio_net_advertises_each_links_mtu_before_carrier_up() -> io::Result<()> {
    const VIRTIO_NET_F_MTU: u32 = 1 << 3;
    let mut links = devices(vec![
        GuestNic {
            mac: [2; 6],
            mtu: 1380,
            channel: pair()?.0,
        },
        normal(pair()?.0),
    ])
    .unwrap();
    for (nic, expected) in links.iter_mut().zip([1380, 1500]) {
        assert_ne!(nic.access(0x10, 4, None).unwrap() & VIRTIO_NET_F_MTU, 0);
        assert_eq!(nic.access(0x10a, 2, None).unwrap(), expected);
        nic.access(0x70, 4, Some(0)).unwrap();
        assert_eq!(nic.access(0x10a, 2, None).unwrap(), expected);
    }
    Ok(())
}

fn pair() -> io::Result<(File, UnixStream)> {
    let (worker, peer) = UnixStream::pair()?;
    worker.set_nonblocking(true)?;
    peer.set_nonblocking(true)?;
    Ok((File::from(OwnedFd::from(worker)), peer))
}

fn configure(link: &mut Link) {
    for (reg, value) in [
        (0x70, 1),
        (0x70, 3),
        (0x24, 1),
        (0x20, 1),
        (0x24, 0),
        (0x20, 0x10028),
        (0x70, 11),
        (0x30, 0),
        (0x38, 1),
        (0x80, 0),
        (0x90, 16),
        (0xa0, 24),
        (0x44, 1),
        (0x30, 1),
        (0x38, 1),
        (0x80, 64),
        (0x90, 80),
        (0xa0, 88),
        (0x44, 1),
        (0x70, 15),
    ] {
        link.access(reg, 4, Some(value)).unwrap();
    }
}

#[test]
fn fragmented_carrier_and_frame_resume_on_rx_kick_while_tx_makes_progress() -> io::Result<()> {
    let (worker, mut sender) = pair()?;
    let mut link = Link::new(normal(worker));
    configure(&mut link);
    let mut data = Ram::new(1024);
    let mut mem = Memory {
        base: 0,
        data: &mut data,
    };
    sender.write_all(&[0])?;
    link.poll(&mut mem).unwrap();
    assert_eq!(link.access(0x106, 2, None).unwrap(), 0);
    sender.write_all(&[0, 0, 14, 0x33])?;
    link.poll(&mut mem).unwrap();
    assert_eq!(link.access(0x106, 2, None).unwrap(), 1);
    assert_eq!(link.access(0x60, 4, None).unwrap(), 2);
    link.access(0x64, 4, Some(2)).unwrap();
    sender.write_all(&[0x33; 13])?;
    link.poll(&mut mem).unwrap();
    assert!(!link.interest().unwrap().1.contains(PollFlags::IN));
    assert!(!link.irq());
    mem.data.write(64, &512u64.to_le_bytes()).unwrap();
    mem.data.write(72, &26u32.to_le_bytes()).unwrap();
    mem.data.write(82, &1u16.to_le_bytes()).unwrap();
    mem.data.write(524, &[0x77; 14]).unwrap();
    link.access(0x50, 4, Some(1)).unwrap();
    assert!(link.needs_service());
    link.poll(&mut mem).unwrap();
    let mut reply = [0; 16];
    sender.read_exact(&mut reply)?;
    assert_eq!(&reply[..2], &[0, 14]);
    assert_eq!(&reply[2..], &[0x77; 14]);
    assert_eq!(mem.data.read(90..92).as_ref(), &[1, 0]);
    mem.data.write(0, &256u64.to_le_bytes()).unwrap();
    mem.data.write(8, &128u32.to_le_bytes()).unwrap();
    mem.data.write(12, &WRITE.to_le_bytes()).unwrap();
    mem.data.write(18, &1u16.to_le_bytes()).unwrap();
    link.access(0x50, 4, Some(0)).unwrap();
    link.poll(&mut mem).unwrap();
    assert_eq!(mem.data.read(26..28).as_ref(), &[1, 0]);
    assert_eq!(mem.data.read(268..282).as_ref(), &[0x33; 14]);
    assert!(link.interest().unwrap().1.contains(PollFlags::IN));
    drop(sender);
    link.poll(&mut mem).unwrap();
    assert_eq!(link.access(0x106, 2, None).unwrap(), 0);
    assert_eq!(link.access(0x60, 4, None).unwrap(), 3);
    assert!(link.interest().is_none());
    Ok(())
}

#[test]
fn unassigned_or_disconnected_slots_cannot_be_reused() -> io::Result<()> {
    let mut data = Ram::new(1024);
    let mut mem = Memory {
        base: 0,
        data: &mut data,
    };
    assert!(devices(Vec::new()).is_err());
    assert!(
        devices(vec![GuestNic {
            mac: [1; 6],
            ..normal(pair()?.0)
        }])
        .is_err()
    );
    assert!(
        devices(vec![GuestNic {
            mtu: 1501,
            ..normal(pair()?.0)
        }])
        .is_err()
    );
    assert!(devices(vec![normal(pair()?.0), normal(pair()?.0)]).is_err());
    for bytes in [
        vec![0, 0, 0, 0],
        vec![0, 0, 0, 13],
        vec![0, 0, 0xff, 0xff],
        vec![0, 14],
        vec![0, 0, 0, 14, 1],
    ] {
        let (worker, mut sender) = pair()?;
        let mut link = Link::new(normal(worker));
        sender.write_all(&bytes)?;
        drop(sender);
        link.poll(&mut mem).unwrap();
        assert!(link.interest().is_none());
        assert_eq!(link.access(0x106, 2, None).unwrap(), 0);
    }
    Ok(())
}

#[test]
fn peer_close_with_a_full_rx_slot_and_no_credit_retires_the_link() -> io::Result<()> {
    let (worker, mut sender) = pair()?;
    let mut link = Link::new(normal(worker));
    let mut data = Ram::new(1024);
    let mut mem = Memory {
        base: 0,
        data: &mut data,
    };
    sender.write_all(&[0, 0, 0, 14])?;
    sender.write_all(&[1; 14])?;
    link.poll(&mut mem).unwrap();
    assert!(link.no_credit);
    drop(sender);
    link.poll(&mut mem).unwrap();
    assert!(link.interest().is_none());
    assert_eq!(link.access(0x106, 2, None).unwrap(), 0);
    Ok(())
}

#[test]
fn partial_write_preserves_header_and_body_across_writable_events() {
    struct SingleByte(Vec<u8>);
    impl Write for SingleByte {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.push(bytes[0]);
            Ok(1)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut sink = SingleByte(Vec::new());
    let mut writer = Output::default();
    assert!(matches!(
        writer.send(&mut sink, &[5; 14]),
        Enqueue::Accepted
    ));
    assert!(matches!(writer.send(&mut sink, &[8; 14]), Enqueue::Full));
    for _ in 0..14 {
        assert!(!writer.flush(&mut sink).unwrap());
    }
    assert!(writer.flush(&mut sink).unwrap());
    assert_eq!(&sink.0[..2], &[0, 14]);
    assert_eq!(&sink.0[2..], &[5; 14]);
}
