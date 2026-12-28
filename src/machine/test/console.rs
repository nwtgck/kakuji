use super::*;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

fn console() -> io::Result<(Console, UnixStream)> {
    let (worker, viewer) = UnixStream::pair()?;
    worker.set_nonblocking(true)?;
    viewer.set_nonblocking(true)?;
    let console = Console::new(
        File::open("/dev/null")?,
        false,
        [false; 2],
        false,
        [Some(File::from(OwnedFd::from(worker))), None, None],
    );
    Ok((console, viewer))
}

#[test]
fn only_advertise_the_display_when_requested() -> io::Result<()> {
    let (mut console, _) = console()?;
    for count in [5, 4] {
        assert_eq!(
            console.access(0x104, 4, None, 0, &mut Ram::new(0)).unwrap(),
            count
        );
        console.message(&[0, 0, 0, 0, 0, 0, 1, 0]).unwrap();
        assert_eq!(console.control.len(), count as usize);
        assert_eq!(console.control.back().unwrap()[0], count as u8 - 1);
        console.control.clear();
        console.channels[0] = None;
    }
    Ok(())
}

#[test]
fn display_input_survives_closed_stdin_and_obeys_guest_ownership() -> io::Result<()> {
    let (mut console, mut viewer) = console()?;
    console.closed = true;
    console.bus.status = 4;
    let q = &mut console.bus.queues[FIRST_RX];
    q.ready = true;
    q.size = 1;
    q.desc = 0;
    q.avail = 16;
    q.used = 32;
    let mut bytes = Ram::new(64);
    bytes.write(0, &[48]).unwrap();
    bytes.write(8, &[3]).unwrap();
    bytes.write(12, &[2]).unwrap();
    bytes.write(18, &[1]).unwrap();
    viewer.write_all(b"abcdef")?;
    console.poll(0, &mut bytes).unwrap();
    assert_eq!(bytes.window(34).unwrap()[0], 0);
    console.message(&[4, 0, 0, 0, 6, 0, 1, 0]).unwrap();
    console.poll(0, &mut bytes).unwrap();
    assert_eq!(bytes.read(48..52).as_ref(), b"abc\0");
    assert_eq!(bytes.window(34).unwrap()[0], 1);
    assert_eq!(bytes.window(40).unwrap()[0], 3);
    assert!(console.irq());
    console.poll(0, &mut bytes).unwrap();
    assert_eq!(bytes.read(48..52).as_ref(), b"abc\0");
    bytes.write(18, &[2]).unwrap();
    console.poll(0, &mut bytes).unwrap();
    assert_eq!(bytes.read(48..52).as_ref(), b"def\0");
    assert_eq!(bytes.window(34).unwrap()[0], 2);
    Ok(())
}

#[test]
fn display_resumes_a_blocked_descriptor_without_resending_its_prefix() -> io::Result<()> {
    let (mut console, mut viewer) = console()?;
    let display = console.channels[0].as_mut().unwrap();
    let mut filled = 0;
    let mut buffer = [0; 8192];
    loop {
        match display.stream.write(&buffer) {
            Ok(0) => panic!("unexpected EOF"),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    display.pending = Some(3);
    assert!(!display.transmit(b"abcxyz").unwrap());
    assert_eq!(display.pending, Some(3));
    while filled != 0 {
        let n = filled.min(buffer.len());
        viewer.read_exact(&mut buffer[..n])?;
        filled -= n;
    }
    assert!(display.transmit(b"abcxyz").unwrap());
    assert!(display.pending.is_none());
    assert_eq!(viewer.read(&mut buffer)?, 3);
    assert_eq!(&buffer[..3], b"xyz");
    drop(viewer);
    assert!(display.transmit(b"ignored").unwrap());
    assert!(display.disconnected);
    Ok(())
}

#[test]
fn sparse_channels_preserve_guest_port_numbers_and_reset_independently() -> io::Result<()> {
    let (mut console, _peer) = console()?;
    console.channels[2] = console.channels[0].take();
    assert_eq!(
        console.access(0x104, 4, None, 0, &mut Ram::new(0)).unwrap(),
        7
    );
    console.message(&[0, 0, 0, 0, 0, 0, 1, 0]).unwrap();
    assert_eq!(
        console.control.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [0, 1, 2, 3, 6]
    );
    console.message(&[4, 0, 0, 0, 3, 0, 1, 0]).unwrap();
    assert_eq!(&console.control.back().unwrap()[6..], &[0, 0]);
    console.message(&[5, 0, 0, 0, 6, 0, 1, 0]).unwrap();
    assert!(!console.channel(6).unwrap().opened);
    console.message(&[6, 0, 0, 0, 6, 0, 1, 0]).unwrap();
    assert!(console.channel(6).unwrap().opened);
    console.channel(6).unwrap().pending = Some(1);
    console
        .access(0x70, 4, Some(0), 0, &mut Ram::new(0))
        .unwrap();
    assert!(!console.channel(6).unwrap().opened);
    assert!(console.channel(6).unwrap().pending.is_none());
    assert!(console.control.is_empty());
    Ok(())
}

#[test]
fn closing_one_channel_keeps_another_channel_writable() -> io::Result<()> {
    let (mut console, viewer) = console()?;
    let (worker, mut client) = UnixStream::pair()?;
    worker.set_nonblocking(true)?;
    client.set_nonblocking(true)?;
    console.channels[1] = Some(Channel::new(File::from(OwnedFd::from(worker))));
    drop(viewer);
    assert!(console.channel(4).unwrap().transmit(b"gone").unwrap());
    assert!(console.channel(4).unwrap().disconnected);
    assert!(console.channel(5).unwrap().transmit(b"live").unwrap());
    let mut bytes = [0; 4];
    client.read_exact(&mut bytes)?;
    assert_eq!(&bytes, b"live");
    Ok(())
}

#[test]
fn initialization_clock_requires_a_writable_status_port_buffer() -> io::Result<()> {
    let (mut console, _) = console()?;
    console.bus.status = 4;
    let q = &mut console.bus.queues[8];
    q.ready = true;
    q.size = 1;
    q.desc = 0;
    q.avail = 16;
    q.used = 32;
    let mut bytes = Ram::new(64);
    let mut mem = Memory {
        base: 0,
        data: &mut bytes,
    };
    mem.data.write(0, &[48]).unwrap();
    mem.data.write(8, &[7]).unwrap();
    mem.data.write(18, &[1]).unwrap();
    assert!(matches!(
        console.send_realtime(&mut mem),
        Err(Stop::Queue(QueueError::DescriptorDirection))
    ));
    mem.data.write(12, &[2]).unwrap();
    assert!(matches!(
        console.send_realtime(&mut mem),
        Err(Stop::Queue(QueueError::TransferSize))
    ));
    assert_eq!(console.bus.queues[8].seen, 0);
    mem.data.write(8, &[8]).unwrap();
    console.send_realtime(&mut mem).unwrap();
    assert_eq!(console.bus.queues[8].seen, 1);
    assert_eq!(mem.data.read(40..44).as_ref(), 8u32.to_le_bytes());
    assert_ne!(mem.data.read(48..56).as_ref(), [0; 8]);
    assert!(console.irq());
    assert!(console.status.is_none());
    Ok(())
}

#[test]
fn only_the_initial_regular_input_accepts_a_position_on_exit() -> io::Result<()> {
    let (mut stream, _) = console()?;
    assert!(stream.regular_input()?.is_none());
    assert!(stream.restore_position(&1u64.to_le_bytes()).is_err());

    let mut shared = tempfile::tempfile()?;
    shared.write_all(b"abcd")?;
    shared.rewind()?;
    let mut console = Console::new(
        shared.try_clone()?,
        true,
        [false; 2],
        false,
        [None, None, None],
    );
    assert!(console.regular_input()?.is_some());
    assert!(!console.readable);
    assert!(console.restore_position(&[1; 7]).is_err());
    assert!(console.restore_position(&u64::MAX.to_le_bytes()).is_err());
    assert_eq!(shared.stream_position()?, 0);
    shared.seek(SeekFrom::Start(1))?;
    console.restore_position(&2u64.to_le_bytes()).unwrap();
    assert_eq!(shared.stream_position()?, 1);
    Ok(())
}

#[test]
fn hvf_network_probe_leaves_data_for_the_owner_and_respects_rx_backpressure() -> io::Result<()> {
    use std::time::Duration;
    let (mut console, mut relay) = console()?;
    assert!(console.network_input().is_none());
    console.channels[NETWORK] = console.channels[0].take();
    let probe = console.network_input().unwrap();
    console.bus.status = 4;
    let rx = FIRST_RX + 2 * NETWORK;
    let q = &mut console.bus.queues[rx];
    q.ready = true;
    q.size = 1;
    q.desc = 0;
    q.avail = 16;
    q.used = 32;
    let mut ram = Ram::new(64);
    ram.write(0, &[48]).unwrap();
    ram.write(8, &[3]).unwrap();
    ram.write(12, &[2]).unwrap();
    ram.write(18, &[1]).unwrap();
    assert!(!probe.wait(Duration::ZERO)?);
    relay.write_all(b"abcdef")?;
    assert!(probe.wait(Duration::ZERO)?);
    assert!(!console.network_can_receive(0, &mut ram).unwrap());
    console.message(&[6, 0, 0, 0, 6, 0, 1, 0]).unwrap();
    assert!(console.network_can_receive(0, &mut ram).unwrap());
    console.poll(0, &mut ram).unwrap();
    assert_eq!(ram.read(48..51).as_ref(), b"abc");
    assert!(probe.wait(Duration::ZERO)?);
    assert!(!console.network_can_receive(0, &mut ram).unwrap());
    ram.write(18, &[2]).unwrap();
    assert!(console.network_can_receive(0, &mut ram).unwrap());
    console.poll(0, &mut ram).unwrap();
    assert_eq!(ram.read(48..51).as_ref(), b"def");
    assert!(!probe.wait(Duration::ZERO)?);
    drop(relay);
    assert!(probe.wait(Duration::ZERO)?);
    assert!(!console.network_can_receive(0, &mut ram).unwrap());
    Ok(())
}
