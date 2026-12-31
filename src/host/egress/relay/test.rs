use super::*;
use handshake::{Flow, NfQueuePacketId, Redirect};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

fn fill(mut local: &UnixStream) -> io::Result<usize> {
    use std::io::Write as _;
    let mut queued = 0;
    loop {
        match local.write(&[0; 4096]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => queued += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(queued),
            Err(e) => return Err(e),
        }
    }
}

#[test]
fn a_blocked_stream_runs_before_new_lower_ids() -> io::Result<()> {
    use std::io::Read as _;
    let (local, mut peer) = UnixStream::pair()?;
    local.set_nonblocking(true)?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let queued = fill(&local)?;
    let mut channel: Channel = std::fs::File::from(OwnedFd::from(local)).into();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let first = TcpStream::connect(listener.local_addr()?)?;
    let (second, _) = listener.accept()?;
    let mut relay = Relay::new(Side::Guest);
    relay.streams.insert(2, Stream::accepted(first, 80));
    let mut bytes = [0; CAPACITY];
    relay.flush_output(&mut channel, &mut bytes)?;
    assert_eq!(relay.resume, Some(2));

    peer.read_exact(&mut vec![0; queued])?;
    relay.streams.insert(1, Stream::accepted(second, 81));
    relay.flush_output(&mut channel, &mut bytes)?;
    let mut receiver: Channel = std::fs::File::from(OwnedFd::from(peer)).into();
    for (id, port) in [(2, 80), (1, 81)] {
        let frame = receiver.try_receive(&mut bytes)?.unwrap();
        assert_eq!(channel::decode(frame)?, (id, Packet::Open(port)));
    }
    assert_eq!(relay.resume, None);
    Ok(())
}

#[test]
fn queued_dns_and_tcp_take_turns_when_the_channel_reopens() -> io::Result<()> {
    use std::io::Read as _;
    let (local, mut peer) = UnixStream::pair()?;
    local.set_nonblocking(true)?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut channel: Channel = std::fs::File::from(OwnedFd::from(local.try_clone()?)).into();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let first = TcpStream::connect(listener.local_addr()?)?;
    let (second, _) = listener.accept()?;
    let mut relay = Relay::new(Side::Host);
    let mut bytes = [0; CAPACITY];
    relay.streams.insert(1, Stream::connected(first));
    relay.flush_output(&mut channel, &mut bytes)?;
    let mut receiver: Channel = std::fs::File::from(OwnedFd::from(peer.try_clone()?)).into();
    let frame = receiver.try_receive(&mut bytes)?.unwrap();
    assert_eq!(channel::decode(frame)?, (1, Packet::Connected));

    let queued = fill(&local)?;
    relay.datagrams.reply(3, vec![3]);
    relay.datagrams.reply(4, vec![4]);
    relay.streams.insert(2, Stream::connected(second));
    relay.flush_output(&mut channel, &mut bytes)?;
    peer.read_exact(&mut vec![0; queued])?;
    relay.flush_output(&mut channel, &mut bytes)?;
    for expected in [
        (3, Packet::Datagram(0, &[3])),
        (2, Packet::Connected),
        (4, Packet::Datagram(0, &[4])),
    ] {
        let frame = receiver.try_receive(&mut bytes)?.unwrap();
        assert_eq!(channel::decode(frame)?, expected);
    }
    Ok(())
}

// This mock leaves excess connection requests in the simulated guest
// queue, like NFQUEUE. No host connection or resolver is involved.
struct Queue {
    listener: TcpListener,
    source: Cell<u16>,
}

impl Redirect for Queue {
    fn listener(&self) -> &TcpListener {
        &self.listener
    }
    fn queue(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
    fn next(&self) -> io::Result<Option<(NfQueuePacketId, Flow)>> {
        let source = self.source.get();
        let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80);
        self.source.set(source + 1);
        let token = NfQueuePacketId::from_raw(1000 + u32::from(source));
        Ok(Some((token, Flow { source, target })))
    }
    fn accept(&self, token: NfQueuePacketId) -> io::Result<()> {
        assert_eq!(token, NfQueuePacketId::from_raw(1002));
        Ok(())
    }
    fn deny(&self, token: NfQueuePacketId) -> io::Result<()> {
        assert_eq!(token, NfQueuePacketId::from_raw(1001));
        Ok(())
    }
    fn discard(&self, _: NfQueuePacketId) -> io::Result<()> {
        unreachable!()
    }
    fn original(&self, _: &TcpStream) -> Option<Flow> {
        unreachable!()
    }
}

#[test]
fn excess_dials_wait_in_linux_until_a_slot_is_free() -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let redirect: Box<dyn Redirect> = Box::new(Queue {
        listener,
        source: Cell::new(1),
    });
    let mut handshake = Handshake::from(redirect);
    let (local, peer) = UnixStream::pair()?;
    local.set_nonblocking(true)?;
    peer.set_nonblocking(true)?;
    let mut channel: Channel = std::fs::File::from(OwnedFd::from(local)).into();
    let mut receiver: Channel = std::fs::File::from(OwnedFd::from(peer)).into();
    let mut bytes = [0; CAPACITY];
    let mut streams = BTreeMap::new();
    let mut next = 1;
    let mut close = VecDeque::new();
    for (iteration, released) in [0, 0, 1, 2].into_iter().enumerate() {
        if iteration == 2 {
            assert!(handshake.answer(1, &Packet::Close)?);
        } else if iteration == 3 {
            assert!(handshake.answer(2, &Packet::Connected)?);
        }
        let first_id = next;
        handshake.service(
            &mut channel,
            &mut streams,
            &mut next,
            MAX_STREAMS,
            &mut close,
            &mut Acceptor::default(),
        )?;
        let mut expected_ids = BTreeSet::from_iter(first_id..next);
        while !expected_ids.is_empty() {
            let frame = receiver.try_receive(&mut bytes)?.unwrap();
            let (sent_id, packet) = channel::decode(frame)?;
            assert!(expected_ids.remove(&sent_id));
            assert!(matches!(packet, Packet::Connect(_)));
        }
        assert_eq!(handshake.dial_slots(), 0);
        assert_eq!(handshake.len(), MAX_DIALS + usize::from(iteration == 3));
        assert_eq!(next as usize, 1 + MAX_DIALS + released);
        assert!(close.is_empty());
    }
    Ok(())
}

#[test]
fn a_cancelled_dial_stays_charged_until_the_connector_finishes() -> io::Result<()> {
    let mut relay = Relay::new(Side::Host);
    let (ready, peer) = UnixStream::pair()?;
    let (_send, result) = std::sync::mpsc::channel();
    relay.dialing.insert(1, (Pending { ready, result }, false));
    relay.receive(1, Packet::Close);
    assert_eq!(relay.capacity(), relay.stream_limit - 1);
    drop(peer);
    let (local, _peer) = UnixStream::pair()?;
    let channel: Channel = std::fs::File::from(OwnedFd::from(local)).into();
    relay.wait(&channel, &mut [0; CAPACITY])?;
    assert_eq!(relay.capacity(), relay.stream_limit);
    assert!(relay.streams.is_empty() && relay.refused.is_empty());
    Ok(())
}
