use super::*;
use std::os::fd::AsFd;
use std::sync::mpsc::{Sender, channel};

struct Capture {
    fd: UdpSocket,
    outbound: VecDeque<(SocketAddrV4, SocketAddrV4)>,
    replies: Sender<(SocketAddrV4, SocketAddrV4, Vec<u8>)>,
}

impl RedirectUdp for Capture {
    fn socket(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    fn receive(&mut self) -> io::Result<Option<(SocketAddrV4, SocketAddrV4, &[u8])>> {
        Ok(self
            .outbound
            .pop_front()
            .map(|(source, target)| (source, target, &[][..])))
    }

    fn reply(
        &mut self,
        source: SocketAddrV4,
        target: SocketAddrV4,
        bytes: &[u8],
    ) -> io::Result<usize> {
        self.replies.send((source, target, bytes.to_vec())).unwrap();
        Ok(bytes.len())
    }
}

#[test]
fn dynamic_udp_routes_by_both_endpoints_and_expires_idle_routes() -> io::Result<()> {
    let mut guest = Datagrams::new(Side::Guest);
    let first = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 51234);
    let second = SocketAddrV4::new(*first.ip(), 51235);
    let one = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 3), 443);
    let two = SocketAddrV4::new(*one.ip(), 123);
    let (replies, received) = channel();
    guest.redirect = Some(Box::new(Capture {
        fd: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        outbound: [(first, one), (first, two), (second, one), (first, one)].into(),
        replies,
    }));
    guest.collect_udp();
    assert_eq!(
        guest.udp.0,
        [
            (1, one, vec![]),
            (2, two, vec![]),
            (3, one, vec![]),
            (1, one, vec![])
        ]
    );
    guest.deliver(1, two, b"wrong target");
    guest.deliver(4, one, b"unknown ID");
    for (id, source, target, data) in [
        (3, second, one, &b"second"[..]),
        (2, first, two, b"first"),
        (1, first, one, b""),
        (1, first, one, b"again"),
    ] {
        guest.deliver(id, target, data);
        assert_eq!(
            received.try_recv().unwrap(),
            (source, target, data.to_vec())
        );
    }
    guest.flows.get_mut(&1).unwrap().last_seen -= IDLE;
    guest.deliver(1, one, b"stale");
    assert!(received.try_recv().is_err());
    guest.collect_udp();
    assert!(!guest.flows.contains_key(&1));
    assert_eq!(guest.flows.len(), 2);
    Ok(())
}

#[test]
fn full_dynamic_queue_preserves_the_next_dns_slot() -> io::Result<()> {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    let (local, peer) = UnixStream::pair()?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut tx: Channel = std::fs::File::from(OwnedFd::from(local)).into();
    let mut rx: Channel = std::fs::File::from(OwnedFd::from(peer)).into();
    let mut host = Datagrams::new(Side::Host);
    let target = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 3), 443);
    for id in 1..=MAX_PENDING as u32 {
        assert!(host.udp.push(id, target, b"data"));
    }
    assert!(!host.udp.push(42, target, b"overflow"));
    host.reply(1, b"dns1".to_vec());
    host.reply(2, b"dns2".to_vec());
    let mut bytes = [0; super::super::channel::CAPACITY];
    for (id, expected) in [
        (1, Packet::Datagram(0, b"dns1")),
        (1, Packet::Udp(target, b"data")),
        (2, Packet::Datagram(0, b"dns2")),
    ] {
        assert!(host.flush_one(&mut tx)?);
        let frame = rx.try_receive(&mut bytes)?.unwrap();
        assert_eq!(super::super::channel::decode(frame)?, (id, expected));
    }
    Ok(())
}

#[test]
fn a_wakeup_on_the_channel_does_not_read_an_idle_udp_redirect() -> io::Result<()> {
    use super::super::{Relay, channel::CAPACITY};
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let mut relay = Relay::new(Side::Guest);
    let source = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 34567);
    let peer = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 3), 123);
    let (replies, _rx) = channel();
    relay.redirect_udp(Box::new(Capture {
        fd: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        // This entry would be consumed by any attempt to read the idle fd.
        outbound: [(source, peer)].into(),
        replies,
    }));
    let (local, mut remote) = UnixStream::pair()?;
    let mut channel: Channel = std::fs::File::from(OwnedFd::from(local)).into();
    remote.write_all(&[1])?;
    let mut bytes = [0; CAPACITY];
    relay.wait(&channel, &mut bytes)?;
    relay.flush_output(&mut channel, &mut bytes)?;
    assert!(relay.datagrams.flows.is_empty());
    Ok(())
}
