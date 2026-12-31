use super::{LinkSlot, handshake, peer::Peer, relay};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

#[test]
fn slots_distinguish_a_missing_upstream_from_an_assigned_link() {
    let root = LinkSlot::UNASSIGNED;
    assert!(!root.is_assigned());
    assert!(!root.fits(0));
    assert!(root.fits(9));
    assert_eq!(root.downstream(1).as_raw(), 1);
    let parent = LinkSlot::from_raw(252);
    assert!(parent.is_assigned());
    assert_eq!(parent.available_downstreams(), 2);
    assert!(parent.fits(2));
    assert!(!parent.fits(3));
    let last = parent.downstream(2);
    assert_eq!(last.as_raw(), 254);
    assert!(last.is_assigned());
    assert!(last.fits(0));
    assert_eq!(last.available_downstreams(), 0);
    assert!(!LinkSlot::from_raw(255).is_assigned());
}

#[test]
fn address_candidates_share_the_connection_deadline() {
    let remaining = Duration::from_secs(10);
    assert_eq!(super::candidate_timeout(remaining, 0), remaining);
    assert_eq!(
        super::candidate_timeout(remaining, 1),
        Duration::from_secs(2)
    );
    assert_eq!(
        super::candidate_timeout(remaining, 9),
        Duration::from_secs(1)
    );
    assert_eq!(super::candidate_timeout(Duration::ZERO, 2), Duration::ZERO);
}

fn pair() -> io::Result<(File, UnixStream)> {
    let (relay, test) = UnixStream::pair()?;
    relay.set_nonblocking(true)?;
    test.set_read_timeout(Some(Duration::from_secs(5)))?;
    test.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok((File::from(OwnedFd::from(relay)), test))
}

fn frame(n: usize, byte: u8) -> Vec<u8> {
    let mut record = (n as u16).to_be_bytes().to_vec();
    record.resize(n + 2, byte);
    record
}

fn expect(stream: &mut UnixStream, bytes: &[u8]) -> io::Result<()> {
    let mut actual = vec![0; bytes.len()];
    stream.read_exact(&mut actual)?;
    assert_eq!(actual, bytes);
    Ok(())
}

fn client(stream: UnixStream) -> io::Result<(LinkSlot, Peer)> {
    stream.set_nonblocking(true)?;
    let mut peer = Peer::Stream(File::from(OwnedFd::from(stream)));
    Ok((handshake::join(&mut peer)?, peer))
}

#[test]
fn concurrent_links_negotiate_independently_and_cannot_exchange_frames() -> io::Result<()> {
    let (first, mut lan0) = pair()?;
    let (second, mut lan1) = pair()?;
    let (external1, peer1) = pair()?;
    let (external2, peer2) = pair()?;
    let mut one = relay::Port::downstream(first, LinkSlot::from_raw(2));
    let mut two = relay::Port::downstream(second, LinkSlot::from_raw(3));
    one.offer(Peer::Stream(external1))?;
    two.offer(Peer::Stream(external2))?;
    let _parent = relay::start(None, vec![one, two])?;
    let (slot, joined2) = client(peer2)?;
    assert_eq!(slot, LinkSlot::from_raw(3));
    let (worker2, mut wan2) = pair()?;
    let _child = relay::start(None, vec![relay::Port::upstream(worker2, joined2)])?;
    expect(&mut lan1, &[0, 0])?;
    expect(&mut wan2, &[0, 0])?;
    let packet = frame(1518, 5);
    wan2.write_all(&packet)?;
    expect(&mut lan1, &packet)?;
    let (slot, joined1) = client(peer1)?;
    assert_eq!(slot, LinkSlot::from_raw(2));
    expect(&mut lan0, &[0, 0])?;
    drop(joined1);
    assert_eq!(lan0.read(&mut [0])?, 0);
    lan1.write_all(&packet)?;
    expect(&mut wan2, &packet)
}

#[test]
fn split_and_coalesced_stream_frames_preserve_bytes_after_backpressure() -> io::Result<()> {
    let (worker, mut guest) = pair()?;
    let (stream, mut peer) = pair()?;
    let _service = relay::start(
        None,
        vec![relay::Port::upstream(worker, Peer::Stream(stream))],
    )?;
    expect(&mut guest, &[0, 0])?;
    let mut bytes = frame(14, 7);
    for n in 0..512 {
        bytes.extend(frame(1518 - n, n as u8));
    }
    let writer = std::thread::spawn(move || {
        peer.write_all(&bytes[..1])?;
        peer.write_all(&bytes[1..])?;
        Ok::<_, io::Error>((peer, bytes))
    });
    let mut data = vec![0; 16 + (0..512).map(|n| 1520 - n).sum::<usize>()];
    guest.read_exact(&mut data)?;
    let (mut peer, bytes) = writer.join().unwrap()?;
    assert_eq!(data, bytes);
    // The reserved carrier record is never legal on the external stream.
    peer.write_all(&[0, 0])?;
    assert_eq!(guest.read(&mut [0])?, 0);
    Ok(())
}

#[test]
fn a_crossed_handshake_cannot_enable_the_link() -> io::Result<()> {
    let (server, mut client) = pair()?;
    let mut server = Peer::Stream(server);
    let mut setup = handshake::Handshake::offer(LinkSlot::from_raw(7))?;
    let mut hello = [0; 41];
    hello[..8].copy_from_slice(b"KAKUJI\x01\x01");
    hello[9..25].fill(5);
    client.write_all(&hello[..20])?;
    assert!(!setup.advance(&mut server)?);
    client.write_all(&hello[20..])?;
    assert!(!setup.advance(&mut server)?);
    let mut offer = [0; 41];
    client.read_exact(&mut offer)?;
    assert_eq!(offer[8], 7);
    offer[7] = 3;
    offer[40] ^= 1;
    client.write_all(&offer)?;
    assert_eq!(
        setup.advance(&mut server).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    Ok(())
}

fn two_relays(server: Peer, mut client: Peer) -> io::Result<()> {
    let (worker, mut lan) = pair()?;
    let mut port = relay::Port::downstream(worker, LinkSlot::from_raw(254));
    port.offer(server)?;
    let _parent = relay::start(None, vec![port])?;
    assert_eq!(handshake::join(&mut client)?, LinkSlot::from_raw(254));
    let (worker, mut wan) = pair()?;
    let child = relay::start(None, vec![relay::Port::upstream(worker, client)])?;
    expect(&mut lan, &[0, 0])?;
    expect(&mut wan, &[0, 0])?;
    let bytes = [frame(14, 1), frame(1518, 2), frame(74, 3)]
        .concat()
        .repeat(16);
    lan.write_all(&bytes)?;
    expect(&mut wan, &bytes)?;
    wan.write_all(&bytes)?;
    expect(&mut lan, &bytes)?;
    drop(child);
    assert_eq!(lan.read(&mut [0])?, 0);
    Ok(())
}

#[test]
fn blocking_pipes_carry_only_one_direction_each() -> io::Result<()> {
    let (down_read, down_write) = std::io::pipe()?;
    let (up_read, up_write) = std::io::pipe()?;
    two_relays(
        Peer::Pair {
            input: File::from(OwnedFd::from(up_read)),
            output: File::from(OwnedFd::from(down_write)),
        },
        Peer::Pair {
            input: File::from(OwnedFd::from(down_read)),
            output: File::from(OwnedFd::from(up_write)),
        },
    )
}

#[test]
#[cfg(target_os = "linux")]
fn seqpacket_preserves_a_single_record_per_message() -> io::Result<()> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    let (a, b) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    two_relays(Peer::Packet(File::from(a)), Peer::Packet(File::from(b)))
}

#[test]
#[cfg(target_os = "linux")]
fn seqpacket_rejects_a_truncated_handshake() -> io::Result<()> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    let (a, b) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let mut client = Peer::Packet(File::from(a));
    let mut server = Peer::Packet(File::from(b));
    let mut hello = [0u8; 42];
    hello[..8].copy_from_slice(b"KAKUJI\x01\x01");
    client.write_all(&hello)?;
    let mut setup = handshake::Handshake::offer(LinkSlot::from_raw(1))?;
    assert_eq!(
        setup.advance(&mut server).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    Ok(())
}

#[test]
#[ignore = "requires permission to listen on a Unix socket and loopback TCP"]
fn named_listeners_assign_separate_slots_and_reject_excess_connections() -> anyhow::Result<()> {
    use super::endpoint;
    use crate::host::policy::links::LinkSocketHostPolicy;
    use crate::host::unix::UnixSocketAddress;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("guest.sock");
    let unix = UnixSocketAddress::Path(path.clone());
    let mut endpoints: Vec<(endpoint::Listener, LinkSocketHostPolicy)> = vec![(
        endpoint::bind(LinkSocketHostPolicy::Unix(unix.clone()))?,
        LinkSocketHostPolicy::Unix(unix.clone()),
    )];
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let abstract_name = UnixSocketAddress::Abstract(path.as_os_str().as_bytes().to_owned());
        endpoints.push((
            endpoint::bind(LinkSocketHostPolicy::Unix(abstract_name.clone()))?,
            LinkSocketHostPolicy::Unix(abstract_name),
        ));
        let seq = UnixSocketAddress::Path(directory.path().join("seq.sock"));
        endpoints.push((
            endpoint::bind(LinkSocketHostPolicy::UnixSeqpacket(seq.clone()))?,
            LinkSocketHostPolicy::UnixSeqpacket(seq),
        ));
    }
    let tcp = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    tcp.set_nonblocking(true)?;
    let addr = tcp.local_addr()?;
    endpoints.push((
        endpoint::Listener::Tcp(tcp),
        LinkSocketHostPolicy::Tcp(addr),
    ));
    for (listener, policy) in endpoints {
        let connect = || {
            endpoint::connect(match &policy {
                LinkSocketHostPolicy::Tcp(addr) => LinkSocketHostPolicy::Tcp(*addr),
                LinkSocketHostPolicy::Unix(addr) => LinkSocketHostPolicy::Unix(addr.clone()),
                LinkSocketHostPolicy::UnixSeqpacket(addr) => {
                    LinkSocketHostPolicy::UnixSeqpacket(addr.clone())
                }
                _ => unreachable!(),
            })
        };
        let (first, mut lan0) = pair()?;
        let (second, mut lan1) = pair()?;
        let service = relay::start(
            Some(listener),
            vec![
                relay::Port::downstream(first, LinkSlot::from_raw(1)),
                relay::Port::downstream(second, LinkSlot::from_raw(2)),
            ],
        )?;
        // A failed exchange before carrier-up leaves the slot available.
        let mut malformed = connect()?;
        malformed.write_all(&[0; 41])?;
        let mut closed = [rustix::event::PollFd::new(
            malformed.input(),
            rustix::event::PollFlags::IN,
        )];
        let timeout = rustix::event::Timespec::try_from(Duration::from_secs(5))?;
        assert_eq!(rustix::event::poll(&mut closed, Some(&timeout))?, 1);
        assert_eq!(malformed.read(&mut [0])?, 0);
        let mut a = connect()?;
        assert_eq!(handshake::join(&mut a)?, LinkSlot::from_raw(1));
        expect(&mut lan0, &[0, 0])?;
        drop(a);
        assert_eq!(lan0.read(&mut [0])?, 0);
        let mut b = connect()?;
        assert_eq!(handshake::join(&mut b)?, LinkSlot::from_raw(2));
        expect(&mut lan1, &[0, 0])?;
        let mut third = connect()?;
        assert!(handshake::join(&mut third).is_err());
        b.write_all(&frame(14, 5))?;
        expect(&mut lan1, &frame(14, 5))?;
        drop(service);
    }
    assert!(!path.exists());
    Ok(())
}

#[test]
fn failed_direct_setup_releases_the_dedicated_worker_channel() -> io::Result<()> {
    let (worker, mut nic) = pair()?;
    let (server, mut client) = pair()?;
    let mut port = relay::Port::downstream(worker, LinkSlot::from_raw(1));
    port.offer(Peer::Stream(server))?;
    let _service = relay::start(None, vec![port])?;
    client.write_all(&[0; 41])?;
    assert_eq!(client.read(&mut [0])?, 0);
    assert_eq!(nic.read(&mut [0])?, 0);
    Ok(())
}

#[test]
fn one_backpressured_link_does_not_hold_other_links_or_block_shutdown() -> io::Result<()> {
    let (worker1, mut nic1) = pair()?;
    let (worker2, mut nic2) = pair()?;
    let (server1, _unread) = pair()?;
    let (server2, mut client) = pair()?;
    let service = relay::start(
        None,
        vec![
            relay::Port::upstream(worker1, Peer::Stream(server1)),
            relay::Port::upstream(worker2, Peer::Stream(server2)),
        ],
    )?;
    expect(&mut nic1, &[0, 0])?;
    expect(&mut nic2, &[0, 0])?;
    nic1.set_nonblocking(true)?;
    let bytes = frame(1518, 42).repeat(16);
    let mut cursor = 0;
    loop {
        match nic1.write(&bytes[cursor..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => cursor = (cursor + n) % bytes.len(),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    client.write_all(&frame(14, 4))?;
    expect(&mut nic2, &frame(14, 4))?;
    nic2.write_all(&frame(94, 7))?;
    expect(&mut client, &frame(94, 7))?;
    drop(service);
    assert_eq!(nic2.read(&mut [0])?, 0);
    Ok(())
}

#[test]
fn mixed_network_chain_has_separate_slots_and_no_host_forwarding() -> anyhow::Result<()> {
    use super::{Inherited, LinkOptions, ReservedLink, ReservedLinks, open};
    use std::os::unix::net::UnixDatagram;

    fn nic(file: File) -> io::Result<UnixStream> {
        let mut nic = UnixStream::from(OwnedFd::from(file));
        nic.set_nonblocking(false)?;
        nic.set_read_timeout(Some(Duration::from_secs(5)))?;
        expect(&mut nic, &[0, 0])?;
        Ok(nic)
    }

    fn endpoints(datagram: bool) -> io::Result<(ReservedLink, ReservedLink)> {
        if datagram {
            let socket = |s: UnixDatagram| {
                ReservedLink::Direct(Inherited::Datagram {
                    socket: File::from(OwnedFd::from(s)),
                    udp: false,
                })
            };
            let (a, b) = UnixDatagram::pair()?;
            Ok((socket(a), socket(b)))
        } else {
            let socket = |s: UnixStream| {
                ReservedLink::Direct(Inherited::Stream(File::from(OwnedFd::from(s))))
            };
            let (a, b) = UnixStream::pair()?;
            Ok((socket(a), socket(b)))
        }
    }

    for upstream_datagram in [true, false] {
        let (a, b) = endpoints(upstream_datagram)?;
        let (c, d) = endpoints(!upstream_datagram)?;
        let options = || LinkOptions {
            uplink: None,
            forward_with_nat: false,
        };
        let mut top = open(
            ReservedLinks {
                from: None,
                provide: Some(a),
            },
            options(),
        )?;
        let mut middle = open(
            ReservedLinks {
                from: Some(b),
                provide: Some(c),
            },
            LinkOptions {
                uplink: Some("wan0".to_owned()),
                forward_with_nat: true,
            },
        )?;
        let mut bottom = open(
            ReservedLinks {
                from: Some(d),
                provide: None,
            },
            options(),
        )?;
        assert_eq!(top.config, [1, 0, 1, 0]);
        assert_eq!(&middle.config, b"\x01\x01\x01\x01wan0");
        assert_eq!(bottom.config, [1, 2, 0, 0]);
        let mut lan = nic(top.workers.remove(0))?;
        let mut upstream = nic(middle.workers.remove(0))?;
        let mut downstream = nic(middle.workers.remove(0))?;
        let mut wan = nic(bottom.workers.remove(0))?;
        wan.write_all(&frame(100, 2))?;
        expect(&mut downstream, &frame(100, 2))?;
        upstream.write_all(&frame(140, 3))?;
        // Only the middle guest can forward a frame between its NICs.
        expect(&mut lan, &frame(140, 3))?;
        drop(top);
        assert_eq!(upstream.read(&mut [0])?, 0);
        downstream.write_all(&frame(72, 5))?;
        expect(&mut wan, &frame(72, 5))?;
    }
    Ok(())
}
