use super::super::inherited::{Inherited, ReservedLink};
use super::endpoint::Endpoint;
use super::{
    ACCEPT, CLOSE, DATA, FRAME, HEADER, Header, LinkSlot, MAX_RECORD, OFFER, Port, READY, START,
    connect, dispatch, hello, join, kind, provide,
};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);

fn datagrams() -> io::Result<(File, UnixDatagram)> {
    let (a, b) = UnixDatagram::pair()?;
    b.set_read_timeout(Some(WAIT))?;
    b.set_write_timeout(Some(WAIT))?;
    Ok((File::from(OwnedFd::from(a)), b))
}

fn worker() -> io::Result<(File, UnixStream)> {
    let (a, b) = UnixStream::pair()?;
    a.set_nonblocking(true)?;
    b.set_read_timeout(Some(WAIT))?;
    b.set_write_timeout(Some(WAIT))?;
    Ok((File::from(OwnedFd::from(a)), b))
}

fn fd(file: File) -> ReservedLink {
    ReservedLink::Direct(Inherited::Datagram {
        socket: file,
        udp: false,
    })
}

fn read_header(socket: &UnixDatagram) -> io::Result<Header> {
    let mut packet = [0; HEADER + 1];
    assert_eq!(socket.recv(&mut packet)?, HEADER);
    Ok(packet[..HEADER].try_into().unwrap())
}

fn read_frame(worker: &mut UnixStream, expected: &[u8]) -> io::Result<()> {
    let mut bytes = vec![0; expected.len()];
    worker.read_exact(&mut bytes)?;
    assert_eq!(bytes, expected);
    Ok(())
}

fn frame(len: usize) -> Vec<u8> {
    let mut buf = (len as u16).to_be_bytes().to_vec();
    buf.resize(len + 2, 7);
    buf
}

#[test]
fn connected_pair_delivers_bidirectional_frames_and_close() -> io::Result<()> {
    let (listener, client) = datagrams()?;
    let (channel, mut server) = worker()?;
    let _service = provide(fd(listener), LinkSlot::from_raw(3), vec![channel])?;
    let (slot, channel, client) = connect(fd(File::from(OwnedFd::from(client))))?;
    assert_eq!(slot, LinkSlot::from_raw(4));
    let mut downstream = UnixStream::from(OwnedFd::from(channel));
    downstream.set_nonblocking(false)?;
    downstream.set_read_timeout(Some(WAIT))?;
    read_frame(&mut server, &[0, 0])?;
    read_frame(&mut downstream, &[0, 0])?;
    let small = frame(14);
    downstream.write_all(&small[..1])?;
    downstream.write_all(&small[1..])?;
    read_frame(&mut server, &small)?;
    let large = frame(FRAME);
    server.write_all(&large)?;
    read_frame(&mut downstream, &large)?;
    drop(client);
    assert_eq!(server.read(&mut [0])?, 0);
    Ok(())
}

#[test]
fn client_repeats_identical_messages_after_loss() -> io::Result<()> {
    let (client, server) = datagrams()?;
    let task = std::thread::spawn(move || join(std::iter::once(Ok(Endpoint::connected(client)))));
    let first = read_header(&server)?;
    assert_eq!(read_header(&server)?, first);
    let mut offer = kind(first, OFFER);
    offer[8] = 3;
    offer[25..].fill(4);
    server.send(&offer)?;
    let accepted = kind(offer, ACCEPT);
    assert_eq!(read_header(&server)?, accepted);
    assert_eq!(read_header(&server)?, accepted);
    server.send(&kind(offer, START))?;
    assert_eq!(read_header(&server)?, kind(offer, READY));
    assert_eq!(task.join().unwrap()?.1, accepted);
    Ok(())
}

#[test]
fn a_silent_address_does_not_prevent_reaching_the_next_provider() -> io::Result<()> {
    // Socket pairs avoid DNS, port reservations, and timing-dependent ICMP.
    let (first, silent) = datagrams()?;
    let (second, provider) = datagrams()?;
    let (channel, mut guest) = worker()?;
    let _service = provide(
        fd(File::from(OwnedFd::from(provider))),
        LinkSlot::from_raw(2),
        vec![channel],
    )?;
    let (_socket, session) = join(
        [first, second]
            .into_iter()
            .map(|socket| Ok(Endpoint::connected(socket))),
    )?;
    assert_eq!(session[8], 3);
    read_frame(&mut guest, &[0, 0])?;
    assert_eq!(read_header(&silent)?[7], super::HELLO);
    Ok(())
}

#[test]
fn losing_a_selected_provider_never_connects_to_a_different_one() -> io::Result<()> {
    let (first, provider) = datagrams()?;
    let task = std::thread::spawn(move || {
        join([Some(first), None].into_iter().map(|socket| {
            Ok(Endpoint::connected(
                socket.expect("provider was already selected"),
            ))
        }))
    });
    let mut offer = kind(read_header(&provider)?, OFFER);
    offer[8] = 1;
    provider.send(&offer)?;
    assert_eq!(read_header(&provider)?, kind(offer, ACCEPT));
    drop(provider);
    assert!(task.join().unwrap().is_err());
    Ok(())
}

#[test]
fn duplicate_setup_early_frames_and_bad_packets_do_not_change_carrier() -> io::Result<()> {
    let (listener, peer) = datagrams()?;
    let (channel, mut guest) = worker()?;
    let _service = provide(fd(listener), LinkSlot::UNASSIGNED, vec![channel])?;
    let hello = hello()?;
    peer.send(&hello)?;
    let offer = read_header(&peer)?;
    assert_eq!(offer[7], OFFER);
    peer.send(&hello)?;
    assert_eq!(read_header(&peer)?, offer);
    peer.send(&kind(offer, ACCEPT))?;
    assert_eq!(read_header(&peer)?, kind(offer, START));
    // Lose the first READY. The provider retransmits START independently.
    assert_eq!(read_header(&peer)?, kind(offer, START));
    let mut data = kind(offer, DATA).to_vec();
    data.extend(frame(14));
    peer.send(&data)?;
    for _ in 0..2 {
        peer.send(&kind(offer, READY))?;
    }
    read_frame(&mut guest, &[0, 0])?;
    let mut stale = kind(offer, CLOSE);
    stale[9] ^= 1;
    peer.send(&stale)?;
    let mut bad_length = data.clone();
    bad_length[HEADER + 1] = 15;
    peer.send(&bad_length)?;
    let mut large = kind(offer, DATA).to_vec();
    large.extend(frame(FRAME));
    assert_eq!(large.len(), MAX_RECORD);
    large.push(1);
    peer.send(&large)?;
    peer.send(&large[..MAX_RECORD])?;
    read_frame(&mut guest, &frame(FRAME))?;
    peer.send(&kind(offer, CLOSE))?;
    assert_eq!(guest.read(&mut [0])?, 0);
    Ok(())
}

#[test]
fn close_precedes_late_data_in_one_batch() -> io::Result<()> {
    let (listener, _peer) = datagrams()?;
    let socket = Endpoint::connected(listener);
    let (channel, _guest) = worker()?;
    let mut ports = [Port::new(LinkSlot::from_raw(1), channel)];
    dispatch(&socket, &mut ports, true, None, &hello()?)?;
    let session = ports[0].peer.as_ref().unwrap().session;
    for code in [ACCEPT, READY, CLOSE] {
        dispatch(&socket, &mut ports, true, None, &kind(session, code))?;
    }
    let mut late = kind(session, DATA).to_vec();
    late.extend(frame(14));
    dispatch(&socket, &mut ports, true, None, &late)?;
    assert!(!ports[0].maintain(&socket));
    Ok(())
}

#[test]
fn expired_challenge_releases_slot_but_active_session_is_never_reassigned() -> io::Result<()> {
    let (listener, _peer) = datagrams()?;
    let socket = Endpoint::connected(listener);
    let (channel, _guest) = worker()?;
    let mut ports = [Port::new(LinkSlot::from_raw(1), channel)];
    let hello = hello()?;
    dispatch(&socket, &mut ports, true, None, &hello)?;
    let first = ports[0].peer.as_ref().unwrap().session;
    ports[0].peer.as_mut().unwrap().expires = Instant::now();
    assert!(ports[0].maintain(&socket));
    assert!(ports[0].peer.is_none());
    dispatch(&socket, &mut ports, true, None, &hello)?;
    let second = ports[0].peer.as_ref().unwrap().session;
    assert_ne!(first, second);
    for code in [ACCEPT, READY] {
        dispatch(&socket, &mut ports, true, None, &kind(first, code))?;
    }
    assert!(!ports[0].online);
    for code in [ACCEPT, READY] {
        dispatch(&socket, &mut ports, true, None, &kind(second, code))?;
    }
    assert!(ports[0].online);
    let other = std::net::SocketAddr::from(([127, 0, 0, 1], 9900));
    dispatch(
        &socket,
        &mut ports,
        true,
        Some(other.into()),
        &kind(second, CLOSE),
    )?;
    assert!(!ports[0].closed);
    ports[0].peer.as_mut().unwrap().expires = Instant::now();
    assert!(!ports[0].maintain(&socket));
    Ok(())
}
