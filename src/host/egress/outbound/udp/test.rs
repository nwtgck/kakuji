use super::*;
use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;

#[test]
fn reusing_an_id_cannot_retarget_a_socket_or_refresh_an_idle_one() -> io::Result<()> {
    let mut peers = Peers::default();
    let bind = (Ipv4Addr::LOCALHOST, 0);
    let dest = UdpSocket::bind(bind)?;
    dest.set_read_timeout(Some(Duration::from_secs(2)))?;
    let other = UdpSocket::bind(bind)?;
    other.set_nonblocking(true)?;
    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, dest.local_addr()?.port());
    let wrong = SocketAddrV4::new(Ipv4Addr::LOCALHOST, other.local_addr()?.port());
    peers.send(1, target, None, b"");
    let mut buf = [0; 64];
    let (n, first) = dest.recv_from(&mut buf)?;
    assert_eq!(n, 0);
    let original = peers.sockets[&1].last_seen;
    peers.send(1, wrong, None, b"wrong");
    assert_eq!(peers.sockets[&1].last_seen, original);
    peers.send(1, target, None, b"ok");
    let (n, again) = dest.recv_from(&mut buf)?;
    assert_eq!(&buf[..n], b"ok");
    assert_eq!(again, first);
    assert_eq!(
        other.recv_from(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    peers.send(2, target, None, b"another");
    let (_, second) = dest.recv_from(&mut buf)?;
    assert_ne!(first, second);
    peers.sockets.get_mut(&1).unwrap().last_seen -= IDLE;
    peers.collect(&mut buf, &mut UdpQueue::default());
    assert!(!peers.sockets.contains_key(&1));
    assert!(peers.sockets.contains_key(&2));
    Ok(())
}

#[test]
fn a_delayed_lookup_is_bounded_and_never_sends_expired_data() -> io::Result<()> {
    let mut peers = Peers::default();
    let dest = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    dest.set_nonblocking(true)?;
    let target = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 3), dest.local_addr()?.port());
    let (ready, _worker) = UnixStream::pair()?;
    let (send, result) = mpsc::channel();
    peers.lookups.insert(
        1,
        Lookup {
            target,
            job: Pending { ready, result },
            deadline: Instant::now() + TIMEOUT,
            waiting: Vec::new(),
        },
    );
    let name = Some("localhost");
    let wrong = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 4), target.port());
    peers.send(1, wrong, name, b"wrong");
    assert!(peers.lookups[&1].waiting.is_empty());
    for _ in 0..MAX_WAITING + 1 {
        peers.send(1, target, name, b"queued");
    }
    assert_eq!(peers.lookups[&1].waiting.len(), MAX_WAITING);
    peers.lookups.get_mut(&1).unwrap().deadline = Instant::now();
    let mut buf = [0; 64];
    let mut packets = UdpQueue::default();
    peers.collect(&mut buf, &mut packets);
    assert!(peers.lookups[&1].waiting.is_empty());
    assert!(peers.deadline().is_none());
    send.send(Ok(dest.local_addr()?)).unwrap();
    peers.collect(&mut buf, &mut packets);
    assert!(peers.lookups.is_empty());
    assert!(peers.sockets.is_empty());
    assert_eq!(
        dest.recv_from(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
fn busy_resolvers_do_not_block_literal_addresses() -> io::Result<()> {
    let mut peers = Peers::default();
    let mut workers = Vec::new();
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    server.set_read_timeout(Some(Duration::from_secs(2)))?;
    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, server.local_addr()?.port());
    for id in 1..=MAX_LOOKUPS as u32 {
        let (ready, notifier) = UnixStream::pair()?;
        let (send, result) = mpsc::channel();
        workers.push((send, notifier));
        peers.lookups.insert(
            id,
            Lookup {
                target,
                job: Pending { ready, result },
                deadline: Instant::now() + TIMEOUT,
                waiting: vec![vec![0]],
            },
        );
    }
    let id = MAX_LOOKUPS as u32 + 1;
    peers.send(id, target, Some("localhost"), b"overflow");
    assert_eq!(peers.lookups.len(), MAX_LOOKUPS);
    peers.send(id, target, None, b"direct");
    let mut buf = [0; 32];
    let (n, _) = server.recv_from(&mut buf)?;
    assert_eq!(&buf[..n], b"direct");
    drop(workers);
    peers.collect(&mut buf, &mut UdpQueue::default());
    assert!(peers.lookups.is_empty());
    Ok(())
}
