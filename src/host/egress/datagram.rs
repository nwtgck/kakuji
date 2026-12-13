use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};

use super::Side;
use super::channel::{Channel, MAX_DATAGRAM, Packet};

const MAX_ASSOCIATIONS: usize = 64;
const MAX_PENDING: usize = 16;
const IDLE: Duration = Duration::from_secs(60);

pub(super) struct Datagrams {
    listeners: Vec<(UdpSocket, u16)>,
    incoming: BTreeMap<u32, Incoming>,
    outgoing: BTreeMap<(u32, u16), Outgoing>,
    pending: VecDeque<(u32, u16, Vec<u8>)>,
    side: Side,
    next: u32,
    targets: BTreeMap<u16, SocketAddr>,
}

struct Incoming {
    listener: usize,
    peer: SocketAddr,
    last_seen: Instant,
}

struct Outgoing {
    socket: UdpSocket,
    last_seen: Instant,
}

// UDP forwarding is best-effort. A dropped datagram must not reserve a
// socket or extend an idle route. Retry only interruptions before delivery.
fn sent(size: usize, mut send: impl FnMut() -> io::Result<usize>) -> bool {
    loop {
        match send() {
            Ok(count) => return count == size,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

impl Datagrams {
    pub(super) fn new(side: Side) -> Self {
        Self {
            listeners: Vec::new(),
            targets: BTreeMap::new(),
            incoming: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            pending: VecDeque::new(),
            side,
            next: side.first_id(),
        }
    }

    pub(super) fn publish(&mut self, port: u16, socket: UdpSocket) {
        self.listeners.push((socket, port));
    }

    pub(super) fn target(&mut self, port: u16, address: SocketAddr) {
        self.targets.insert(port, address);
    }

    pub(super) fn reply(&mut self, id: u32, answer: Vec<u8>) {
        if self.pending.len() < MAX_PENDING {
            self.pending.push_back((id, 0, answer));
        }
    }

    pub(super) fn receive(&mut self, id: u32, port: u16, data: &[u8]) {
        let now = Instant::now();
        if self.side.owns(id) {
            // A reply can only use the publication that received the datagram.
            if let Some(client) = self.incoming.get_mut(&id) {
                let (socket, guest_port) = &self.listeners[client.listener];
                if *guest_port != port || now.duration_since(client.last_seen) >= IDLE {
                    return;
                }
                if port == 0 {
                    // One ID per DNS question. A resolver often opens a fresh
                    // socket on every call. Release its slot on the first reply.
                    if !data.is_empty() {
                        let _ = socket.send_to(data, client.peer);
                    }
                    self.incoming.remove(&id);
                } else if sent(data.len(), || socket.send_to(data, client.peer)) {
                    client.last_seen = now;
                }
            }
        } else if let Some(&target) = self.targets.get(&port) {
            self.send(id, port, target, data, now);
        }
    }

    fn send(&mut self, source: u32, port: u16, target: SocketAddr, data: &[u8], now: Instant) {
        let key = (source, port);
        if let Some(association) = self.outgoing.get_mut(&key)
            && now.duration_since(association.last_seen) < IDLE
        {
            if sent(data.len(), || association.socket.send(data)) {
                association.last_seen = now;
            }
            return;
        }
        self.outgoing
            .retain(|_, association| now.duration_since(association.last_seen) < IDLE);
        if self.outgoing.len() >= MAX_ASSOCIATIONS {
            return;
        }
        let bind = if target.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let Ok(socket) = UdpSocket::bind(bind) else {
            return;
        };
        if socket.set_nonblocking(true).is_err()
            || socket.connect(target).is_err()
            || !sent(data.len(), || socket.send(data))
        {
            return;
        }
        self.outgoing.insert(
            key,
            Outgoing {
                socket,
                last_seen: now,
            },
        );
    }

    pub(super) fn pump(&mut self, channel: &mut Channel, buffer: &mut [u8]) -> io::Result<()> {
        if !self.listeners.is_empty() || !self.outgoing.is_empty() {
            self.collect(buffer);
        }
        while let Some((id, port, data)) = self.pending.front() {
            if !Packet::Datagram(*port, data).send(channel, *id)? {
                break;
            }
            self.pending.pop_front();
        }
        Ok(())
    }

    fn collect(&mut self, buffer: &mut [u8]) {
        let now = Instant::now();
        self.incoming
            .retain(|_, client| now.duration_since(client.last_seen) < IDLE);
        self.outgoing
            .retain(|_, association| now.duration_since(association.last_seen) < IDLE);
        // Reuse the frame buffer, with room to detect oversized IPv6 packets.
        debug_assert!(buffer.len() > MAX_DATAGRAM);
        for listener in 0..self.listeners.len() {
            let (socket, port) = &self.listeners[listener];
            if self.pending.len() == MAX_PENDING {
                break;
            }
            let Ok((len, peer)) = socket.recv_from(buffer) else {
                continue;
            };
            if len > MAX_DATAGRAM {
                continue;
            }
            let room = self.incoming.len() < MAX_ASSOCIATIONS;
            let id = match self
                .incoming
                .iter_mut()
                .find(|(_, flow)| *port != 0 && flow.listener == listener && flow.peer == peer)
            {
                Some((&id, flow)) => {
                    flow.last_seen = now;
                    id
                }
                None if room => {
                    let id = self.next;
                    if !self.side.owns(id) || id == 0 {
                        continue;
                    }
                    self.next = id.wrapping_add(1);
                    self.incoming.insert(
                        id,
                        Incoming {
                            listener,
                            peer,
                            last_seen: now,
                        },
                    );
                    id
                }
                None => continue,
            };
            self.pending.push_back((id, *port, buffer[..len].to_vec()));
        }
        for (&(source, port), association) in &mut self.outgoing {
            if self.pending.len() == MAX_PENDING {
                break;
            }
            if let Ok(len) = association.socket.recv(buffer)
                && len <= MAX_DATAGRAM
            {
                association.last_seen = now;
                self.pending
                    .push_back((source, port, buffer[..len].to_vec()));
            }
        }
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.incoming
            .values()
            .map(|c| c.last_seen)
            .chain(self.outgoing.values().map(|c| c.last_seen))
            .min()
            .map(|last| last + IDLE)
    }

    pub(super) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub(super) fn poll_fds<'a>(&'a self, fds: &mut Vec<PollFd<'a>>) {
        if self.pending.len() < MAX_PENDING {
            fds.extend(
                self.listeners
                    .iter()
                    .map(|(socket, _)| PollFd::new(socket, PollFlags::IN)),
            );
            fds.extend(
                self.outgoing
                    .values()
                    .map(|route| PollFd::new(&route.socket, PollFlags::IN)),
            );
        }
    }
}

#[test]
fn replies_stay_on_the_original_udp_publication() -> io::Result<()> {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    peer.set_nonblocking(true)?;
    let mut host = Datagrams::new(Side::Host);
    host.publish(53, UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?);
    let id = host.next;
    host.incoming.insert(
        id,
        Incoming {
            listener: 0,
            peer: peer.local_addr()?,
            last_seen: Instant::now(),
        },
    );
    host.receive(id, 54, b"wrong publication");
    host.receive(id + 1, 53, b"unknown client");
    host.receive(1, 53, b"wrong direction");
    assert!(host.outgoing.is_empty());
    let mut buf = [0; 32];
    assert_eq!(
        peer.recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    host.receive(id, 53, b"reply");
    peer.set_nonblocking(false)?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let size = peer.recv(&mut buf)?;
    assert_eq!(&buf[..size], b"reply");
    Ok(())
}

#[test]
fn failed_udp_writes_do_not_create_or_refresh_a_route() -> io::Result<()> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let target = socket.local_addr()?;
    let mut relay = Datagrams::new(Side::Host);
    let start = Instant::now();
    // Force a local send failure, independent of an ICMP response.
    let oversized = vec![0; MAX_DATAGRAM + 1];
    relay.send(1, 2, target, &oversized, start);
    assert!(relay.outgoing.is_empty());
    relay.send(1, 2, target, b"ok", start);
    let mut buffer = [0; 16];
    let (len, peer) = socket.recv_from(&mut buffer)?;
    assert_eq!(&buffer[..len], b"ok");
    let later = start + Duration::from_secs(1);
    relay.send(1, 2, target, &oversized, later);
    assert_eq!(relay.outgoing[&(1, 2)].last_seen, start);
    relay.send(1, 2, target, b"retry", later);
    let (len, retry) = socket.recv_from(&mut buffer)?;
    assert_eq!(retry, peer);
    assert_eq!(&buffer[..len], b"retry");
    assert_eq!(relay.outgoing[&(1, 2)].last_seen, later);
    relay.send(1, 2, target, &oversized, later + IDLE);
    assert!(relay.outgoing.is_empty());
    Ok(())
}
