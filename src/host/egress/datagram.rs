use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::BorrowedFd;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};

use super::Side;
use super::channel::{Channel, MAX_DATAGRAM, Packet};

pub(crate) const MAX_ASSOCIATIONS: usize = 64;
const MAX_PENDING: usize = 16;
pub(crate) const IDLE: Duration = Duration::from_secs(60);

pub(crate) trait RedirectUdp: Send {
    fn socket(&self) -> BorrowedFd<'_>;
    // Both methods use the application's original (source, destination).
    fn receive(&mut self) -> io::Result<Option<(SocketAddrV4, SocketAddrV4, &[u8])>>;
    fn reply(
        &mut self,
        source: SocketAddrV4,
        destination: SocketAddrV4,
        data: &[u8],
    ) -> io::Result<usize>;
}

struct Flow {
    source: SocketAddrV4,
    target: SocketAddrV4,
    last_seen: Instant,
}

// Keep busy outbound flows out of the fixed port and DNS queues. Even
// maximum-sized datagrams cost less than 1 MiB per end.
#[derive(Default)]
pub(crate) struct UdpQueue(VecDeque<(u32, SocketAddrV4, Vec<u8>)>);

impl UdpQueue {
    pub(crate) fn full(&self) -> bool {
        self.0.len() >= MAX_PENDING
    }

    pub(crate) fn push(&mut self, id: u32, peer: SocketAddrV4, data: &[u8]) -> bool {
        if !self.full() && data.len() <= MAX_DATAGRAM {
            self.0.push_back((id, peer, data.to_vec()));
            return true;
        }
        false
    }
}

pub(super) struct Datagrams {
    listeners: Vec<(UdpSocket, u16)>,
    incoming: BTreeMap<u32, Incoming>,
    // A forwarded UDP peer can stay active indefinitely. Keep the one-shot
    // DNS requests in their own bounded pool, sharing only the ID sequence.
    questions: BTreeMap<u32, Incoming>,
    outgoing: BTreeMap<(u32, u16), Outgoing>,
    pending: VecDeque<(u32, u16, Vec<u8>)>,
    pub(super) redirect: Option<Box<dyn RedirectUdp>>,
    pub(super) udp: UdpQueue,
    udp_turn: bool,
    flows: BTreeMap<u32, Flow>,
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
pub(crate) fn sent(size: usize, mut send: impl FnMut() -> io::Result<usize>) -> bool {
    loop {
        match send() {
            Ok(count) => return count == size,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

// A connected UDP socket accepts only replies from the selected peer.
pub(crate) fn connect(target: SocketAddr) -> io::Result<UdpSocket> {
    let bind = if target.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let socket = UdpSocket::bind(bind)?;
    socket.set_nonblocking(true)?;
    socket.connect(target)?;
    Ok(socket)
}

impl Datagrams {
    pub(super) fn new(side: Side) -> Self {
        Self {
            listeners: Vec::new(),
            targets: BTreeMap::new(),
            incoming: BTreeMap::new(),
            questions: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            pending: VecDeque::new(),
            redirect: None,
            udp: UdpQueue::default(),
            udp_turn: false,
            flows: BTreeMap::new(),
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
        // A single host read batch can contain every outstanding question.
        // Reserve room for their small answers even with a full UDP queue.
        // An empty answer also releases the guest's slot.
        if self.pending.len() < MAX_PENDING + MAX_ASSOCIATIONS {
            self.pending.push_back((id, 0, answer));
        }
    }

    fn can_receive(&self, port: u16) -> bool {
        // Leave excess questions queued in Linux. Don't poll a readable
        // socket again until a reply or expiration frees a slot.
        port != 0 || self.questions.len() < MAX_ASSOCIATIONS
    }

    pub(super) fn receive(&mut self, id: u32, port: u16, data: &[u8]) {
        let now = Instant::now();
        if self.side.owns(id) {
            // A reply can only use the publication that received the datagram.
            let routes = if port == 0 {
                &mut self.questions
            } else {
                &mut self.incoming
            };
            if let Some(client) = routes.get_mut(&id) {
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
                    routes.remove(&id);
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
        let Ok(socket) = connect(target) else {
            return;
        };
        if !sent(data.len(), || socket.send(data)) {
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

    pub(super) fn flush_one(&mut self, channel: &mut Channel) -> io::Result<bool> {
        if (self.pending.is_empty() || self.udp_turn)
            && let Some((id, target, data)) = self.udp.0.front()
        {
            if !Packet::Udp(*target, data).send(channel, *id)? {
                return Ok(false);
            }
            self.udp.0.pop_front();
            self.udp_turn = false;
            return Ok(true);
        }
        let Some((id, port, data)) = self.pending.front() else {
            return Ok(false);
        };
        if !Packet::Datagram(*port, data).send(channel, *id)? {
            return Ok(false);
        }
        self.pending.pop_front();
        self.udp_turn = true;
        Ok(true)
    }

    pub(super) fn pump(&mut self, channel: &mut Channel, buffer: &mut [u8]) -> io::Result<()> {
        if !self.listeners.is_empty() || !self.outgoing.is_empty() {
            self.collect(buffer);
        }
        while self.flush_one(channel)? {}
        Ok(())
    }

    pub(super) fn collect_udp(&mut self) {
        let Some(redirect) = &mut self.redirect else {
            return;
        };
        let now = Instant::now();
        self.flows
            .retain(|_, flow| now.duration_since(flow.last_seen) < IDLE);
        for _ in 0..MAX_PENDING {
            if self.udp.full() {
                break;
            }
            let Ok(Some((source, target, data))) = redirect.receive() else {
                break;
            };
            if data.len() > MAX_DATAGRAM {
                continue;
            }
            let id = if let Some((&id, flow)) = self
                .flows
                .iter_mut()
                .find(|(_, flow)| flow.source == source && flow.target == target)
            {
                flow.last_seen = now;
                id
            } else {
                let id = self.next;
                if !self.side.owns(id) || id == 0 {
                    continue;
                }
                self.next = id.wrapping_add(1);
                // A denied or unanswered destination must not prevent the
                // next request. IDs are never reused, even after eviction.
                if self.flows.len() >= MAX_ASSOCIATIONS
                    && let Some((&oldest, _)) = self.flows.iter().min_by_key(|(_, f)| f.last_seen)
                {
                    self.flows.remove(&oldest);
                }
                self.flows.insert(
                    id,
                    Flow {
                        source,
                        target,
                        last_seen: now,
                    },
                );
                id
            };
            self.udp.push(id, target, data);
        }
    }

    pub(super) fn deliver(&mut self, id: u32, target: SocketAddrV4, data: &[u8]) {
        let now = Instant::now();
        if let Some(flow) = self.flows.get_mut(&id)
            && flow.target == target
            && now.duration_since(flow.last_seen) < IDLE
            && let Some(redirect) = &mut self.redirect
            && sent(data.len(), || redirect.reply(flow.source, target, data))
        {
            flow.last_seen = now;
        }
    }

    fn collect(&mut self, buffer: &mut [u8]) {
        let now = Instant::now();
        self.incoming
            .retain(|_, client| now.duration_since(client.last_seen) < IDLE);
        self.questions
            .retain(|_, client| now.duration_since(client.last_seen) < IDLE);
        self.outgoing
            .retain(|_, association| now.duration_since(association.last_seen) < IDLE);
        // Reuse the frame buffer, with room to detect oversized IPv6 packets.
        debug_assert!(buffer.len() > MAX_DATAGRAM);
        for listener in 0..self.listeners.len() {
            let (socket, port) = &self.listeners[listener];
            if self.pending.len() >= MAX_PENDING {
                break;
            }
            if !self.can_receive(*port) {
                continue;
            }
            let Ok((len, peer)) = socket.recv_from(buffer) else {
                continue;
            };
            if len > MAX_DATAGRAM {
                continue;
            }
            let routes = if *port == 0 {
                &mut self.questions
            } else {
                &mut self.incoming
            };
            let room = routes.len() < MAX_ASSOCIATIONS;
            let id = match routes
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
                    routes.insert(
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
            if self.pending.len() >= MAX_PENDING {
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
            .chain(self.questions.values())
            .map(|c| c.last_seen)
            .chain(self.outgoing.values().map(|c| c.last_seen))
            .min()
            .map(|last| last + IDLE)
    }

    pub(super) fn has_pending(&self) -> bool {
        !self.pending.is_empty() || !self.udp.0.is_empty()
    }

    pub(super) fn udp_deadline(&self) -> Option<Instant> {
        self.flows.values().map(|flow| flow.last_seen + IDLE).min()
    }

    pub(super) fn poll_udp<'a>(&'a self, fds: &mut Vec<PollFd<'a>>) {
        if let Some(redirect) = &self.redirect
            && !self.udp.full()
        {
            fds.push(PollFd::from_borrowed_fd(redirect.socket(), PollFlags::IN));
        }
    }

    pub(super) fn poll_fds<'a>(&'a self, fds: &mut Vec<PollFd<'a>>) {
        if self.pending.len() < MAX_PENDING {
            fds.extend(
                self.listeners
                    .iter()
                    .filter(|(_, port)| self.can_receive(*port))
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
fn dns_replies_fit_even_with_a_full_udp_queue() {
    let mut host = Datagrams::new(Side::Host);
    host.pending.resize(MAX_PENDING, (1, 5353, vec![1]));
    for id in 1..=MAX_ASSOCIATIONS as u32 {
        host.reply(id, vec![2]);
    }
    host.reply(u32::MAX, vec![3]);
    assert_eq!(host.pending.len(), MAX_PENDING + MAX_ASSOCIATIONS);
    assert_eq!(
        host.pending.pop_back(),
        Some((MAX_ASSOCIATIONS as u32, 0, vec![2]))
    );
}

#[test]
fn full_dns_pool_waits_in_linux_and_leaves_udp_forwarding_available() -> io::Result<()> {
    let mut guest = Datagrams::new(Side::Guest);
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = dns.local_addr()?;
    dns.set_read_timeout(Some(Duration::from_secs(2)))?;
    guest.publish(0, dns);
    let mut buffer = vec![0; MAX_DATAGRAM + 1];
    let first = guest.next;
    for _ in 0..MAX_ASSOCIATIONS {
        peer.send_to(b"query", addr)?;
        guest.collect(&mut buffer);
        guest.pending.pop_front().expect("submitted query");
    }
    peer.send_to(b"next", addr)?;
    let mut watched = Vec::new();
    guest.poll_fds(&mut watched);
    assert!(watched.is_empty());
    assert!(guest.deadline().is_some());

    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    udp.set_nonblocking(true)?;
    peer.send_to(b"forward", udp.local_addr()?)?;
    guest.publish(5353, udp);
    guest.collect(&mut buffer);
    assert_eq!(guest.pending.pop_front().unwrap().1, 5353);

    // Even an empty DNS response retires its ID and frees a query slot.
    guest.receive(first, 0, &[]);
    guest.collect(&mut buffer);
    assert_eq!(guest.pending.pop_front().unwrap().2, b"next");
    Ok(())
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

#[cfg(test)]
#[path = "datagram/test.rs"]
mod test;
