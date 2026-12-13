use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};

use crate::host::{HostError, HostResult};
use crate::network::{Direction, MAX_DATAGRAM, NetworkPolicy, Transport};

use super::{Channel, INCOMING_ID, Packet};

const MAX_ASSOCIATIONS: usize = 64;
const MAX_PENDING: usize = 16;
const IDLE: Duration = Duration::from_secs(60);

pub(super) struct Datagrams {
    listeners: Vec<(UdpSocket, u16)>,
    incoming: BTreeMap<u32, Incoming>,
    outgoing: BTreeMap<(u16, u16), Outgoing>,
    pending: VecDeque<(u32, u16, Vec<u8>)>,
    next: u32,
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
    pub(super) fn new(policy: &NetworkPolicy) -> HostResult<Self> {
        let mut listeners = Vec::new();
        for forward in &policy.forwards {
            if forward.direction == Direction::ToGuest && forward.transport == Transport::Udp {
                let socket = UdpSocket::bind(forward.host)
                    .map_err(|error| HostError::Io(error).context(format!("Binding {forward}")))?;
                socket.set_nonblocking(true)?;
                if forward.host.port() == 0 {
                    eprintln!(
                        "Published {} -> guest:{}/udp",
                        socket.local_addr()?,
                        forward.guest
                    );
                }
                listeners.push((socket, forward.guest));
            }
        }
        Ok(Self {
            listeners,
            incoming: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            pending: VecDeque::new(),
            next: INCOMING_ID + 1,
        })
    }

    pub(super) fn receive(&mut self, policy: &NetworkPolicy, id: u32, port: u16, data: &[u8]) {
        let now = Instant::now();
        if id >= INCOMING_ID {
            // A reply can only use the publication that received the datagram.
            if let Some(client) = self.incoming.get_mut(&id) {
                let (socket, guest_port) = &self.listeners[client.listener];
                if *guest_port == port
                    && now.duration_since(client.last_seen) < IDLE
                    && sent(data.len(), || socket.send_to(data, client.peer))
                {
                    client.last_seen = now;
                }
            }
        } else if let Ok(source) = u16::try_from(id)
            && let Some(target) = policy.forward_to_host(port, Transport::Udp)
        {
            self.send(source, port, target, data, now);
        }
    }

    fn send(&mut self, source: u16, port: u16, target: SocketAddr, data: &[u8], now: Instant) {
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

    pub(super) fn pump(&mut self, channel: &mut Channel) -> io::Result<()> {
        if !self.listeners.is_empty() || !self.outgoing.is_empty() {
            self.collect();
        }
        while let Some((id, port, data)) = self.pending.front() {
            if !channel.try_send(Packet::Datagram(*id, *port, data))? {
                break;
            }
            self.pending.pop_front();
        }
        Ok(())
    }

    fn collect(&mut self) {
        let now = Instant::now();
        self.incoming
            .retain(|_, client| now.duration_since(client.last_seen) < IDLE);
        self.outgoing
            .retain(|_, association| now.duration_since(association.last_seen) < IDLE);
        let mut buffer = [0; MAX_DATAGRAM];
        for listener in 0..self.listeners.len() {
            let (socket, port) = &self.listeners[listener];
            if self.pending.len() == MAX_PENDING {
                break;
            }
            let Ok((len, peer)) = socket.recv_from(&mut buffer) else {
                continue;
            };
            let room = self.incoming.len() < MAX_ASSOCIATIONS;
            let id = match self
                .incoming
                .iter_mut()
                .find(|(_, flow)| flow.listener == listener && flow.peer == peer)
            {
                Some((&id, flow)) => {
                    flow.last_seen = now;
                    id
                }
                None if room => {
                    let id = self.next;
                    let Some(mut next) = id.checked_add(1) else {
                        continue;
                    };
                    if next as u16 == 0 {
                        next += 1;
                    }
                    self.next = next;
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
            if let Ok(len) = association.socket.recv(&mut buffer) {
                association.last_seen = now;
                self.pending
                    .push_back((u32::from(source), port, buffer[..len].to_vec()));
            }
        }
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
fn failed_udp_writes_do_not_create_or_refresh_a_route() -> anyhow::Result<()> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let target = socket.local_addr()?;
    let mut relay = Datagrams::new(&NetworkPolicy::default())?;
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
