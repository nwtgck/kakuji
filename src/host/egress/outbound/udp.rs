//! Host sockets for authorized UDP destinations. The requested address can
//! be a guest-local alias. Only the host's connected socket sees the real IP.
use super::relay::datagram::{IDLE, MAX_ASSOCIATIONS, connect, sent};
use super::relay::{Pending, UdpQueue};
use super::{addresses, background};
use rustix::event::{PollFd, PollFlags};
use std::collections::BTreeMap;
use std::io;
use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::mpsc::TryRecvError;
use std::time::{Duration, Instant};

// Independent of TCP dials. Buffer at most 2 MiB of payload across all
// lookups. A resolver still running after timeout keeps its slot, not data.
const MAX_LOOKUPS: usize = 8;
const MAX_WAITING: usize = 4;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(super) struct Peers {
    sockets: BTreeMap<u32, Peer>,
    lookups: BTreeMap<u32, Lookup>,
    next: u32,
}

struct Peer {
    target: SocketAddrV4,
    socket: UdpSocket,
    last_seen: Instant,
}

struct Lookup {
    target: SocketAddrV4,
    job: Pending<SocketAddr>,
    deadline: Instant,
    waiting: Vec<Vec<u8>>,
}

impl Peers {
    pub(super) fn send(&mut self, id: u32, target: SocketAddrV4, name: Option<&str>, data: &[u8]) {
        let now = Instant::now();
        if let Some(peer) = self.sockets.get_mut(&id) {
            if now.duration_since(peer.last_seen) < IDLE {
                if peer.target == target && sent(data.len(), || peer.socket.send(data)) {
                    peer.last_seen = now;
                }
                return;
            }
            self.sockets.remove(&id);
        }
        if let Some(lookup) = self.lookups.get_mut(&id) {
            if lookup.target == target
                && lookup.deadline > now
                && lookup.waiting.len() < MAX_WAITING
            {
                lookup.waiting.push(data.to_vec());
            }
            return;
        }
        let Some(name) = name else {
            Self::open(&mut self.sockets, id, target, target.into(), [data], now);
            return;
        };
        if self.lookups.len() >= MAX_LOOKUPS {
            return;
        }
        let name = name.to_owned();
        let Ok(job) = background(move || {
            // UDP connect cannot tell us whether a peer will reply. Prefer
            // IPv4 for the guest's A record, falling back to IPv6-only names.
            addresses(&name, target.port())?
                .take(32)
                .min_by_key(SocketAddr::is_ipv6)
                .ok_or_else(|| io::ErrorKind::HostUnreachable.into())
        }) else {
            return;
        };
        self.lookups.insert(
            id,
            Lookup {
                target,
                job,
                deadline: now + TIMEOUT,
                waiting: vec![data.to_vec()],
            },
        );
    }

    fn open<'a>(
        sockets: &mut BTreeMap<u32, Peer>,
        id: u32,
        target: SocketAddrV4,
        address: SocketAddr,
        data: impl IntoIterator<Item = &'a [u8]>,
        now: Instant,
    ) {
        let Ok(socket) = connect(address) else { return };
        let mut delivered = false;
        for packet in data {
            delivered |= sent(packet.len(), || socket.send(packet));
        }
        if !delivered {
            return;
        }
        if sockets.len() >= MAX_ASSOCIATIONS
            && let Some((&oldest, _)) = sockets.iter().min_by_key(|(_, peer)| peer.last_seen)
        {
            sockets.remove(&oldest);
        }
        sockets.insert(
            id,
            Peer {
                target,
                socket,
                last_seen: now,
            },
        );
    }

    pub(super) fn collect(&mut self, buffer: &mut [u8], packets: &mut UdpQueue) {
        if self.sockets.is_empty() && self.lookups.is_empty() {
            return;
        }
        let now = Instant::now();
        self.sockets
            .retain(|_, peer| now.duration_since(peer.last_seen) < IDLE);
        self.lookups.retain(|&id, lookup| {
            if lookup.deadline <= now {
                lookup.waiting.clear();
            }
            match lookup.job.result.try_recv() {
                Err(TryRecvError::Empty) => return true,
                Ok(Ok(address)) if !lookup.waiting.is_empty() => {
                    Self::open(
                        &mut self.sockets,
                        id,
                        lookup.target,
                        address,
                        lookup.waiting.iter().map(Vec::as_slice),
                        now,
                    );
                }
                Ok(_) | Err(TryRecvError::Disconnected) => {}
            }
            false
        });
        let start = self.next;
        for range in [start..=u32::MAX, 0..=start.saturating_sub(1)] {
            for (&id, peer) in self.sockets.range_mut(range) {
                if packets.full() {
                    self.next = id;
                    return;
                }
                if let Ok(len) = peer.socket.recv(buffer)
                    && packets.push(id, peer.target, &buffer[..len])
                {
                    peer.last_seen = now;
                }
            }
        }
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.sockets
            .values()
            .map(|peer| peer.last_seen + IDLE)
            .chain(
                self.lookups
                    .values()
                    .filter(|lookup| !lookup.waiting.is_empty())
                    .map(|lookup| lookup.deadline),
            )
            .min()
    }

    pub(super) fn poll_fds<'a>(&'a self, fds: &mut Vec<PollFd<'a>>, receive: bool) {
        fds.extend(
            self.lookups
                .values()
                .map(|lookup| PollFd::new(&lookup.job.ready, PollFlags::IN)),
        );
        if receive {
            fds.extend(
                self.sockets
                    .values()
                    .map(|peer| PollFd::new(&peer.socket, PollFlags::IN)),
            );
        }
    }
}

#[cfg(test)]
mod test;
