use super::inet::{Family, Inet};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::rc::Rc;

use crate::host::egress::INCOMING_ID;
use crate::network::{Destination, MAX_DATAGRAM, PROXY_ADDRESS, Transport};

use super::dns;
use super::tcp_loopback::{SharedNetwork, WOULD_BLOCK};

const DEFAULT_BUFFER: usize = 212_992;
const LOOPBACK_BROADCAST: Ipv4Addr = Ipv4Addr::new(127, 255, 255, 255);
// Charge metadata too, so zero-length datagrams cannot grow a queue indefinitely.
const DATAGRAM_OVERHEAD: usize = 512;

struct Message {
    peer: SocketAddr,
    ttl: u8,
    payload: Vec<u8>,
}

#[derive(Default)]
pub(super) struct ReceiveQueue {
    bound: Cell<Option<SocketAddr>>,
    peer: Cell<Option<SocketAddr>>,
    messages: RefCell<VecDeque<Message>>,
    capacity: Cell<usize>,
    used: Cell<usize>,
    revision: Cell<u64>,
}

impl ReceiveQueue {
    // Return whether this datagram matched a socket. Dropping it because a
    // matching socket's receive queue is full is not a port-unreachable error.
    pub(super) fn deliver(
        &self,
        destination: std::net::IpAddr,
        peer: SocketAddr,
        data: Vec<u8>,
        ttl: u8,
    ) -> bool {
        if self
            .bound
            .get()
            .is_none_or(|bound| !bound.ip().is_unspecified() && bound.ip() != destination)
            || self.peer.get().is_some_and(|connected| connected != peer)
        {
            return false;
        }
        self.push(peer, data, ttl);
        true
    }

    fn push(&self, peer: SocketAddr, payload: Vec<u8>, ttl: u8) {
        let mut messages = self.messages.borrow_mut();
        // One atomic datagram may exceed an otherwise empty receive buffer.
        let charge = payload.len() + DATAGRAM_OVERHEAD;
        let used = self.used.get() + charge;
        if messages.is_empty() || used <= self.capacity.get() {
            self.used.set(used);
            messages.push_back(Message { peer, ttl, payload });
            self.revision.set(self.revision.get().wrapping_add(1));
        }
    }
}

pub(super) struct UdpSocket {
    pub(super) inet: Inet,
    network: SharedNetwork,
    queue: Rc<ReceiveQueue>,
    pending_error: Cell<Option<i32>>,
    pending_send: RefCell<Option<Message>>,
    send_buffer: Cell<usize>,
    pub(super) ttl: Cell<u8>,
    pub(super) receive_ttl: Cell<bool>,
    pub(super) broadcast: Cell<bool>,
    pub(super) nonblocking: Cell<bool>,
    pub(super) receive_errors: Cell<bool>,
}

impl UdpSocket {
    pub(super) fn new(network: SharedNetwork, nonblocking: bool, family: Family) -> Self {
        Self {
            inet: Inet::new(family),
            network,
            queue: Rc::new(ReceiveQueue {
                capacity: Cell::new(DEFAULT_BUFFER),
                ..ReceiveQueue::default()
            }),
            pending_send: RefCell::default(),
            send_buffer: Cell::new(DEFAULT_BUFFER),
            ttl: Cell::new(64),
            receive_ttl: Cell::default(),
            broadcast: Cell::default(),
            pending_error: Cell::default(),
            nonblocking: Cell::new(nonblocking),
            receive_errors: Cell::default(),
        }
    }

    pub(super) fn buffer(&self, receive: bool) -> usize {
        if receive {
            self.queue.capacity.get()
        } else {
            self.send_buffer.get()
        }
    }

    pub(super) fn set_buffer(&self, receive: bool, bytes: usize) {
        if receive {
            self.queue.capacity.set(bytes);
        } else {
            self.send_buffer.set(bytes);
        }
    }

    pub(super) fn bind(&self, mut local: SocketAddr) -> Result<(), i32> {
        if self.queue.bound.get().is_some() {
            return Err(22); // EINVAL
        }
        if !local.ip().is_unspecified()
            && !local.ip().is_loopback()
            && !(self.inet.family == Family::V4 && local.ip() == PROXY_ADDRESS)
            && !matches!(local,SocketAddr::V4(v4) if self.network.borrow().tun.local(*v4.ip()))
        {
            return Err(99); // EADDRNOTAVAIL
        }
        let scope = self.inet.bind_scope(local)?;
        local.set_port(self.network.borrow_mut().reserve_udp(
            local.port(),
            scope,
            self.queue.clone(),
        )?);
        self.inet.record_bind(scope, true);
        self.queue.bound.set(Some(local));
        Ok(())
    }

    pub(super) fn connect(&self, peer: SocketAddr, events: super::Events<'_>) -> Result<(), i32> {
        let peer = self.inet.destination(peer)?;
        self.route(peer, events)?;
        self.queue.peer.set(Some(peer));
        Ok(())
    }

    fn route(&self, peer: SocketAddr, events: super::Events<'_>) -> Result<(), i32> {
        if self.inet.family == Family::V6 {
            if peer.port() == 0 {
                return Err(22);
            }
            if self.queue.bound.get().is_none() {
                self.bind(self.inet.family.unspecified())?;
            }
            return Ok(());
        }
        let SocketAddr::V4(peer) = peer else {
            return Err(97);
        };
        let loopback = *peer.ip() == Ipv4Addr::LOCALHOST
            || (*peer.ip() == LOOPBACK_BROADCAST && self.broadcast.get());
        let link = self.network.borrow().tun.route(*peer.ip());
        let allowed = loopback
            || link.is_some()
            || self.network.borrow().tun.local(*peer.ip())
            || self.network.borrow().egress.as_ref().is_some_and(|egress| {
                peer == dns::ENDPOINT && egress.allows_dns() || incoming_id(peer).is_some()
            });
        if !allowed || peer.port() == 0 {
            events.denied("udp", Destination::Ip(peer), "unsupported_route");
            return Err(13); // EACCES
        }
        if self.queue.bound.get().is_none() {
            let ip = if let Some(link) = link {
                link.address.get().ok_or(99)?
            } else if self.network.borrow().tun.local(*peer.ip()) {
                *peer.ip()
            } else if peer == dns::ENDPOINT {
                PROXY_ADDRESS
            } else {
                Ipv4Addr::LOCALHOST
            };
            self.bind((ip, 0).into())?;
        }
        Ok(())
    }

    pub(super) fn local_addr(&self) -> SocketAddr {
        let mut local = self
            .queue
            .bound
            .get()
            .unwrap_or_else(|| self.inet.family.unspecified());
        if self.inet.family == Family::V6
            && local.ip().is_unspecified()
            && let Some(peer) = self.queue.peer.get()
        {
            local.set_ip(peer.ip());
        }
        self.inet.name(local)
    }

    pub(super) fn peer_addr(&self) -> Result<SocketAddr, i32> {
        self.queue
            .peer
            .get()
            .map(|peer| self.inet.name(peer))
            .ok_or(107) // ENOTCONN
    }

    pub(super) fn take_error(&self) -> Option<i32> {
        self.pending_error.take()
    }

    pub(super) fn send(
        &self,
        data: &[u8],
        peer: Option<SocketAddr>,
        more: bool,
        events: super::Events<'_>,
    ) -> Result<usize, i32> {
        if data.len() > MAX_DATAGRAM {
            return Err(90); // EMSGSIZE
        }
        let pending = self.pending_send.take();
        let peer = pending
            .as_ref()
            .map(|message| message.peer)
            .or(peer)
            .or(self.queue.peer.get())
            .ok_or(89)?; // EDESTADDRREQ
        let peer = self.inet.destination(peer)?;
        self.route(peer, events)?;
        if let Some(error) = self.take_error() {
            return Err(error);
        }
        // A plain local send transfers a single datagram synchronously.
        // MSG_MORE keeps an unfinished datagram on the sending socket, shared
        // by all descriptions. Only these retained bytes need a send budget.
        let written = data.len();
        let assembled;
        let (data, ttl) = if pending.is_some() || more {
            let mut message = pending.unwrap_or_else(|| Message {
                peer,
                ttl: self.ttl.get(),
                payload: Vec::new(),
            });
            let total = message.payload.len() + data.len();
            if total > MAX_DATAGRAM {
                return Err(90);
            }
            if more && total > self.send_buffer.get() {
                return Err(105);
            }
            message.payload.extend_from_slice(data);
            if more {
                self.pending_send.replace(Some(message));
                return Ok(written);
            }
            assembled = message;
            (assembled.payload.as_slice(), assembled.ttl)
        } else {
            (data, self.ttl.get())
        };
        let mut network = self.network.borrow_mut();
        let local = self.local_addr();
        // Keep DNS and redirects on IPv4 sockets. IPv4-mapped IPv6
        // destinations participate in loopback delivery only.
        if self.inet.family == Family::V4
            && let SocketAddr::V4(v4) = peer
        {
            if let Some(link) = network.tun.route(*v4.ip()) {
                if !local.ip().is_unspecified() && local.ip() != link.address.get().ok_or(99)? {
                    return Err(101);
                }
                link.send_udp(local.port(), v4, data, ttl)?;
                return Ok(written);
            }
            if *v4.ip() == LOOPBACK_BROADCAST {
                let source = (Ipv4Addr::LOCALHOST, local.port()).into();
                network.deliver_local_udp(peer, source, data.to_vec(), ttl);
                return Ok(written);
            }
            if v4 == dns::ENDPOINT {
                if data.len() > dns::MAX_QUERY {
                    return Err(90);
                }
                let egress = network.egress.as_mut().expect("DNS network policy");
                if let Some(response) = dns::answer(data, egress, events) {
                    self.queue.push(peer, response, 64);
                }
                return Ok(written);
            }
            if let Some(egress) = network.egress.as_mut()
                && let Some((id, port)) =
                    incoming_id(v4).map(|id| (id, local.port())).or_else(|| {
                        egress
                            .redirects(v4, Transport::Udp)
                            .then_some((u32::from(local.port()), v4.port()))
                    })
            {
                egress.send_datagram(id, port, data)?;
                return Ok(written);
            }
        }
        let source = SocketAddr::new(peer.ip(), local.port());
        if !network.deliver_local_udp(peer, source, data.to_vec(), ttl)
            && (self.queue.peer.get() == Some(peer) || self.receive_errors.get())
        {
            // The send succeeds. Linux reports a loopback port refusal
            // asynchronously on the socket, shared by all its descriptors.
            self.pending_error.set(Some(111)); // ECONNREFUSED
            self.queue
                .revision
                .set(self.queue.revision.get().wrapping_add(1));
        }
        Ok(written)
    }

    pub(super) fn receive<E>(
        &self,
        count: usize,
        peek: bool,
        store: impl FnOnce(&[u8]) -> Result<usize, E>,
    ) -> Result<Result<(usize, usize, SocketAddr, u8), i32>, E> {
        if let Some(error) = self.take_error() {
            return Ok(Err(error));
        }
        let mut messages = self.queue.messages.borrow_mut();
        let Some(Message { peer, payload, ttl }) = messages.front() else {
            return Ok(Err(WOULD_BLOCK));
        };
        let data = &payload[..payload.len().min(count)];
        let copied = store(data)?;
        let fault = copied != data.len();
        let result = (copied, payload.len(), self.inet.name(*peer), *ttl);
        // Linux dequeues the datagram before copying it to the caller.
        // MSG_PEEK retains it even if the destination faults halfway through.
        if !peek {
            self.queue
                .used
                .set(self.queue.used.get() - payload.len() - DATAGRAM_OVERHEAD);
            messages.pop_front();
        }
        Ok(if fault { Err(14) } else { Ok(result) }) // EFAULT
    }

    pub(super) fn poll_state(&self) -> (u64, [u64; 2]) {
        const READABLE: u64 = 0x0041;
        const WRITABLE: u64 = 0x0104;
        const POLLERR: u64 = 0x0008;
        let readable = !self.queue.messages.borrow().is_empty();
        let error = self.pending_error.get().is_some();
        (
            u64::from(readable) * READABLE | WRITABLE | u64::from(error) * POLLERR,
            [self.queue.revision.get(), 0],
        )
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        if let Some(bound) = self.queue.bound.get() {
            self.network
                .borrow_mut()
                .release_udp(bound.port(), self.inet.scope());
        }
    }
}

// Host clients get synthetic reply addresses in the reserved proxy range.
// The broker uses the full association ID and checks the publication on replies.
pub(super) fn incoming_peer(id: u32) -> SocketAddrV4 {
    let [a, b, c, d] = (id & !INCOMING_ID).to_be_bytes();
    SocketAddrV4::new(Ipv4Addr::new(198, 19, a, b), u16::from_be_bytes([c, d]))
}

fn incoming_id(peer: SocketAddrV4) -> Option<u32> {
    let [a, b, c, d] = peer.ip().octets();
    let [high, low] = peer.port().to_be_bytes();
    (a == 198 && b == 19 && c < 128 && peer.port() != 0)
        .then(|| INCOMING_ID | u32::from_be_bytes([c, d, high, low]))
}
