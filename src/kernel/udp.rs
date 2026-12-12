use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::rc::Rc;

use crate::host::egress::INCOMING_ID;
use crate::network::{Destination, MAX_DATAGRAM, PROXY_ADDRESS, Transport};

use super::dns;
use super::tcp_loopback::{SharedNetwork, WOULD_BLOCK};

const MAX_QUEUED: usize = 8;

type Message = (SocketAddrV4, Vec<u8>);

#[derive(Default)]
pub(super) struct ReceiveQueue {
    bound: Cell<Option<SocketAddrV4>>,
    peer: Cell<Option<SocketAddrV4>>,
    messages: RefCell<VecDeque<Message>>,
    revision: Cell<u64>,
}

impl ReceiveQueue {
    pub(super) fn deliver(&self, destination: Ipv4Addr, peer: SocketAddrV4, data: Vec<u8>) {
        if self
            .bound
            .get()
            .is_none_or(|bound| !bound.ip().is_unspecified() && *bound.ip() != destination)
            || self.peer.get().is_some_and(|connected| connected != peer)
        {
            return;
        }
        self.push(peer, data);
    }

    fn push(&self, peer: SocketAddrV4, data: Vec<u8>) {
        let mut messages = self.messages.borrow_mut();
        if messages.len() < MAX_QUEUED {
            messages.push_back((peer, data));
            self.revision.set(self.revision.get().wrapping_add(1));
        }
    }
}

pub(super) struct UdpSocket {
    network: SharedNetwork,
    queue: Rc<ReceiveQueue>,
    pub(super) nonblocking: Cell<bool>,
    pub(super) receive_errors: Cell<bool>,
}

impl UdpSocket {
    pub(super) fn new(network: SharedNetwork, nonblocking: bool) -> Self {
        Self {
            network,
            queue: Rc::default(),
            nonblocking: Cell::new(nonblocking),
            receive_errors: Cell::default(),
        }
    }

    pub(super) fn bind(&self, mut local: SocketAddrV4) -> Result<(), i32> {
        if self.queue.bound.get().is_some() {
            return Err(22); // EINVAL
        }
        if !local.ip().is_unspecified() && !local.ip().is_loopback() && *local.ip() != PROXY_ADDRESS
        {
            return Err(99); // EADDRNOTAVAIL
        }
        local.set_port(
            self.network
                .borrow_mut()
                .reserve_udp(local.port(), self.queue.clone())?,
        );
        self.queue.bound.set(Some(local));
        Ok(())
    }

    pub(super) fn connect(&self, peer: SocketAddrV4, events: super::Events<'_>) -> Result<(), i32> {
        self.route(peer, events)?;
        self.queue.peer.set(Some(peer));
        Ok(())
    }

    fn route(&self, peer: SocketAddrV4, events: super::Events<'_>) -> Result<(), i32> {
        let loopback = *peer.ip() == Ipv4Addr::LOCALHOST;
        let allowed = loopback
            || self.network.borrow().egress.as_ref().is_some_and(|egress| {
                peer == dns::ENDPOINT && egress.allows_dns() || incoming_id(peer).is_some()
            });
        if !allowed || peer.port() == 0 {
            events.denied("udp", Destination::Ip(peer), "unsupported_route");
            return Err(13); // EACCES
        }
        if self.queue.bound.get().is_none() {
            let ip = if peer == dns::ENDPOINT {
                PROXY_ADDRESS
            } else {
                Ipv4Addr::LOCALHOST
            };
            self.bind(SocketAddrV4::new(ip, 0))?;
        }
        Ok(())
    }

    pub(super) fn local_addr(&self) -> SocketAddrV4 {
        self.queue
            .bound
            .get()
            .unwrap_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
    }

    pub(super) fn peer_addr(&self) -> Result<SocketAddrV4, i32> {
        self.queue.peer.get().ok_or(107) // ENOTCONN
    }

    pub(super) fn send(
        &self,
        data: &[u8],
        peer: Option<SocketAddrV4>,
        events: super::Events<'_>,
    ) -> Result<usize, i32> {
        if data.len() > MAX_DATAGRAM {
            return Err(90); // EMSGSIZE
        }
        let peer = peer.or(self.queue.peer.get()).ok_or(89)?; // EDESTADDRREQ
        self.route(peer, events)?;
        let mut network = self.network.borrow_mut();
        let local = self.local_addr();
        if peer == dns::ENDPOINT {
            if data.len() > dns::MAX_QUERY {
                return Err(90);
            }
            let egress = network.egress.as_mut().expect("DNS network policy");
            if let Some(response) = dns::answer(data, egress, events) {
                self.queue.push(peer, response);
            }
        } else if let Some(egress) = network.egress.as_mut()
            && let Some((id, port)) = incoming_id(peer).map(|id| (id, local.port())).or_else(|| {
                egress
                    .redirects(peer, Transport::Udp)
                    .then_some((u32::from(local.port()), peer.port()))
            })
        {
            egress.send_datagram(id, port, data)?;
        } else {
            let source = SocketAddrV4::new(Ipv4Addr::LOCALHOST, local.port());
            network.deliver_udp(peer.port(), source, data.to_vec());
        }
        Ok(data.len())
    }

    pub(super) fn receive(
        &self,
        count: usize,
        peek: bool,
        store: impl FnOnce(&[u8]) -> anyhow::Result<usize>,
    ) -> anyhow::Result<Result<(usize, usize, SocketAddrV4), i32>> {
        let mut messages = self.queue.messages.borrow_mut();
        let Some((peer, payload)) = messages.front() else {
            return Ok(Err(WOULD_BLOCK));
        };
        let data = &payload[..payload.len().min(count)];
        let copied = store(data)?;
        if copied == 0 && !data.is_empty() {
            return Ok(Err(14)); // EFAULT
        }
        let result = (copied, payload.len(), *peer);
        if !peek {
            messages.pop_front();
        }
        Ok(Ok(result))
    }

    pub(super) fn poll_state(&self) -> (u64, [u64; 2]) {
        const READABLE: u64 = 0x0041;
        const WRITABLE: u64 = 0x0104;
        let readable = !self.queue.messages.borrow().is_empty();
        (
            u64::from(readable) * READABLE | WRITABLE,
            [self.queue.revision.get(), 0],
        )
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        if let Some(bound) = self.queue.bound.get() {
            self.network.borrow_mut().release_udp(bound.port());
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
