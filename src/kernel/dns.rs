use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::network::{DNS_ADDRESS, PROXY_ADDRESS, normalize_name};

use super::egress::Egress;
use super::tcp_loopback::{SharedNetwork, WOULD_BLOCK};

pub(super) const ENDPOINT: SocketAddrV4 = SocketAddrV4::new(DNS_ADDRESS, 53);
pub(super) const MAX_QUERY: usize = 512;
const MAX_REPLIES: usize = 8;

pub(super) struct DnsSocket {
    network: SharedNetwork,
    local: Cell<SocketAddrV4>,
    peer: Cell<Option<SocketAddrV4>>,
    replies: RefCell<VecDeque<Vec<u8>>>,
    revision: Cell<[u64; 2]>,
    pub(super) nonblocking: Cell<bool>,
    pub(super) receive_errors: Cell<bool>,
}

impl DnsSocket {
    pub(super) fn new(network: SharedNetwork, nonblocking: bool) -> Self {
        Self {
            network,
            local: Cell::new(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            peer: Cell::new(None),
            replies: RefCell::default(),
            revision: Cell::default(),
            nonblocking: Cell::new(nonblocking),
            receive_errors: Cell::default(),
        }
    }

    pub(super) fn bind(&self, mut local: SocketAddrV4) -> Result<(), i32> {
        if self.local.get().port() != 0 {
            return Err(22); // EINVAL
        }
        if !local.ip().is_unspecified() && *local.ip() != PROXY_ADDRESS {
            return Err(99); // EADDRNOTAVAIL
        }
        local.set_port(self.network.borrow_mut().reserve_dns(local.port())?);
        self.local.set(local);
        Ok(())
    }

    pub(super) fn connect(&self, peer: SocketAddrV4) -> Result<(), i32> {
        self.route(peer)?;
        self.peer.set(Some(peer));
        Ok(())
    }

    fn route(&self, peer: SocketAddrV4) -> Result<(), i32> {
        if peer != ENDPOINT {
            return Err(13); // EACCES
        }
        let local = self.local.get();
        if local.port() == 0 {
            self.bind(SocketAddrV4::new(PROXY_ADDRESS, 0))?;
        } else if local.ip().is_unspecified() {
            self.local
                .set(SocketAddrV4::new(PROXY_ADDRESS, local.port()));
        }
        Ok(())
    }

    pub(super) fn local_addr(&self) -> SocketAddrV4 {
        self.local.get()
    }

    pub(super) fn peer_addr(&self) -> Result<SocketAddrV4, i32> {
        self.peer.get().ok_or(107) // ENOTCONN
    }

    pub(super) fn send(&self, query: &[u8], peer: Option<SocketAddrV4>) -> Result<usize, i32> {
        if query.len() > MAX_QUERY {
            return Err(90); // EMSGSIZE
        }
        self.route(peer.or(self.peer.get()).ok_or(89)?)?; // EDESTADDRREQ
        let mut replies = self.replies.borrow_mut();
        if replies.len() == MAX_REPLIES {
            // Datagram receivers can drop packets when their queue fills.
            return Ok(query.len());
        }
        let mut network = self.network.borrow_mut();
        let egress = network
            .egress
            .as_mut()
            .expect("DNS uses the network policy");
        if let Some(response) = answer(query, egress) {
            replies.push_back(response);
            let [read, write] = self.revision.get();
            self.revision.set([read.wrapping_add(1), write]);
        }
        Ok(query.len())
    }

    pub(super) fn receive(
        &self,
        count: usize,
        peek: bool,
        store: impl FnOnce(&[u8]) -> anyhow::Result<usize>,
    ) -> anyhow::Result<Result<(usize, bool), i32>> {
        let mut replies = self.replies.borrow_mut();
        let Some(reply) = replies.front() else {
            return Ok(Err(WOULD_BLOCK));
        };
        let data = &reply[..reply.len().min(count)];
        let copied = store(data)?;
        if copied == 0 && !data.is_empty() {
            return Ok(Err(14)); // EFAULT
        }
        let truncated = copied < reply.len();
        if !peek {
            replies.pop_front();
        }
        Ok(Ok((copied, truncated)))
    }

    pub(super) fn poll_state(&self) -> (u64, [u64; 2]) {
        const READABLE: u64 = 0x0041;
        const WRITABLE: u64 = 0x0104;
        let readable = !self.replies.borrow().is_empty();
        (
            u64::from(readable) * READABLE | WRITABLE,
            self.revision.get(),
        )
    }
}

impl Drop for DnsSocket {
    fn drop(&mut self) {
        let port = self.local.get().port();
        if port != 0 {
            self.network.borrow_mut().release_dns(port);
        }
    }
}

fn answer(query: &[u8], egress: &mut Egress) -> Option<Vec<u8>> {
    let (header, question) = query.split_first_chunk::<12>()?;
    if header[2] & 0xf8 != 0 || header[4..10] != [0, 1, 0, 0, 0, 0] {
        return None;
    }
    let mut remaining = question;
    let mut name = String::new();
    loop {
        let (&len, rest) = remaining.split_first()?;
        if len == 0 {
            remaining = rest;
            break;
        }
        if len > 63 || name.len() + usize::from(len) + 1 > 254 {
            return None;
        }
        let (label, rest) = rest.split_at_checked(usize::from(len))?;
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return None;
        }
        name.push_str(std::str::from_utf8(label).ok()?);
        name.push('.');
        remaining = rest;
    }
    let (&[t0, t1, c0, c1], rest) = remaining.split_first_chunk::<4>()?;
    let name = normalize_name(&name)?;
    let (code, address) = if [c0, c1] != [0, 1] {
        (4, None) // NOTIMP
    } else if !egress.allows_lookup(&name) {
        (5, None) // REFUSED
    } else if [t0, t1] == [0, 1] {
        let address = egress.name_address(name);
        (if address.is_some() { 0 } else { 2 }, address) // SERVFAIL on exhaustion
    } else {
        // Guests use IPv4 aliases, even when the host resolves the name to IPv6.
        (0, None)
    };
    let end = query.len() - rest.len();
    let mut reply = query[..end].to_vec();
    reply[2] = 0x80 | (header[2] & 1); // QR with the request's RD bit
    reply[3] = 0x80 | code; // RA and RCODE
    reply[7] = u8::from(address.is_some());
    reply[10..12].fill(0); // EDNS options are not echoed.
    if let Some(address) = address {
        // Compressed owner name, IN A, 60-second TTL, four-byte address.
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        reply.extend_from_slice(&address.octets());
    }
    Some(reply)
}
