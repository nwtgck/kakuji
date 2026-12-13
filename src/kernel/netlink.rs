//! NETLINK_ROUTE queries are answered from one guest's network state.
//! A socket never opens a host Netlink endpoint or forwards messages.
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::rc::{Rc, Weak};

use super::tcp_loopback::SharedNetwork;
use super::tun::{Devices, LOOPBACK_TXQLEN, QUEUE_PACKETS};

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP: u16 = 0x300;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const HEADER: usize = 16;
pub(super) const MAX_REQUEST: usize = 8192;
const BUFFER: usize = 32 * 1024;

#[derive(Default)]
pub(super) struct Ports(BTreeMap<u32, Weak<()>>);

impl Ports {
    fn bind(&mut self, requested: u32, pid: u32, owner: &Rc<()>) -> Result<u32, i32> {
        self.0.retain(|_, w| w.strong_count() != 0);
        let port = if requested != 0 {
            if self.0.contains_key(&requested) {
                return Err(98); // EADDRINUSE
            }
            requested
        } else if pid != 0 && !self.0.contains_key(&pid) {
            pid
        } else {
            (1..=u32::MAX)
                .rev()
                .find(|id| !self.0.contains_key(id))
                .ok_or(98)?
        };
        self.0.insert(port, Rc::downgrade(owner));
        Ok(port)
    }
}

pub(super) struct RouteSocket {
    pub(super) nonblocking: Cell<bool>,
    pub(super) kind: u32,
    pub(super) port: Cell<u32>,
    pub(super) buffers: [Cell<usize>; 2],
    owner: Rc<()>,
    network: SharedNetwork,
    replies: RefCell<VecDeque<Vec<u8>>>,
    revision: Cell<u64>,
}

impl RouteSocket {
    pub(super) fn new(network: SharedNetwork, kind: u32, nonblocking: bool) -> Self {
        Self {
            network,
            kind,
            nonblocking: Cell::new(nonblocking),
            port: Cell::new(0),
            owner: Rc::new(()),
            buffers: [Cell::new(BUFFER), Cell::new(BUFFER)],
            replies: RefCell::default(),
            revision: Cell::new(0),
        }
    }

    pub(super) fn bind(&self, requested: u32, pid: u32) -> Result<(), i32> {
        if self.port.get() != 0 {
            return if requested == self.port.get() {
                Ok(())
            } else {
                Err(22)
            };
        }
        let port = self
            .network
            .borrow_mut()
            .route_ports
            .bind(requested, pid, &self.owner)?;
        self.port.set(port);
        Ok(())
    }

    pub(super) fn poll_state(&self) -> (u64, [u64; 2]) {
        let readable = !self.replies.borrow().is_empty();
        (
            0x0104 | (u64::from(readable) * 0x0041),
            [self.revision.get(), 0],
        )
    }

    pub(super) fn send(&self, packet: &[u8], pid: u32) -> Result<usize, i32> {
        if packet.len() > MAX_REQUEST || packet.len() > self.buffers[0].get() {
            return Err(90);
        }
        if packet.is_empty() {
            return Err(61); // ENODATA
        }
        if self.port.get() == 0 {
            self.bind(0, pid)?;
        }
        // netlink_rcv_skb processes complete aligned messages and ignores
        // a trailing incomplete header. Some callers send a zero-padded buffer.
        let mut rest = packet;
        while let Some(header) = rest.first_chunk::<HEADER>() {
            let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
            if len < HEADER || len > rest.len() {
                break;
            }
            let kind = u16::from_le_bytes([header[4], header[5]]);
            let flags = u16::from_le_bytes([header[6], header[7]]);
            if kind >= 16 && flags & NLM_F_REQUEST != 0 {
                let seq = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
                self.request(&rest[..len], kind, flags, seq)?;
            }
            rest = &rest[len.next_multiple_of(4).min(rest.len())..];
        }
        Ok(packet.len())
    }

    fn request(&self, packet: &[u8], kind: u16, flags: u16, seq: u32) -> Result<(), i32> {
        let mut queue = self.replies.borrow_mut();
        let mut reply = Reply {
            port: self.port.get(),
            seq,
            data: Vec::new(),
        };
        let body = &packet[HEADER..];
        let devices = &self.network.borrow().tun;
        let mut records = None;
        if matches!(kind, RTM_GETLINK | RTM_GETADDR) && flags & NLM_F_DUMP == NLM_F_DUMP {
            if kind == RTM_GETLINK {
                reply.links(devices);
            } else {
                reply.addresses(devices, body.first().copied().unwrap_or(0));
            }
            if !reply.data.is_empty() {
                records = Some(std::mem::take(&mut reply.data));
            }
            reply.message(NLMSG_DONE, NLM_F_MULTI, |data| {
                data.extend(0i32.to_le_bytes())
            });
        } else {
            // Read-only subset. Report unsupported operations to the sender.
            reply.message(NLMSG_ERROR, 0, |data| {
                data.extend((-95i32).to_le_bytes());
                data.extend_from_slice(packet);
            });
        }
        let bytes: usize = queue.iter().map(Vec::len).sum();
        let new_size = reply.data.len() + records.as_ref().map_or(0, Vec::len);
        if queue.len() > 30 || (bytes != 0 && bytes + new_size > self.buffers[1].get().min(BUFFER))
        {
            return Err(105); // ENOBUFS
        }
        if let Some(messages) = records {
            queue.push_back(messages);
        }
        queue.push_back(reply.data);
        self.revision.set(self.revision.get().wrapping_add(1));
        Ok(())
    }

    pub(super) fn receive<E>(
        &self,
        peek: bool,
        copy: impl FnOnce(&[u8]) -> Result<usize, E>,
    ) -> Result<Result<(usize, usize), i32>, E> {
        let mut queue = self.replies.borrow_mut();
        let Some(data) = queue.front() else {
            return Ok(Err(11));
        };
        let len = data.len();
        let copied = copy(data)?;
        if !peek {
            queue.pop_front();
        }
        Ok(Ok((copied, len)))
    }
}

// nlmsghdr and rtattr lengths exclude their own trailing alignment padding.
struct Reply {
    port: u32,
    seq: u32,
    data: Vec<u8>,
}

fn attribute(data: &mut Vec<u8>, kind: u16, value: &[u8]) {
    data.extend(((4 + value.len()) as u16).to_le_bytes());
    data.extend(kind.to_le_bytes());
    data.extend_from_slice(value);
    data.resize(data.len().next_multiple_of(4), 0);
}

impl Reply {
    fn message(&mut self, kind: u16, flags: u16, body: impl FnOnce(&mut Vec<u8>)) {
        let start = self.data.len();
        self.data.extend(0u32.to_le_bytes());
        self.data.extend(kind.to_le_bytes());
        self.data.extend(flags.to_le_bytes());
        self.data.extend(self.seq.to_le_bytes());
        self.data.extend(self.port.to_le_bytes());
        body(&mut self.data);
        let len = self.data.len() - start;
        self.data[start..start + 4].copy_from_slice(&(len as u32).to_le_bytes());
        self.data.resize(self.data.len().next_multiple_of(4), 0);
    }

    fn links(&mut self, devices: &Devices) {
        let mut append =
            |index: u32, name: &[u8], hardware: u16, flags: u16, mtu: u32, mac: &[u8]| {
                self.message(RTM_NEWLINK, NLM_F_MULTI, |data| {
                    data.extend([0, 0]);
                    data.extend(hardware.to_le_bytes());
                    data.extend(index.to_le_bytes());
                    data.extend(u32::from(flags).to_le_bytes());
                    data.extend(0u32.to_le_bytes());
                    attribute(data, 3, &[name, b"\0"].concat()); // IFLA_IFNAME
                    attribute(data, 4, &mtu.to_le_bytes()); // IFLA_MTU
                    let queue = if index == 1 {
                        LOOPBACK_TXQLEN
                    } else {
                        QUEUE_PACKETS as u32
                    };
                    attribute(data, 13, &queue.to_le_bytes()); // IFLA_TXQLEN
                    if !mac.is_empty() {
                        attribute(data, 1, mac);
                        attribute(data, 2, if hardware == 1 { &[255; 6] } else { &[0; 6] });
                    }
                });
            };
        append(1, b"lo", 772, 0x49, 65536, &[0; 6]);
        for link in devices.active() {
            let (kind, mac) = match &link.tap {
                Some(tap) => (1, &tap.mac.as_bytes()[..]),
                None => (65534, &[][..]),
            };
            append(
                link.index,
                &link.name,
                kind,
                link.flags(),
                link.mtu.get() as u32,
                mac,
            );
        }
    }

    fn addresses(&mut self, devices: &Devices, family: u8) {
        let mut append =
            |index: u32, name: &[u8], prefix: u8, local: Ipv4Addr, peer: Option<Ipv4Addr>| {
                self.message(RTM_NEWADDR, NLM_F_MULTI, |data| {
                    data.extend([2, prefix, 0x80, if index == 1 { 254 } else { 0 }]);
                    data.extend(index.to_le_bytes());
                    attribute(data, 1, &peer.unwrap_or(local).octets()); // IFA_ADDRESS
                    attribute(data, 2, &local.octets()); // IFA_LOCAL
                    attribute(data, 3, &[name, b"\0"].concat()); // IFA_LABEL
                    if index != 1 && peer.is_none() && prefix < 31 {
                        let broadcast = u32::from(local) | (u32::MAX >> prefix);
                        attribute(data, 4, &broadcast.to_be_bytes());
                    }
                });
            };
        if matches!(family, 0 | 2) {
            append(1, b"lo", 8, Ipv4Addr::LOCALHOST, None);
            for link in devices.active() {
                if let Some(addr) = link.address.get() {
                    append(
                        link.index,
                        &link.name,
                        link.mask.get().leading_ones() as u8,
                        addr,
                        link.peer.get(),
                    );
                }
            }
        }
        if matches!(family, 0 | 10) {
            self.message(RTM_NEWADDR, NLM_F_MULTI, |data| {
                data.extend([10, 128, 0x80, 254]);
                data.extend(1u32.to_le_bytes());
                attribute(data, 1, &Ipv6Addr::LOCALHOST.octets());
            });
        }
    }
}
