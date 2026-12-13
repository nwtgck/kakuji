//! A TUN queue and its routes belong to one guest. No host network interface,
//! host device descriptor or broker connection participates in packet I/O.
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::rc::{Rc, Weak};

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};

use super::super::credentials::TaskCredentials;
use super::tcp_loopback::Network;
#[path = "tun/ethernet.rs"]
mod ethernet;
use ethernet::Tap;

pub(super) const IFF_TUN: u16 = 1;
pub(super) const IFF_NO_PI: u16 = 0x1000;
const IFF_TAP: u16 = 2;
const KIND: u16 = IFF_TUN | IFF_TAP;
// Linux retains this legacy flag in TUNGETIFF. It has no queueing effect.
const IFF_ONE_QUEUE: u16 = 0x2000;
pub(super) const FEATURES: u16 = KIND | IFF_NO_PI | IFF_ONE_QUEUE;
const IFF_TUN_EXCL: u16 = 0x8000;
const MAX_INTERFACES: usize = 16;
const QUEUE_BYTES: usize = 256 * 1024;
pub(super) const QUEUE_PACKETS: usize = 256;
pub(super) const LOOPBACK_TXQLEN: u32 = 1000;
const ETH_P_IP: [u8; 2] = [8, 0];
const UDP_HEADERS: usize = 20 + 8;

// Keep the addresses used by the guest loopback, broker and synthetic DNS
// replies off virtual links, even with a very broad network mask.
pub(super) fn unicast(ip: Ipv4Addr) -> bool {
    !matches!(ip.octets(), [0 | 127 | 224..=255, ..] | [198, 18 | 19, ..])
}

#[derive(Default)]
pub(super) struct Devices {
    // dup and fork retain the open description. Closing the last reference
    // removes the interface and its route, including on process exit.
    links: Vec<Weak<Link>>,
    persistent: Vec<Rc<Link>>,
}

impl Devices {
    pub(super) fn persist(&mut self, link: &Rc<Link>, persistent: bool) {
        self.persistent.retain(|l| !Rc::ptr_eq(l, link));
        if persistent {
            self.persistent.push(link.clone());
        }
    }

    pub(super) fn persistent(&self, link: &Rc<Link>) -> bool {
        self.persistent.iter().any(|l| Rc::ptr_eq(l, link))
    }

    pub(super) fn active(&self) -> impl Iterator<Item = Rc<Link>> + '_ {
        self.links.iter().filter_map(Weak::upgrade)
    }

    pub(super) fn find(&self, name: &[u8]) -> Option<Rc<Link>> {
        self.active().find(|link| link.name == name)
    }

    pub(super) fn by_index(&self, index: u32) -> Option<Rc<Link>> {
        self.active().find(|link| link.index == index)
    }

    pub(super) fn local(&self, ip: Ipv4Addr) -> bool {
        self.active().any(|link| link.address.get() == Some(ip))
    }

    pub(super) fn route(&self, ip: Ipv4Addr) -> Option<Rc<Link>> {
        if self.links.is_empty() || !unicast(ip) || self.local(ip) {
            return None;
        }
        self.active()
            .filter(|link| link.up() && link.contains(ip))
            .max_by_key(|link| {
                if link.peer.get() == Some(ip) {
                    33
                } else {
                    link.mask.get().count_ones()
                }
            })
    }

    pub(super) fn listing(&self) -> String {
        let mut result = String::from(concat!(
            "Inter-|   Receive                                                |  Transmit\n",
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
        ));
        // Only the virtual links have a packet counter. Loopback delivery
        // currently bypasses the device queues.
        result.push_str("    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n");
        for link in self.active() {
            let _ = writeln!(
                result,
                "{:>6}: {} {} 0 0 0 0 0 0 {} {} 0 {} 0 0 0 0",
                String::from_utf8_lossy(&link.name),
                link.rx_bytes.get(),
                link.rx_packets.get(),
                link.tx_bytes.get(),
                link.revision.get(),
                link.dropped.get()
            );
        }
        result
    }

    fn name(&self, requested: &[u8], tap: bool) -> Result<Vec<u8>, i32> {
        let name = if requested.is_empty() {
            if tap { b"tap%d" } else { b"tun%d" }
        } else {
            requested
        };
        if name == b"."
            || name == b".."
            || name
                .iter()
                .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b':'))
        {
            return Err(22);
        }
        if let Some(i) = name.iter().position(|&b| b == b'%') {
            if !name[i..].starts_with(b"%d") || name[i + 2..].contains(&b'%') {
                return Err(22);
            }
            for number in 0..=MAX_INTERFACES {
                let candidate =
                    [&name[..i], number.to_string().as_bytes(), &name[i + 2..]].concat();
                if candidate.len() <= 15 && self.find(&candidate).is_none() {
                    return Ok(candidate);
                }
            }
            return Err(23);
        }
        if name == b"lo" || self.find(name).is_some() {
            return Err(16);
        }
        Ok(name.to_vec())
    }
}

#[derive(Default)]
struct Queue {
    packets: VecDeque<Vec<u8>>,
    bytes: usize,
}

pub(super) struct Link {
    pub(super) name: Vec<u8>,
    pub(super) index: u32,
    pub(super) flags: u16,
    device_flags: Cell<u16>,
    pub(super) address: Cell<Option<Ipv4Addr>>,
    pub(super) peer: Cell<Option<Ipv4Addr>>,
    pub(super) mask: Cell<u32>,
    pub(super) mtu: Cell<usize>,
    pub(super) tap: Option<Tap>,
    pub(super) attached: Cell<bool>,
    pub(super) owner: Cell<Option<u32>>,
    pub(super) group: Cell<Option<u32>>,
    queue: RefCell<Queue>,
    revision: Cell<u64>,
    rx_bytes: Cell<u64>,
    rx_packets: Cell<u64>,
    tx_bytes: Cell<u64>,
    dropped: Cell<u64>,
}

impl Link {
    fn up(&self) -> bool {
        self.device_flags.get() & 1 != 0
    }

    pub(super) fn flags(&self) -> u16 {
        // The ioctl returns IFF_RUNNING while the guest interface is up.
        self.device_flags.get() | if self.up() { 0x40 } else { 0 }
    }

    pub(super) fn set_flags(&self, flags: u16) {
        // Keep IFF_POINTOPOINT on TUN and IFF_BROADCAST on TAP. SIOCSIFFLAGS
        // replaces the mutable bits, including NOARP and MULTICAST.
        const MUTABLE: u16 = 0xf3a5;
        let kind = if self.tap.is_some() { 2 } else { 0x10 };
        self.device_flags.set(kind | (flags & MUTABLE));
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        self.address.get().is_some_and(|local| {
            self.peer.get() == Some(ip) || (u32::from(local) ^ u32::from(ip)) & self.mask.get() == 0
        })
    }

    fn prefix(&self) -> usize {
        if self.flags & IFF_NO_PI != 0 { 0 } else { 4 }
    }

    pub(super) fn send_udp(
        &self,
        port: u16,
        peer: SocketAddrV4,
        data: &[u8],
        ttl: u8,
    ) -> Result<(), i32> {
        let src = self.address.get().ok_or(99)?;
        let len = data.len() + UDP_HEADERS;
        if len > self.mtu.get() {
            return Err(90); // EMSGSIZE
        }
        if !self.attached.get() {
            return Ok(());
        }
        let start = if self.tap.is_some() { 0 } else { self.prefix() };
        let mut packet = vec![0; start + len];
        if start != 0 {
            packet[2..4].copy_from_slice(&ETH_P_IP);
        }
        let caps = ChecksumCapabilities::default();
        let header = Ipv4Repr {
            src_addr: src,
            dst_addr: *peer.ip(),
            next_header: IpProtocol::Udp,
            payload_len: len - 20,
            hop_limit: ttl,
        };
        let mut ip = Ipv4Packet::new_unchecked(&mut packet[start..]);
        header.emit(&mut ip, &caps);
        UdpRepr {
            src_port: port,
            dst_port: peer.port(),
        }
        .emit(
            &mut UdpPacket::new_unchecked(ip.payload_mut()),
            &src.into(),
            &(*peer.ip()).into(),
            data.len(),
            |out| out.copy_from_slice(data),
            &caps,
        );
        if let Some(tap) = &self.tap {
            tap.send(self, *peer.ip(), packet);
        } else {
            self.enqueue(packet);
        }
        Ok(())
    }

    fn enqueue(&self, packet: Vec<u8>) {
        let mut queue = self.queue.borrow_mut();
        if queue.packets.len() >= QUEUE_PACKETS || queue.bytes + packet.len() > QUEUE_BYTES {
            self.dropped.set(self.dropped.get().wrapping_add(1));
            return;
        }
        self.tx_bytes.set(
            self.tx_bytes
                .get()
                .wrapping_add((packet.len() - self.prefix()) as u64),
        );
        queue.bytes += packet.len();
        queue.packets.push_back(packet);
        self.revision.set(self.revision.get().wrapping_add(1));
    }

    fn receive(&self, network: &Network, bytes: &[u8]) {
        // Malformed and non-local packets are dropped by the guest IP stack
        // after the packet has been written to the device.
        let caps = ChecksumCapabilities::default();
        let Ok(ip) = Ipv4Packet::new_checked(bytes) else {
            return;
        };
        if ip.header_len() < 20 {
            return;
        }
        let Ok(header) = Ipv4Repr::parse(&ip, &caps) else {
            return;
        };
        if header.next_header != IpProtocol::Udp
            || header.hop_limit == 0
            || self.address.get() != Some(header.dst_addr)
            || !unicast(header.src_addr)
        {
            return;
        }
        let Ok(packet) = UdpPacket::new_checked(ip.payload()) else {
            return;
        };
        let Ok(udp) = UdpRepr::parse(
            &packet,
            &header.src_addr.into(),
            &header.dst_addr.into(),
            &caps,
        ) else {
            return;
        };
        network.deliver_local_udp(
            (header.dst_addr, udp.dst_port).into(),
            (header.src_addr, udp.src_port).into(),
            packet.payload().to_vec(),
            header.hop_limit,
        );
    }
}

pub(super) struct Tun {
    pub(super) nonblocking: Cell<bool>,
    pub(super) link: OnceCell<Rc<Link>>,
}

impl Drop for Tun {
    fn drop(&mut self) {
        if let Some(link) = self.link.get() {
            link.attached.set(false);
            link.queue.take();
            if let Some(tap) = &link.tap {
                tap.reset();
            }
        }
    }
}

impl Tun {
    pub(super) fn open(nonblocking: bool) -> Rc<Self> {
        Rc::new(Self {
            nonblocking: Cell::new(nonblocking),
            link: OnceCell::new(),
        })
    }

    pub(super) fn attach(
        &self,
        devices: &mut Devices,
        name: &[u8],
        flags: u16,
        credentials: &TaskCredentials,
    ) -> Result<&Link, i32> {
        if self.link.get().is_some() {
            return Err(17);
        }
        if !matches!(flags & KIND, IFF_TUN | IFF_TAP) || flags & !(FEATURES | IFF_TUN_EXCL) != 0 {
            return Err(22);
        }
        if let Some(link) = devices.find(name) {
            if flags & IFF_TUN_EXCL != 0 || link.attached.get() {
                return Err(16);
            }
            if flags & FEATURES != link.flags {
                return Err(22);
            }
            if !credentials.root()
                && (link.owner.get().is_none() && link.group.get().is_none()
                    || link
                        .owner
                        .get()
                        .is_some_and(|id| credentials.effective().0 != id)
                    || link
                        .group
                        .get()
                        .is_some_and(|gid| !credentials.file_identity(false).in_group(gid)))
            {
                return Err(1);
            }
            link.attached.set(true);
            return Ok(self.link.get_or_init(|| link));
        }
        if !credentials.root() {
            return Err(1);
        }
        devices.links.retain(|link| link.strong_count() != 0);
        if devices.links.len() >= MAX_INTERFACES {
            return Err(28);
        }
        let tap = flags & IFF_TAP != 0;
        let name = devices.name(name, tap)?;
        let index = (2..).find(|&i| devices.by_index(i).is_none()).ok_or(28)?;
        let link = self.link.get_or_init(|| {
            Rc::new(Link {
                name,
                index,
                flags: flags & FEATURES,
                device_flags: Cell::new(if tap { 0x1002 } else { 0x1090 }),
                address: Cell::new(None),
                peer: Cell::new(None),
                mask: Cell::new(u32::MAX),
                mtu: Cell::new(1500),
                tap: tap.then(|| Tap::new(index)),
                attached: Cell::new(true),
                owner: Cell::new(None),
                group: Cell::new(None),
                queue: RefCell::default(),
                revision: Cell::new(0),
                rx_bytes: Cell::new(0),
                rx_packets: Cell::new(0),
                tx_bytes: Cell::new(0),
                dropped: Cell::new(0),
            })
        });
        devices.links.push(Rc::downgrade(link));
        Ok(link)
    }

    pub(super) fn poll(&self) -> (u32, [u64; 2]) {
        let Some(link) = self.link.get() else {
            return (8, [0; 2]);
        };
        let readable = !link.queue.borrow().packets.is_empty();
        (
            0x104 | if readable { 0x41 } else { 0 },
            [link.revision.get(), 0],
        )
    }

    pub(super) fn read(&self, count: usize) -> Result<Vec<u8>, i32> {
        let link = self.link.get().ok_or(77)?; // EBADFD
        if count == 0 {
            return Ok(Vec::new());
        }
        let mut queue = link.queue.borrow_mut();
        let mut packet = queue.packets.pop_front().ok_or(11)?;
        queue.bytes -= packet.len();
        if count < link.prefix() {
            return Err(22);
        }
        if packet.len() > count {
            packet.truncate(count);
            if link.prefix() != 0 {
                packet[0] = 1;
            } // TUN_PKT_STRIP
        }
        Ok(packet)
    }

    pub(super) fn write(&self, network: &Network, bytes: &[u8]) -> Result<(), i32> {
        let link = self.link.get().ok_or(77)?;
        if !link.up() {
            return Err(5);
        }
        let packet = bytes.get(link.prefix()..).ok_or(22)?;
        if let Some(tap) = &link.tap {
            tap.receive(link, network, packet)?;
        } else if link.prefix() != 0 {
            if bytes[2..4] == ETH_P_IP {
                link.receive(network, packet);
            }
        } else if packet.first().is_none_or(|b| b >> 4 != 4) {
            return Err(22);
        } else {
            link.receive(network, packet);
        }
        link.rx_packets.set(link.rx_packets.get().wrapping_add(1));
        link.rx_bytes
            .set(link.rx_bytes.get().wrapping_add(packet.len() as u64));
        Ok(())
    }
}
