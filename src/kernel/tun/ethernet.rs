//! A small per-link ARP cache for the guest-only Ethernet path.
use std::cell::RefCell;
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, ETHERNET_HEADER_LEN, EthernetAddress as Mac, EthernetFrame,
    EthernetProtocol,
};

use super::{Link, unicast};
use crate::kernel::run::tcp_loopback::Network;

const NEIGHBORS: usize = 32;
const CACHE_LIFETIME: Duration = Duration::from_secs(60);
const PENDING_LIFETIME: Duration = Duration::from_secs(3);
const MAX_PENDING_BYTES: usize = 65536;

#[derive(Default)]
struct Arp {
    neighbors: VecDeque<(Ipv4Addr, Mac, Instant)>,
    pending: VecDeque<(Ipv4Addr, Vec<u8>, Instant)>,
}

pub(in super::super) struct Tap {
    pub(in super::super) mac: Mac,
    arp: RefCell<Arp>,
}

impl Tap {
    pub(super) fn new(index: u32) -> Self {
        Self {
            mac: Mac([2, 0, 0, 0, 0, index as u8]),
            arp: RefCell::default(),
        }
    }

    pub(super) fn reset(&self) {
        self.arp.take();
    }

    fn frame(&self, link: &Link, dest: Mac, kind: EthernetProtocol, data: &[u8]) {
        let mut bytes = vec![0; link.prefix() + ETHERNET_HEADER_LEN + data.len()];
        if link.prefix() != 0 {
            bytes[2..4].copy_from_slice(&u16::from(kind).to_be_bytes());
        }
        let mut frame = EthernetFrame::new_unchecked(&mut bytes[link.prefix()..]);
        frame.set_src_addr(self.mac);
        frame.set_dst_addr(dest);
        frame.set_ethertype(kind);
        frame.payload_mut().copy_from_slice(data);
        link.enqueue(bytes);
    }

    fn arp(&self, link: &Link, dest: Ipv4Addr, reply: Option<Mac>) {
        let Some(local) = link.address.get() else {
            return;
        };
        let arp = ArpRepr::EthernetIpv4 {
            operation: if reply.is_some() {
                ArpOperation::Reply
            } else {
                ArpOperation::Request
            },
            source_hardware_addr: self.mac,
            source_protocol_addr: local,
            target_hardware_addr: reply.unwrap_or(Mac([0; 6])),
            target_protocol_addr: dest,
        };
        let mut bytes = vec![0; arp.buffer_len()];
        arp.emit(&mut ArpPacket::new_unchecked(&mut bytes[..]));
        self.frame(
            link,
            reply.unwrap_or(Mac::BROADCAST),
            EthernetProtocol::Arp,
            &bytes,
        );
    }

    pub(super) fn send(&self, link: &Link, dest: Ipv4Addr, bytes: Vec<u8>) {
        let mut arp = self.arp.borrow_mut();
        let now = Instant::now();
        arp.neighbors
            .retain(|&(_, _, at)| now.duration_since(at) < CACHE_LIFETIME);
        if let Some(&(_, mac, _)) = arp.neighbors.iter().find(|&&(ip, _, _)| ip == dest) {
            self.frame(link, mac, EthernetProtocol::Ipv4, &bytes);
            return;
        }
        arp.pending
            .retain(|(_, _, at)| now.duration_since(*at) < PENDING_LIFETIME);
        let used: usize = arp.pending.iter().map(|(_, data, _)| data.len()).sum();
        if bytes.len() + used <= MAX_PENDING_BYTES && arp.pending.len() < NEIGHBORS {
            if !arp.pending.iter().any(|&(ip, _, _)| ip == dest) {
                self.arp(link, dest, None);
            }
            arp.pending.push_back((dest, bytes, now));
        }
    }

    pub(super) fn receive(&self, link: &Link, network: &Network, data: &[u8]) -> Result<(), i32> {
        let frame = EthernetFrame::new_checked(data).map_err(|_| 22)?;
        if !matches!(frame.dst_addr(), Mac::BROADCAST) && frame.dst_addr() != self.mac {
            return Ok(());
        }
        if frame.ethertype() == EthernetProtocol::Ipv4 {
            link.receive(network, frame.payload());
        } else if frame.ethertype() == EthernetProtocol::Arp
            && let Ok(packet) = ArpPacket::new_checked(frame.payload())
            && let Ok(ArpRepr::EthernetIpv4 {
                operation,
                source_hardware_addr: mac,
                source_protocol_addr: ip,
                target_hardware_addr: target,
                target_protocol_addr: local,
            }) = ArpRepr::parse(&packet)
        {
            if Some(local) != link.address.get()
                || mac != frame.src_addr()
                || !mac.is_unicast()
                || !unicast(ip)
                || ip == local
            {
                return Ok(());
            }
            match operation {
                ArpOperation::Request => self.arp(link, ip, Some(mac)),
                ArpOperation::Reply if target == self.mac => (),
                _ => return Ok(()),
            }
            let now = Instant::now();
            let mut arp = self.arp.borrow_mut();
            arp.neighbors.retain(|&(addr, _, _)| ip != addr);
            if arp.neighbors.len() == NEIGHBORS {
                arp.neighbors.pop_front();
            }
            arp.neighbors.push_back((ip, mac, now));
            arp.pending.retain(|(addr, bytes, at)| {
                if now.duration_since(*at) >= PENDING_LIFETIME {
                    return false;
                }
                if *addr != ip {
                    return true;
                }
                self.frame(link, mac, EthernetProtocol::Ipv4, bytes);
                false
            });
        }
        Ok(())
    }
}
