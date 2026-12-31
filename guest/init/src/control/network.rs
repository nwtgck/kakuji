//! On-demand observations in the supervisor's own Linux network namespace,
//! after switching to the image user. Never run ip(8) or read image files.
#[cfg(test)]
mod test;

use super::protocol::{CAPACITY, HEADER, MAX_ADDRESSES, MAX_INTERFACES, MAX_ROUTES, NetworkQuery};
use crate::guest_network::GuestInterfaceIndex;
use crate::outbound::netlink::Message;
use crate::outbound::netlink::header::{
    DUMP, NO_FLAGS, NetlinkMessageType, RTM_GETADDR, RTM_GETLINK, RTM_GETROUTE, RTM_NEWADDR,
    RTM_NEWLINK, RTM_NEWROUTE,
};
use crate::outbound::netlink::read::{Reader, attributes, fixed, ipv4_forwarding, number};
use rustix::io::{Errno, Result};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// Linux UAPI: rtnetlink.h, if_link.h and if_addr.h.
const IFLA_IFNAME: u16 = 3;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_IIF: u16 = 3;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;
const RTA_VIA: u16 = 18;
const RTA_IP_PROTO: u16 = 27;
const RTM_F_LOOKUP_TABLE: u32 = 0x1000;

// A network failure ends just this request. Discard the entire partial
// snapshot on interrupted dumps, bad replies and resource limits.
pub(super) fn reply(query: NetworkQuery) -> Vec<u8> {
    match snapshot(query) {
        Ok(bytes) => bytes,
        Err(errno) => errno.raw_os_error().to_le_bytes().to_vec(),
    }
}

fn snapshot(query: NetworkQuery) -> Result<Vec<u8>> {
    let mut reader = Reader::new();
    let mut out = vec![0; 7]; // Success errno, response kind, record count.
    let (kind, count) = match query {
        NetworkQuery::Interfaces => {
            let mut links = Vec::new();
            reader.read(dump(RTM_GETLINK, &[0; 16]), RTM_NEWLINK, true, |body| {
                if links.len() >= MAX_INTERFACES {
                    return Err(Errno::OVERFLOW);
                }
                links.push(interface(body)?);
                Ok(())
            })?;
            let mut total = 0;
            reader.read(dump(RTM_GETADDR, &[0; 8]), RTM_NEWADDR, true, |body| {
                address(body, &mut links, &mut total)
            })?;
            for link in &links {
                link.encode(&mut out);
            }
            (1, links.len())
        }
        NetworkQuery::Route {
            destination,
            source,
            iif,
            ipproto,
        } => {
            let input = match iif {
                Some(name) => Some(link(&mut reader, LinkBy::Name(name))?.index),
                None => None,
            };
            let request = lookup(destination, source, input, ipproto);
            (
                2,
                routes(&mut reader, request, Some(family(destination)), &mut out)?,
            )
        }
        NetworkQuery::Routes => {
            let request = dump(RTM_GETROUTE, &[0; 12]);
            (3, routes(&mut reader, request, None, &mut out)?)
        }
    };
    if out.len() > CAPACITY - HEADER {
        return Err(Errno::OVERFLOW);
    }
    out[4] = kind;
    out[5..7].copy_from_slice(&(count as u16).to_le_bytes());
    Ok(out)
}

fn dump(kind: NetlinkMessageType, header: &[u8]) -> Message {
    let mut request = Message::default();
    request.push(kind, DUMP, header, |_| {});
    request
}

fn family(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    }
}

fn ip(family: u8, bytes: &[u8]) -> Result<IpAddr> {
    match family {
        AF_INET => Ok(IpAddr::from(fixed::<4>(bytes)?)),
        AF_INET6 => Ok(IpAddr::from(fixed::<16>(bytes)?)),
        _ => Err(Errno::AFNOSUPPORT),
    }
}

fn encode_ip(out: &mut Vec<u8>, ip: Option<IpAddr>) {
    match ip {
        None => out.push(0),
        Some(IpAddr::V4(addr)) => {
            out.push(4);
            out.extend(addr.octets());
        }
        Some(IpAddr::V6(addr)) => {
            out.push(6);
            out.extend(addr.octets());
        }
    }
}

fn encode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
}

struct Interface {
    index: GuestInterfaceIndex,
    name: Vec<u8>,
    mtu: u32,
    up: bool,
    carrier: bool,
    ipv4_forwarding: Option<bool>,
    link_address: Vec<u8>,
    stats: Option<[u64; 4]>,
    addresses: Vec<(IpAddr, u8)>,
}

impl Interface {
    fn new(index: GuestInterfaceIndex, up: bool) -> Self {
        Self {
            index,
            name: Vec::new(),
            mtu: 0,
            up,
            carrier: false,
            ipv4_forwarding: None,
            link_address: Vec::new(),
            stats: None,
            addresses: Vec::new(),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.index.as_raw().to_le_bytes());
        out.extend(self.mtu.to_le_bytes());
        out.push(
            u8::from(self.up)
                | (u8::from(self.carrier) << 1)
                | (u8::from(self.stats.is_some()) << 2)
                | (u8::from(self.ipv4_forwarding.is_some()) << 3)
                | (u8::from(self.ipv4_forwarding == Some(true)) << 4),
        );
        encode_bytes(out, &self.name);
        encode_bytes(out, &self.link_address);
        if let Some(stats) = self.stats {
            for n in stats {
                out.extend(n.to_le_bytes());
            }
        }
        out.extend((self.addresses.len() as u16).to_le_bytes());
        for &(addr, prefix) in &self.addresses {
            encode_ip(out, Some(addr));
            out.push(prefix);
        }
    }
}

enum LinkBy {
    Index(GuestInterfaceIndex),
    Name(Vec<u8>),
}

// Route queries need just a name and an index. Use a targeted GETLINK rather
// than making a single route depend on the interface list size or stats.
fn link(reader: &mut Reader, by: LinkBy) -> Result<Interface> {
    const IFLA_EXT_MASK: u16 = 29;
    const RTEXT_FILTER_NAME_ONLY: u32 = 1 << 8;
    let mut header = [0; 16];
    if let LinkBy::Index(index) = by {
        header[4..8].copy_from_slice(&index.as_raw().to_ne_bytes());
    }
    let mut request = Message::default();
    request.push(RTM_GETLINK, NO_FLAGS, &header, |fields| {
        fields.attr(IFLA_EXT_MASK, &RTEXT_FILTER_NAME_ONLY.to_ne_bytes());
        if let LinkBy::Name(mut name) = by {
            name.push(0);
            fields.attr(IFLA_IFNAME, &name);
        }
    });
    let mut reply = None;
    reader.read(request, RTM_NEWLINK, false, |body| {
        reply = Some(interface(body)?);
        Ok(())
    })?;
    reply.ok_or(Errno::PROTO)
}

fn interface(body: &[u8]) -> Result<Interface> {
    const IFLA_ADDRESS: u16 = 1;
    const IFLA_MTU: u16 = 4;
    const IFLA_STATS64: u16 = 23;
    const IFLA_CARRIER: u16 = 33;
    const IFLA_AF_SPEC: u16 = 26;
    let (header, fields) = body.split_at_checked(16).ok_or(Errno::PROTO)?;
    let index = GuestInterfaceIndex::from_raw(number(&header[4..8])?);
    let up = number(&header[8..12])? & 1 != 0; // IFF_UP
    let mut link = Interface::new(index, up);
    attributes(fields, |kind, bytes| {
        match kind {
            IFLA_IFNAME => {
                let name = bytes.strip_suffix(&[0]).ok_or(Errno::PROTO)?;
                if name.len() > 15 || name.contains(&0) {
                    return Err(Errno::PROTO);
                }
                link.name = name.to_vec();
            }
            IFLA_AF_SPEC => link.ipv4_forwarding = ipv4_forwarding(bytes)?,
            IFLA_MTU => link.mtu = number(bytes)?,
            IFLA_CARRIER => link.carrier = fixed::<1>(bytes)?[0] != 0,
            IFLA_ADDRESS if bytes.len() <= 32 => link.link_address = bytes.to_vec(),
            IFLA_ADDRESS => return Err(Errno::OVERFLOW),
            IFLA_STATS64 => {
                // First four rtnl_link_stats64 fields, independent of the kernel's
                // trailing fields: rx_packets, tx_packets, rx_bytes, tx_bytes.
                let mut counters = [0; 4];
                for (i, count) in counters.iter_mut().enumerate() {
                    *count = u64::from_ne_bytes(fixed(
                        bytes.get(i * 8..i * 8 + 8).ok_or(Errno::PROTO)?,
                    )?);
                }
                link.stats = Some(counters);
            }
            _ => {}
        }
        Ok(())
    })?;
    if link.index == GuestInterfaceIndex::UNSPECIFIED || link.name.is_empty() {
        return Err(Errno::PROTO);
    }
    Ok(link)
}

fn address(body: &[u8], links: &mut [Interface], total: &mut usize) -> Result<()> {
    const IFA_ADDRESS: u16 = 1;
    const IFA_LOCAL: u16 = 2;
    let (header, fields) = body.split_at_checked(8).ok_or(Errno::PROTO)?;
    let (family, prefix) = (header[0], header[1]);
    if !matches!(family, AF_INET | AF_INET6) {
        return Ok(());
    }
    if *total >= MAX_ADDRESSES {
        return Err(Errno::OVERFLOW);
    }
    let index = GuestInterfaceIndex::from_raw(number(&header[4..])?);
    let link = links
        .iter_mut()
        .find(|link| link.index == index)
        .ok_or(Errno::AGAIN)?;
    let mut local = None;
    let mut address = None;
    attributes(fields, |kind, bytes| {
        match kind {
            IFA_LOCAL => local = Some(ip(family, bytes)?),
            IFA_ADDRESS => address = Some(ip(family, bytes)?),
            _ => {}
        }
        Ok(())
    })?;
    // IFA_ADDRESS may be the remote end of a point-to-point link.
    link.addresses
        .push((local.or(address).ok_or(Errno::PROTO)?, prefix));
    *total += 1;
    Ok(())
}

fn ip_attr(message: &mut Message, kind: u16, ip: IpAddr) {
    match ip {
        IpAddr::V4(addr) => message.attr(kind, &addr.octets()),
        IpAddr::V6(addr) => message.attr(kind, &addr.octets()),
    }
}

fn lookup(
    destination: IpAddr,
    source: Option<IpAddr>,
    input: Option<GuestInterfaceIndex>,
    ipproto: Option<u8>,
) -> Message {
    let mut header = [0; 12];
    header[0] = family(destination);
    header[1] = if destination.is_ipv4() { 32 } else { 128 };
    if source.is_some() {
        header[2] = header[1];
    }
    // IPv4 needs this flag to return the selected policy-routing table.
    // The IPv6 lookup already returns its table and does not support the flag.
    if destination.is_ipv4() {
        header[8..].copy_from_slice(&RTM_F_LOOKUP_TABLE.to_ne_bytes());
    }
    let mut request = Message::default();
    request.push(RTM_GETROUTE, NO_FLAGS, &header, |fields| {
        ip_attr(fields, RTA_DST, destination);
        if let Some(source) = source {
            ip_attr(fields, RTA_SRC, source);
        }
        if let Some(index) = input {
            fields.attr(RTA_IIF, &index.as_raw().to_ne_bytes());
        }
        if let Some(protocol) = ipproto {
            fields.attr(RTA_IP_PROTO, &[protocol]);
        }
    });
    request
}

fn routes(
    reader: &mut Reader,
    request: Message,
    family: Option<u8>,
    out: &mut Vec<u8>,
) -> Result<usize> {
    let mut routes = Vec::new();
    reader.read(request, RTM_NEWROUTE, family.is_none(), |body| {
        let af = *body.first().ok_or(Errno::PROTO)?;
        if family.is_some_and(|expected| af != expected) {
            return Err(Errno::PROTO);
        }
        if matches!(af, AF_INET | AF_INET6) {
            if routes.len() >= MAX_ROUTES {
                return Err(Errno::OVERFLOW);
            }
            routes.push(route(body)?);
        }
        Ok(())
    })?;
    // Resolve each output once, after the route dump is complete.
    let mut names = BTreeMap::new();
    for route in &routes {
        let name = if route.output == GuestInterfaceIndex::UNSPECIFIED {
            &[][..]
        } else {
            match names.entry(route.output) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    entry.insert(link(reader, LinkBy::Index(route.output))?.name)
                }
            }
        };
        route.encode(out, name);
    }
    Ok(routes.len())
}

struct Route {
    destination: IpAddr,
    prefix: u8,
    gateway: Option<IpAddr>,
    preferred: Option<IpAddr>,
    output: GuestInterfaceIndex,
    table: u32,
    metric: u32,
    kind: u8,
    protocol: u8,
    scope: u8,
}

impl Route {
    fn encode(&self, out: &mut Vec<u8>, name: &[u8]) {
        encode_ip(out, Some(self.destination));
        out.push(self.prefix);
        encode_ip(out, self.gateway);
        encode_ip(out, self.preferred);
        out.extend(self.output.as_raw().to_le_bytes());
        encode_bytes(out, name);
        out.extend(self.table.to_le_bytes());
        out.extend(self.metric.to_le_bytes());
        out.extend([self.kind, self.protocol, self.scope]);
    }
}

fn route(body: &[u8]) -> Result<Route> {
    let (header, fields) = body.split_at_checked(12).ok_or(Errno::PROTO)?;
    let family = header[0];
    // Default routes omit RTA_DST.
    let mut destination = match family {
        AF_INET => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        AF_INET6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        _ => return Err(Errno::AFNOSUPPORT),
    };
    let mut table = u32::from(header[4]);
    let mut gateway = None;
    let mut preferred = None;
    let mut output = GuestInterfaceIndex::UNSPECIFIED;
    let mut metric = 0;
    attributes(fields, |kind, value| {
        match kind {
            RTA_DST => destination = ip(family, value)?,
            RTA_GATEWAY => gateway = Some(ip(family, value)?),
            RTA_VIA => {
                let (family, addr) = value.split_at_checked(2).ok_or(Errno::PROTO)?;
                let family = u8::try_from(u16::from_ne_bytes(fixed(family)?))
                    .map_err(|_| Errno::AFNOSUPPORT)?;
                gateway = Some(ip(family, addr)?);
            }
            RTA_PREFSRC => preferred = Some(ip(family, value)?),
            RTA_OIF => output = GuestInterfaceIndex::from_raw(number(value)?),
            RTA_TABLE => table = number(value)?,
            RTA_PRIORITY => metric = number(value)?,
            _ => {}
        }
        Ok(())
    })?;
    Ok(Route {
        destination,
        prefix: header[1],
        gateway,
        preferred,
        output,
        table,
        metric,
        kind: header[7],
        protocol: header[5],
        scope: header[6],
    })
}
