//! One-shot queries. Only guest Linux can resolve an interface or a route.
//! Validate the entire private frame before forwarding any part to a client.
use super::NetworkQuery;
use super::protocol::{MAX_ADDRESSES, MAX_INTERFACES, MAX_ROUTES};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkKind {
    Interfaces = 1,
    Route = 2,
    Routes = 3,
}

impl NetworkQuery {
    pub(crate) fn kind(&self) -> NetworkKind {
        match self {
            Self::Interfaces => NetworkKind::Interfaces,
            Self::Route { .. } => NetworkKind::Route,
            Self::Routes => NetworkKind::Routes,
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![self.kind() as u8];
        if let Self::Route {
            destination,
            source,
            iif,
            ipproto,
        } = self
        {
            bytes.push(if destination.is_ipv4() { 4 } else { 6 });
            bytes.push(ipproto.unwrap_or(0));
            let append = |bytes: &mut Vec<u8>, ip: IpAddr| match ip {
                IpAddr::V4(ip) => bytes.extend(ip.octets()),
                IpAddr::V6(ip) => bytes.extend(ip.octets()),
            };
            append(&mut bytes, *destination);
            bytes.push(u8::from(source.is_some()));
            if let Some(source) = source {
                append(&mut bytes, *source);
            }
            if let Some(name) = iif {
                bytes.extend(name);
            }
        }
        bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NetworkReport {
    Interfaces(Vec<GuestInterface>),
    Route(GuestRoute),
    Routes(Vec<GuestRoute>),
}

impl NetworkReport {
    pub(crate) fn kind(&self) -> NetworkKind {
        match self {
            Self::Interfaces(_) => NetworkKind::Interfaces,
            Self::Route(_) => NetworkKind::Route,
            Self::Routes(_) => NetworkKind::Routes,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InterfaceName(pub(crate) Vec<u8>);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GuestInterface {
    pub ifindex: u32,
    pub name: InterfaceName,
    pub mtu: u32,
    pub up: bool,
    pub carrier: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4_forwarding: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats: Option<InterfaceStats>,
    pub addresses: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InterfaceStats {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GuestRoute {
    pub destination: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefsrc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oif: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oif_name: Option<InterfaceName>,
    pub table: u32,
    pub metric: u32,
    #[serde(rename = "type")]
    pub route_type: u8,
    pub protocol: u8,
    pub scope: u8,
}

struct Record<'a>(&'a [u8]);

impl Record<'_> {
    fn octet(&mut self) -> Option<u8> {
        self.0.split_off_first().copied()
    }
    fn bytes<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.0.split_off(..N)?.try_into().ok()
    }
    fn number(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes()?))
    }
    fn count(&mut self) -> Option<usize> {
        Some(usize::from(u16::from_le_bytes(self.bytes()?)))
    }
    fn ip(&mut self) -> Option<Option<IpAddr>> {
        Some(match self.octet()? {
            0 => None,
            4 => Some(IpAddr::from(self.bytes::<4>()?)),
            6 => Some(IpAddr::from(self.bytes::<16>()?)),
            _ => return None,
        })
    }
    fn prefix(&mut self) -> Option<String> {
        let ip = self.ip()??;
        let prefix = self.octet()?;
        if prefix > if ip.is_ipv4() { 32 } else { 128 } {
            return None;
        }
        Some(format!("{ip}/{prefix}"))
    }
    fn name(&mut self) -> Option<Option<InterfaceName>> {
        let len = usize::from(self.octet()?);
        let name = self.0.split_off(..len)?;
        if len > 15 || name.contains(&0) {
            return None;
        }
        Some((len != 0).then(|| InterfaceName(name.to_vec())))
    }

    fn interface(&mut self, budget: &mut usize) -> Option<GuestInterface> {
        let ifindex = self.number()?;
        let mtu = self.number()?;
        let flags = self.octet()?;
        // Above UP, carrier and stats, bit 3 indicates presence and bit 4 the value.
        let ipv4_forwarding = match flags & !0x07 {
            0 => None,
            0x08 => Some(false),
            0x18 => Some(true),
            _ => return None,
        };
        let name = self.name()??;
        let size = usize::from(self.octet()?);
        if !(1..=i32::MAX as u32).contains(&ifindex) || size > 32 {
            return None;
        }
        let link_address = self.0.split_off(..size)?;
        let link_address = (!link_address.is_empty()).then(|| {
            link_address
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":")
        });
        let stats = if flags & 4 != 0 {
            Some(InterfaceStats {
                rx_packets: u64::from_le_bytes(self.bytes()?),
                tx_packets: u64::from_le_bytes(self.bytes()?),
                rx_bytes: u64::from_le_bytes(self.bytes()?),
                tx_bytes: u64::from_le_bytes(self.bytes()?),
            })
        } else {
            None
        };
        let count = self.count()?;
        *budget = budget.checked_sub(count)?;
        let addresses = (0..count).map(|_| self.prefix()).collect::<Option<_>>()?;
        Some(GuestInterface {
            ifindex,
            name,
            mtu,
            up: flags & 1 != 0,
            carrier: flags & 2 != 0,
            ipv4_forwarding,
            link_address,
            stats,
            addresses,
        })
    }
    fn route(&mut self) -> Option<GuestRoute> {
        let destination = self.prefix()?;
        let gateway = self.ip()?.map(|ip| ip.to_string());
        let prefsrc = self.ip()?.map(|ip| ip.to_string());
        let index = self.number()?;
        let oif_name = self.name()?;
        if index > i32::MAX as u32 || (index == 0 && oif_name.is_some()) {
            return None;
        }
        Some(GuestRoute {
            destination,
            gateway,
            prefsrc,
            oif: (index != 0).then_some(index),
            oif_name,
            table: self.number()?,
            metric: self.number()?,
            route_type: self.octet()?,
            protocol: self.octet()?,
            scope: self.octet()?,
        })
    }
}

// A Linux error is a valid response with no records. Truncated, oversized or
// malformed frames fail the one request, never the running guest.
pub(super) fn decode(bytes: &[u8]) -> Option<Result<NetworkReport, u8>> {
    let mut data = Record(bytes);
    let errno = u8::try_from(data.number()?).ok()?;
    if errno != 0 {
        return data.0.is_empty().then_some(Err(errno));
    }
    let kind = data.octet()?;
    let count = data.count()?;
    let report = match kind {
        1 if count <= MAX_INTERFACES => {
            let mut budget = MAX_ADDRESSES;
            NetworkReport::Interfaces(
                (0..count)
                    .map(|_| data.interface(&mut budget))
                    .collect::<Option<_>>()?,
            )
        }
        2 if count == 1 => NetworkReport::Route(data.route()?),
        3 if count <= MAX_ROUTES => {
            NetworkReport::Routes((0..count).map(|_| data.route()).collect::<Option<_>>()?)
        }
        _ => return None,
    };
    data.0.is_empty().then_some(Ok(report))
}

#[cfg(test)]
mod test {
    use super::{NetworkQuery, NetworkReport, decode};
    use crate::control::bridge::{Command, decode::decode as command};

    #[test]
    fn private_queries_keep_binary_names_and_both_address_families() -> anyhow::Result<()> {
        for query in [
            NetworkQuery::Interfaces,
            NetworkQuery::Routes,
            NetworkQuery::Route {
                destination: "192.0.2.2".parse()?,
                source: None,
                iif: None,
                ipproto: None,
            },
            NetworkQuery::Route {
                destination: "2001:db8::1".parse()?,
                source: Some("2001:db8::2".parse()?),
                iif: Some(vec![0xff]),
                ipproto: Some(58),
            },
        ] {
            assert_eq!(
                command(10, 9, &query.encode())?,
                Command::Network { stream: 9, query }
            );
        }
        for bad in [
            &[2, 4, 6, 127, 0, 0, 1, 1][..],
            &[2, 4, 0, 127, 0, 0, 1, 0, 0],
            &[1, 0],
        ] {
            assert!(command(10, 9, bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn interface_forwarding_distinguishes_missing_from_disabled() {
        let mut frame = vec![0, 0, 0, 0, 1, 1, 0]; // interface count = 1
        frame.extend_from_slice(&1u32.to_le_bytes());
        frame.extend_from_slice(&65536u32.to_le_bytes());
        let flags = frame.len();
        frame.extend_from_slice(b"\x00\x02lo\x00\x00\x00");
        for (bits, expected) in [(0, None), (0x08, Some(false)), (0x18, Some(true))] {
            frame[flags] = bits | 3;
            let Some(Ok(NetworkReport::Interfaces(interfaces))) = decode(&frame) else {
                panic!("Expected interfaces");
            };
            let interface = &interfaces[0];
            assert_eq!(interface.ipv4_forwarding, expected);
            assert!(interface.up && interface.carrier);
            let json = serde_json::to_value(interface).unwrap();
            assert_eq!(json.get("ipv4_forwarding").is_some(), expected.is_some());
        }
        for invalid in [0x10, 0x20, 0x40, 0x80] {
            frame[flags] = invalid;
            assert!(decode(&frame).is_none());
        }
    }

    #[test]
    fn malformed_network_frames_never_return_partial_records() {
        let mut frame = vec![0, 0, 0, 0, 1, 1, 0]; // interface count = 1
        frame.extend_from_slice(&1u32.to_le_bytes());
        frame.extend_from_slice(&65536u32.to_le_bytes());
        frame.extend_from_slice(b"\x03\x02lo\x00\x01\x00\x04\x7f\x00\x00\x01\x08");
        assert!(matches!(
            decode(&frame),
            Some(Ok(NetworkReport::Interfaces(_)))
        ));
        for end in 0..frame.len() {
            assert!(decode(&frame[..end]).is_none());
        }
        frame.push(0);
        assert!(decode(&frame).is_none());
        frame.pop();
        *frame.last_mut().unwrap() = 33;
        assert!(decode(&frame).is_none());
        assert_eq!(decode(&19u32.to_le_bytes()), Some(Err(19)));
        assert!(decode(&[19, 0, 0, 0, 1]).is_none());
        assert!(decode(&[0, 0, 0, 0, 2, 0, 0]).is_none()); // route.get requires one record
        assert!(decode(&[0, 0, 0, 0, 3, 1, 2]).is_none()); // too many routes
    }
}
