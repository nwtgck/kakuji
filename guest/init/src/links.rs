//! Private, point-to-point Ethernet links. Configure them in the guest Linux
//! namespace before starting any image code. No host interface is involved.
mod devices;
mod filter;
mod forwarding;

use crate::guest_network::{GuestInterfaceIndex, LinkSlot};
use crate::outbound::{self, netlink::Netlink};
use std::io;
use std::net::Ipv4Addr;

#[derive(Debug)]
struct Link {
    slot: LinkSlot,
    name: String,
    index: GuestInterfaceIndex,
    upstream: bool,
}

impl Link {
    fn mac(&self) -> [u8; 6] {
        [
            2,
            0x4b,
            0x41,
            0x4b,
            self.slot.as_raw(),
            if self.upstream { 2 } else { 1 },
        ]
    }

    fn provider(&self) -> Ipv4Addr {
        Ipv4Addr::new(10, 203, self.slot.as_raw(), 1)
    }

    fn consumer(&self) -> Ipv4Addr {
        Ipv4Addr::new(10, 203, self.slot.as_raw(), 2)
    }

    fn local(&self) -> Ipv4Addr {
        if self.upstream {
            self.consumer()
        } else {
            self.provider()
        }
    }
}

#[derive(Debug)]
struct Links<'a> {
    devices: Vec<Link>,
    uplink: Option<&'a str>,
    nat: bool,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid network link configuration",
    )
}

impl<'a> Links<'a> {
    fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        let &[1, parent, count @ 0..=9, nat @ 0..=1, ref name @ ..] = bytes else {
            return Err(invalid());
        };
        let parent = LinkSlot::from_raw(parent);
        if !parent.fits(count) {
            return Err(invalid());
        }
        let uplink = if name.is_empty() {
            if nat != 0 {
                return Err(invalid());
            }
            None
        } else {
            let name = std::str::from_utf8(name).map_err(|_| invalid())?;
            if count == 0
                || name.len() > 15
                || matches!(name, "." | ".." | "lo")
                || matches!(name.as_bytes(), [b'l', b'a', b'n', b'0'..=b'8'])
                || name.contains(['/', ':', '\0'])
                || name.bytes().any(|byte| byte.is_ascii_whitespace())
            {
                return Err(invalid());
            }
            Some(name)
        };
        let mut devices = Vec::new();
        if parent != LinkSlot::UNASSIGNED {
            devices.push(Link {
                slot: parent,
                name: "wan0".into(),
                index: GuestInterfaceIndex::UNSPECIFIED,
                upstream: true,
            });
        }
        for n in 0..count {
            devices.push(Link {
                slot: parent.downstream(n + 1),
                name: format!("lan{n}"),
                index: GuestInterfaceIndex::UNSPECIFIED,
                upstream: false,
            });
        }
        Ok(Self {
            devices,
            uplink,
            nat: nat != 0,
        })
    }

    fn upstream(&self) -> Option<&Link> {
        self.devices.first().filter(|link| link.upstream)
    }

    fn downstream(&self) -> impl Iterator<Item = &Link> {
        self.devices.iter().filter(|link| !link.upstream)
    }
}

pub(super) fn configure(bytes: &[u8]) -> io::Result<()> {
    let mut links = Links::parse(bytes)?;
    let net = Netlink::new(None)?;
    devices::identify(&mut links)?;
    // Program both directions before any link can accept a packet.
    filter::install(&links)?;
    for link in &links.devices {
        devices::activate(&net, link)?;
    }
    if let Some(link) = links.upstream() {
        devices::default_route(&net, link)?;
        outbound::resolver(link.provider())?;
    }
    if links.nat {
        forwarding::start(&links)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Links;

    #[test]
    fn nested_links_keep_their_endpoint_identity() {
        let provider = Links::parse(&[1, 0, 9, 0]).unwrap();
        assert!(!provider.nat);
        assert!(provider.upstream().is_none());
        let lan = &provider.devices[8];
        assert_eq!(lan.name, "lan8");
        assert_eq!(lan.mac(), [2, 0x4b, 0x41, 0x4b, 9, 1]);
        let child = Links::parse(b"\x01\x09\x02\x01wan0").unwrap();
        assert!(child.nat);
        let wan = child.upstream().unwrap();
        assert_eq!(lan.local(), wan.provider());
        assert_eq!(wan.local().octets(), [10, 203, 9, 2]);
        assert_eq!(wan.mac(), [2, 0x4b, 0x41, 0x4b, 9, 2]);
        let lower = child.downstream().next().unwrap();
        assert_eq!(lower.name, "lan0");
        assert_eq!(lower.local().octets(), [10, 203, 10, 1]);
    }

    #[test]
    fn a_restricted_uplink_does_not_imply_automatic_nat_or_an_upstream() {
        let links = Links::parse(b"\x01\x00\x01\x00wg0").unwrap();
        assert_eq!(links.uplink, Some("wg0"));
        assert!(!links.nat);
        assert!(links.upstream().is_none());
        let only = links.downstream().next().unwrap();
        assert_eq!(only.name, "lan0");
        assert_eq!(only.local().octets(), [10, 203, 1, 1]);
    }

    #[test]
    fn last_slot_is_usable_as_an_upstream_or_last_downstream() {
        let last = Links::parse(&[1, 254, 0, 0]).unwrap();
        let wan = last.upstream().unwrap();
        assert_eq!(wan.name, "wan0");
        assert_eq!(wan.local().octets(), [10, 203, 254, 2]);
        assert_eq!(last.downstream().count(), 0);
        let parent = Links::parse(&[1, 245, 9, 0]).unwrap();
        assert_eq!(
            parent.downstream().last().unwrap().provider(),
            wan.provider()
        );
        assert!(Links::parse(&[1, 246, 9, 0]).is_err());
    }

    #[test]
    fn reject_invalid_private_settings_before_configuring_linux() {
        for bytes in [
            &[][..],
            &[1, 0, 0, 0],
            &[1, 254, 1, 0],
            &[1, 255, 0, 0],
            &[1, 0, 10, 0],
            &[1, 0, 1, 1],
            &[2, 1, 1, 0],
            &[1, 1, 1, 2],
            b"\x01\x01\x01\x01abcdefghijklmnop",
            b"\x01\x01\x01\x01a b",
            b"\x01\x01\x01\x01a:b",
            b"\x01\x01\x01\x01..",
            b"\x01\x01\x01\x01\xff",
            b"\x01\x01\x00\x01wg0",
            b"\x01\x00\x01\x00lo",
            b"\x01\x00\x01\x01lan0",
            b"\x01\x00\x01\x00wg/0",
            b"\x01\x00\x01\x00wg\x000",
        ] {
            assert!(Links::parse(bytes).is_err(), "{bytes:?}");
        }
    }
}
