use super::NetworkHostPolicy;
use crate::network::{Destination, Host, Transport, is_normalized_name};
use std::net::{IpAddr, Ipv4Addr};

fn in_prefix(ip: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    (u32::from(ip) ^ u32::from(network)).leading_zeros() >= u32::from(prefix)
}

impl NetworkHostPolicy {
    // Both policy formats describe exactly the ranges enforced below.
    pub(crate) const DIRECT_IPV4_EXCLUSIONS: [(Ipv4Addr, u8); 5] = [
        (Ipv4Addr::UNSPECIFIED, 32),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(198, 18, 0, 0), 15), // guest-local DNS aliases
        (Ipv4Addr::new(224, 0, 0, 0), 4),
        (Ipv4Addr::BROADCAST, 32),
    ];

    fn excludes_direct(ip: Ipv4Addr) -> bool {
        Self::DIRECT_IPV4_EXCLUSIONS
            .iter()
            .any(|&(network, prefix)| in_prefix(ip, network, prefix))
    }

    // Only after authorizing the requested name, port and protocol.
    // Host aliases such as localhost may resolve to loopback addresses.
    pub(in crate::host) fn allows_resolved(ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(addr) => addr.is_loopback() || !Self::excludes_direct(addr),
            IpAddr::V6(addr) => !addr.is_unspecified() && !addr.is_multicast(),
        }
    }

    pub(crate) fn allows_lookup(&self, name: &str) -> bool {
        // A lookup only supplies a guest-local alias. Check the actual
        // transport, port and name together before contacting the host.
        self.rules.iter().any(|rule| rule.matches_name(name))
    }

    pub(crate) fn allows(&self, transport: Transport, destination: Destination<'_>) -> bool {
        let port = match destination {
            Destination::Ip(address) if Self::excludes_direct(*address.ip()) => return false,
            Destination::Ip(address) => address.port(),
            Destination::Name(name, _) if !is_normalized_name(name) => return false,
            Destination::Name(_, port) => port,
        };
        port != 0
            && self.rules.iter().any(|rule| {
                let (host, allowed_port) = rule.destination();
                if rule.transport.is_some_and(|allowed| allowed != transport)
                    || allowed_port.is_some_and(|allowed| allowed != port)
                {
                    return false;
                }
                match (host, destination) {
                    (_, Destination::Name(name, _)) => rule.matches_name(name),
                    (Host::Any, Destination::Ip(_)) => true,
                    (Host::Ip { address, prefix }, Destination::Ip(peer)) => {
                        in_prefix(*peer.ip(), *address, *prefix)
                    }
                    (Host::Name { .. }, Destination::Ip(_)) => false,
                }
            })
    }
}
