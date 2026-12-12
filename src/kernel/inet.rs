//! IP address families in a single guest network. IPv4-mapped addresses are
//! normalized for routing and converted back at the guest socket boundary.
use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub(super) enum Family {
    V4 = 2,
    V6 = 10,
}

impl Family {
    pub(super) fn unspecified(self) -> SocketAddr {
        match self {
            Self::V4 => (Ipv4Addr::UNSPECIFIED, 0).into(),
            Self::V6 => (Ipv6Addr::UNSPECIFIED, 0).into(),
        }
    }
}

// A dual wildcard conflicts with either single family. A v6-only
// listener can coexist with a v4 listener on the same port.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Scope {
    V4,
    V6,
    Dual,
}

impl Scope {
    pub(super) fn native(addr: SocketAddr) -> Self {
        if addr.is_ipv4() { Self::V4 } else { Self::V6 }
    }

    pub(super) fn loopback(self) -> Option<IpAddr> {
        match self {
            Self::V4 => Some(Ipv4Addr::LOCALHOST.into()),
            Self::V6 => Some(Ipv6Addr::LOCALHOST.into()),
            Self::Dual => None,
        }
    }

    pub(super) fn conflicts(self, other: Self) -> bool {
        self == Self::Dual || other == Self::Dual || self == other
    }
}

#[derive(Clone)]
pub(super) struct Inet {
    pub(super) family: Family,
    only_v6: Cell<bool>,
    // Preserve the binding across connect and accept. A stream's chosen
    // address can be more specific than the wildcard owning its port.
    bound: Cell<Option<Scope>>,
}

impl Inet {
    pub(super) fn new(family: Family) -> Self {
        Self {
            family,
            only_v6: Cell::new(false),
            bound: Cell::new(None),
        }
    }

    pub(super) fn only_v6(&self) -> bool {
        self.only_v6.get()
    }

    pub(super) fn set_only_v6(&self, value: bool) -> Result<(), i32> {
        if self.bound.get().is_some() {
            return Err(22); // EINVAL
        }
        self.only_v6.set(value);
        Ok(())
    }

    pub(super) fn bind_scope(&self, address: SocketAddr) -> Result<Scope, i32> {
        match address {
            SocketAddr::V4(_) if self.only_v6() => Err(22),
            SocketAddr::V6(v6) if v6.ip().is_unspecified() && !self.only_v6() => Ok(Scope::Dual),
            _ => Ok(Scope::native(address)),
        }
    }

    pub(super) fn record_bind(&self, scope: Scope, explicit: bool) {
        self.bound.set(Some(scope));
        // An explicit bind to a native IPv6 address forces IPV6_V6ONLY.
        // Selecting the source address at connect time does not.
        if explicit && scope == Scope::V6 {
            self.only_v6.set(true);
        }
    }

    pub(super) fn scope(&self) -> Scope {
        self.bound.get().unwrap_or(Scope::V4)
    }

    pub(super) fn name(&self, address: SocketAddr) -> SocketAddr {
        match (self.family, address) {
            (Family::V6, SocketAddr::V4(v4)) => (v4.ip().to_ipv6_mapped(), v4.port()).into(),
            _ => address,
        }
    }

    pub(super) fn destination(&self, mut peer: SocketAddr) -> Result<SocketAddr, i32> {
        if peer.is_ipv6() && peer.ip().is_unspecified() {
            peer.set_ip(Ipv6Addr::LOCALHOST.into());
        }
        let scope = Scope::native(peer);
        // Both TCP and UDP must enforce this after decoding IPv4-mapped
        // addresses. Only AF_INET has a path to the host broker.
        if (self.family == Family::V6 && Some(peer.ip()) != scope.loopback())
            || (self.only_v6() && peer.is_ipv4())
            || self
                .bound
                .get()
                .is_some_and(|bound| !bound.conflicts(scope))
        {
            return Err(101); // ENETUNREACH
        }
        Ok(peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_is_confined_to_guest_loopback_after_mapping() {
        let inet = Inet::new(Family::V6);
        for ip in [
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ] {
            let localhost = SocketAddr::new(ip, 1234);
            assert_eq!(inet.destination(localhost), Ok(localhost));
        }
        for ip in [
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(crate::network::PROXY_ADDRESS),
            IpAddr::V4(crate::network::DNS_ADDRESS),
        ] {
            assert_eq!(inet.destination(SocketAddr::new(ip, 1234)), Err(101));
        }
    }
}
