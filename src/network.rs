use crate::host::HostResult;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr;

mod forward;
pub(crate) use forward::{Direction, Forward, Transport, parse_publish};

pub(crate) const DNS_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
pub(crate) const PROXY_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
pub(crate) const MAX_DATAGRAM: usize = 65_507;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TcpKeepalive {
    pub(crate) enabled: bool,
    pub(crate) idle: u16,
    pub(crate) interval: u16,
    pub(crate) probes: u8,
}

impl Default for TcpKeepalive {
    fn default() -> Self {
        Self {
            enabled: false,
            idle: 7200,
            interval: 75,
            probes: 9,
        }
    }
}

pub(crate) fn is_reserved(address: Ipv4Addr) -> bool {
    matches!(address.octets(), [198, 18 | 19, ..])
}

#[derive(Clone)]
enum Host {
    Ip { address: Ipv4Addr, prefix: u8 },
    Name { domain: String, subdomains: bool },
}

#[derive(Clone)]
pub(crate) struct NetworkRule {
    host: Host,
    port: Option<u16>,
}

impl FromStr for NetworkRule {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (host, port) = match text.split_once(':') {
            Some((host, port)) => (
                host,
                Some(
                    port.parse()
                        .ok()
                        .filter(|&port| port != 0)
                        .ok_or("Expected a TCP port from 1 to 65535")?,
                ),
            ),
            None => (text, None),
        };
        let host = if let Some((address, prefix)) = host.split_once('/') {
            let address = address.parse().map_err(|_| "Expected an IPv4 network")?;
            let prefix = prefix
                .parse()
                .ok()
                .filter(|&prefix| prefix <= 32)
                .ok_or("Expected an IPv4 prefix from 0 to 32")?;
            Host::Ip { address, prefix }
        } else if let Ok(address) = host.parse() {
            Host::Ip {
                address,
                prefix: 32,
            }
        } else {
            let (name, subdomains) = host
                .strip_prefix("*.")
                .map_or((host, false), |name| (name, true));
            let domain = normalize_name(name)
                .ok_or("Expected a DNS name, wildcard subdomain, or IPv4 address")?;
            Host::Name { domain, subdomains }
        };
        Ok(Self { host, port })
    }
}

impl fmt::Display for NetworkRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip {
                address,
                prefix: 32,
            } => write!(f, "{address}")?,
            Host::Ip { address, prefix } => write!(f, "{address}/{prefix}")?,
            Host::Name { domain, subdomains } => {
                if *subdomains {
                    f.write_str("*.")?;
                }
                f.write_str(domain)?;
            }
        }
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
pub(crate) struct NetworkPolicy {
    pub(crate) all: bool,
    pub(crate) rules: Vec<NetworkRule>,
    pub(crate) forwards: Vec<Forward>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Destination<'a> {
    Ip(SocketAddrV4),
    Name(&'a str, u16),
}

pub(crate) enum NetworkTarget {
    Ip(SocketAddrV4),
    Name(String, u16),
    Forward(u16),
}

impl NetworkTarget {
    pub(crate) fn destination(&self) -> Option<Destination<'_>> {
        match self {
            Self::Ip(address) => Some(Destination::Ip(*address)),
            Self::Name(name, port) => Some(Destination::Name(name, *port)),
            Self::Forward(_) => None,
        }
    }
}

impl From<Destination<'_>> for NetworkTarget {
    fn from(destination: Destination<'_>) -> Self {
        match destination {
            Destination::Ip(address) => Self::Ip(address),
            Destination::Name(name, port) => Self::Name(name.to_owned(), port),
        }
    }
}

impl NetworkPolicy {
    pub(crate) fn enabled(&self) -> bool {
        self.egress_enabled() || !self.forwards.is_empty()
    }

    pub(crate) fn egress_enabled(&self) -> bool {
        self.all || !self.rules.is_empty()
    }

    pub(crate) fn validate_forwards(&self) -> HostResult<()> {
        for (index, rule) in self.forwards.iter().enumerate() {
            if rule.direction == Direction::ToHost {
                crate::diagnostic::ensure!(
                    !self.forwards[..index]
                        .iter()
                        .any(|previous| previous.direction == Direction::ToHost
                            && previous.transport == rule.transport
                            && previous.guest == rule.guest),
                    "Duplicate guest port forwarding rule: {rule}"
                );
            }
        }
        Ok(())
    }

    pub(crate) fn forward_to_host(&self, port: u16, transport: Transport) -> Option<SocketAddr> {
        self.forwards
            .iter()
            .find(|rule| {
                rule.direction == Direction::ToHost
                    && rule.transport == transport
                    && rule.guest == port
            })
            .map(|rule| rule.host)
    }

    pub(crate) fn allows_lookup(&self, name: &str) -> bool {
        self.all || self.rules.iter().any(|rule| rule.matches_name(name))
    }

    pub(crate) fn allows(&self, destination: Destination<'_>) -> bool {
        let port = match destination {
            Destination::Ip(address)
                if is_reserved(*address.ip())
                    || address.ip().is_unspecified()
                    || address.ip().is_broadcast()
                    || address.ip().is_multicast()
                    || *address.ip() == Ipv4Addr::LOCALHOST =>
            {
                return false;
            }
            Destination::Ip(address) => address.port(),
            Destination::Name(name, port) => {
                if normalize_name(name).as_deref() != Some(name) {
                    return false;
                }
                port
            }
        };
        port != 0
            && (self.all
                || self.rules.iter().any(|rule| {
                    if rule.port.is_some_and(|allowed| allowed != port) {
                        return false;
                    }
                    match (&rule.host, destination) {
                        (_, Destination::Name(name, _)) => rule.matches_name(name),
                        (Host::Ip { address, prefix }, Destination::Ip(peer)) => {
                            let compare = u32::from(*address) ^ u32::from(*peer.ip());
                            compare.leading_zeros() >= u32::from(*prefix)
                        }
                        _ => false,
                    }
                }))
    }
}

impl NetworkRule {
    fn matches_name(&self, name: &str) -> bool {
        match &self.host {
            Host::Name {
                domain,
                subdomains: false,
            } => name == domain,
            Host::Name {
                domain,
                subdomains: true,
            } => name
                .strip_suffix(domain.as_str())
                .is_some_and(|prefix| prefix.ends_with('.')),
            Host::Ip { .. } => false,
        }
    }
}

pub(crate) fn normalize_name(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    // A numeric name must pass the IP rules even when sent in a DNS question.
    if name.len() > 253
        || name.split('.').all(|label| {
            label.bytes().all(|byte| byte.is_ascii_digit())
                || label
                    .strip_prefix("0x")
                    .or_else(|| label.strip_prefix("0X"))
                    .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        })
    {
        return None;
    }
    name.split('.')
        .all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        .then(|| name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subdomain_rules_apply_to_the_name_and_port() -> Result<(), &'static str> {
        let policy = NetworkPolicy {
            rules: vec!["*.Demo.Test.:443".parse()?, "local.test:80".parse()?],
            all: false,
            forwards: Vec::new(),
        };
        assert!(policy.allows(Destination::Name("a.demo.test", 443)));
        assert!(policy.allows(Destination::Name("b.a.demo.test", 443)));
        assert!(policy.allows(Destination::Name("local.test", 80)));
        assert!(!policy.allows(Destination::Name("a.demo.test", 80)));
        assert!(!policy.allows(Destination::Name("demo.test", 443)));
        assert!(!policy.allows(Destination::Name("otherdemo.test", 443)));
        assert!(!policy.allows(Destination::Name("a.demo.test.other", 443)));
        assert!("0x7f.0.0.1".parse::<NetworkRule>().is_err());
        Ok(())
    }
}
