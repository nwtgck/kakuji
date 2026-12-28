use crate::host::HostResult;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::str::FromStr;

mod forward;
pub(crate) use forward::{Direction, Forward, Transport, parse_publish};

pub(crate) fn is_reserved(address: Ipv4Addr) -> bool {
    matches!(address.octets(), [198, 18 | 19, ..])
}

#[derive(Clone)]
enum Host {
    Any,
    Ip { address: Ipv4Addr, prefix: u8 },
    Name { domain: String, scope: NameScope },
}

#[derive(Clone, Copy)]
enum NameScope {
    Exact,
    Child,
    Descendant,
}

#[derive(Clone)]
pub(crate) struct NetworkRule {
    host: Host,
    port: Option<u16>,
    // None grants every supported transport, including future additions.
    pub(crate) transport: Option<Transport>,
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
                        .ok_or("Expected a port from 1 to 65535")?,
                ),
            ),
            None => (text, None),
        };
        let host = if host == "**" {
            Host::Any
        } else if host == "*" {
            return Err("Use ** for all destinations or *.example.com for one subdomain level");
        } else if let Some((address, prefix)) = host.split_once('/') {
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
            let (name, scope) = if let Some(name) = host.strip_prefix("*.") {
                (name, NameScope::Child)
            } else if let Some(name) = host.strip_prefix("**.") {
                (name, NameScope::Descendant)
            } else {
                (host, NameScope::Exact)
            };
            let domain = normalize_name(name)
                .ok_or("Expected a DNS name, wildcard subdomain, or IPv4 address")?;
            Host::Name { domain, scope }
        };
        Ok(Self {
            host,
            port,
            transport: None,
        })
    }
}

impl fmt::Display for NetworkRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Any => f.write_str("**")?,
            Host::Ip {
                address,
                prefix: 32,
            } => write!(f, "{address}")?,
            Host::Ip { address, prefix } => write!(f, "{address}/{prefix}")?,
            Host::Name { domain, scope } => {
                f.write_str(match scope {
                    NameScope::Exact => "",
                    NameScope::Child => "*.",
                    NameScope::Descendant => "**.",
                })?;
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
    pub(crate) rules: Vec<NetworkRule>,
    pub(crate) forwards: Vec<Forward>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Destination<'a> {
    Ip(SocketAddrV4),
    Name(&'a str, u16),
}

impl NetworkPolicy {
    pub(crate) fn enabled(&self) -> bool {
        self.egress_enabled() || !self.forwards.is_empty()
    }

    pub(crate) fn egress_enabled(&self) -> bool {
        !self.rules.is_empty()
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

    pub(crate) fn allows_lookup(&self, name: &str) -> bool {
        // A lookup only supplies a guest-local alias. Check the actual
        // transport, port and name together before contacting the host.
        self.rules.iter().any(|rule| rule.matches_name(name))
    }

    pub(crate) fn allows(&self, transport: Transport, destination: Destination<'_>) -> bool {
        let port = match destination {
            Destination::Ip(address)
                if is_reserved(*address.ip())
                    || address.ip().is_unspecified()
                    || address.ip().is_broadcast()
                    || address.ip().is_multicast()
                    || address.ip().is_loopback() =>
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
            && self.rules.iter().any(|rule| {
                if rule.transport.is_some_and(|allowed| allowed != transport)
                    || rule.port.is_some_and(|allowed| allowed != port)
                {
                    return false;
                }
                match (&rule.host, destination) {
                    (_, Destination::Name(name, _)) => rule.matches_name(name),
                    (Host::Any, Destination::Ip(_)) => true,
                    (Host::Ip { address, prefix }, Destination::Ip(peer)) => {
                        let compare = u32::from(*address) ^ u32::from(*peer.ip());
                        compare.leading_zeros() >= u32::from(*prefix)
                    }
                    (Host::Name { .. }, Destination::Ip(_)) => false,
                }
            })
    }
}

impl NetworkRule {
    pub(crate) const ALL: Self = Self {
        host: Host::Any,
        port: None,
        transport: None,
    };

    pub(crate) fn for_transport(mut self, transport: Transport) -> Self {
        self.transport = Some(transport);
        self
    }

    fn matches_name(&self, name: &str) -> bool {
        let (domain, scope) = match &self.host {
            Host::Any => return true,
            Host::Ip { .. } => return false,
            Host::Name { domain, scope } => (domain, scope),
        };
        match scope {
            NameScope::Exact => name == domain,
            NameScope::Child => name
                .split_once('.')
                .is_some_and(|(label, parent)| !label.is_empty() && parent == domain),
            NameScope::Descendant => name
                .strip_suffix(domain.as_str())
                .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.')),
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
    fn name_rules_preserve_depth_and_port_when_reparsed() -> Result<(), &'static str> {
        for (prefix, [parent, child, deeper]) in [
            ("", [true, false, false]),
            ("*.", [false, true, false]),
            ("**.", [false, true, true]),
        ] {
            let rule: NetworkRule = format!("{prefix}Demo.Test.:443").parse()?;
            assert_eq!(rule.to_string(), format!("{prefix}demo.test:443"));
            let policy = NetworkPolicy {
                rules: vec![rule.to_string().parse()?],
                ..NetworkPolicy::default()
            };
            for (name, allowed) in [
                ("demo.test", parent),
                ("a.demo.test", child),
                ("b.a.demo.test", deeper),
                ("c.b.a.demo.test", deeper),
                ("otherdemo.test", false),
                ("a.demo.test.other", false),
            ] {
                assert_eq!(policy.allows_lookup(name), allowed, "{rule} for {name}");
                for transport in [Transport::Tcp, Transport::Udp] {
                    assert_eq!(
                        policy.allows(transport, Destination::Name(name, 443)),
                        allowed,
                        "{rule} for {name}"
                    );
                    assert!(!policy.allows(transport, Destination::Name(name, 80)));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn all_destinations_can_be_restricted_to_one_port() -> Result<(), &'static str> {
        let rule: NetworkRule = "**:443".parse()?;
        assert_eq!(rule.to_string(), "**:443");
        let policy = NetworkPolicy {
            rules: vec![rule],
            ..NetworkPolicy::default()
        };
        for name in ["localhost", "example.com", "a.b.example.com"] {
            assert!(policy.allows_lookup(name));
            for transport in [Transport::Tcp, Transport::Udp] {
                assert!(policy.allows(transport, Destination::Name(name, 443)));
                assert!(!policy.allows(transport, Destination::Name(name, 80)));
            }
        }
        for (peer, allowed) in [
            ("192.0.2.1:443", true),
            ("192.0.2.1:80", false),
            ("127.0.0.1:443", false),
            ("198.18.0.3:443", false),
        ] {
            for transport in [Transport::Tcp, Transport::Udp] {
                assert_eq!(
                    policy.allows(transport, Destination::Ip(peer.parse().unwrap())),
                    allowed
                );
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_wildcards_are_rejected() {
        for invalid in [
            "*",
            "*:443",
            "**:0",
            "**:65536",
            "**:",
            "***",
            "*.",
            "**.",
            "***.test",
            "*demo.test",
            "**demo.test",
            "a.*.test",
            "a.**.test",
            "*.*.test",
            "**.*.test",
            "**..test",
            "*.127.0.0.1",
            "**.0x7f.0.0.1",
            "0x7f.0.0.1",
        ] {
            assert!(invalid.parse::<NetworkRule>().is_err(), "{invalid}");
        }
    }
}
