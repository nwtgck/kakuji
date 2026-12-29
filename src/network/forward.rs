use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Transport {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Direction {
    ToGuest,
    ToHost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Forward {
    direction: Direction,
    transport: Transport,
    host: SocketAddr,
    guest: u16,
}

// Both parsers check the ports and the direction-specific host address.
// Keep those checks intact when a route is selected for host access.
impl Forward {
    pub(crate) fn direction(self) -> Direction {
        self.direction
    }

    pub(crate) fn transport(self) -> Transport {
        self.transport
    }

    pub(crate) fn host(self) -> SocketAddr {
        self.host
    }

    pub(crate) fn guest(self) -> u16 {
        self.guest
    }
}

const BAD_FORWARD: &str =
    "Expected [host:]PORT=guest:PORT or guest:PORT=host:[IP:]PORT, optionally /tcp or /udp";

impl FromStr for Forward {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (text, transport) = transport(text)?;
        let (source, target) = text.split_once('=').ok_or(BAD_FORWARD)?;
        if let Some(source) = source.strip_prefix("guest:") {
            let host = host_address(target.strip_prefix("host:").ok_or(BAD_FORWARD)?)?;
            if host.port() == 0 || host.ip().is_unspecified() {
                return Err("A host destination requires a concrete IP address and a nonzero port");
            }
            Ok(Self {
                direction: Direction::ToHost,
                transport,
                host,
                guest: guest_port(source)?,
            })
        } else {
            if target.starts_with("host:") {
                return Err(BAD_FORWARD);
            }
            Ok(Self {
                direction: Direction::ToGuest,
                transport,
                host: host_address(source.strip_prefix("host:").unwrap_or(source))?,
                guest: guest_port(target.strip_prefix("guest:").unwrap_or(target))?,
            })
        }
    }
}

impl fmt::Display for Forward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.direction {
            Direction::ToGuest => write!(f, "host:{}=guest:{}", self.host, self.guest)?,
            Direction::ToHost => write!(f, "guest:{}=host:{}", self.guest, self.host)?,
        }
        if self.transport == Transport::Udp {
            f.write_str("/udp")?;
        }
        Ok(())
    }
}

fn host_address(input: &str) -> Result<SocketAddr, &'static str> {
    if let Ok(port) = input.parse::<u16>() {
        Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
    } else {
        input.parse().map_err(|_| BAD_FORWARD)
    }
}

fn guest_port(input: &str) -> Result<u16, &'static str> {
    input
        .parse()
        .ok()
        .filter(|&port| port != 0)
        .ok_or("Expected a guest port from 1 to 65535")
}

fn transport(input: &str) -> Result<(&str, Transport), &'static str> {
    match input.rsplit_once('/') {
        Some((value, "tcp")) => Ok((value, Transport::Tcp)),
        Some((value, "udp")) => Ok((value, Transport::Udp)),
        Some(_) => Err("Port forwarding supports tcp and udp"),
        None => Ok((input, Transport::Tcp)),
    }
}

pub(crate) fn parse_publish(input: &str) -> Result<Forward, &'static str> {
    const ERROR: &str =
        "Expected [HOST_IP:]HOST_PORT:CONTAINER_PORT or CONTAINER_PORT, optionally /tcp or /udp";
    let (input, transport) = transport(input)?;
    let (host, guest) = match input.rsplit_once(':') {
        Some((host, guest)) => (host, guest_port(guest)?),
        None => ("", guest_port(input)?),
    };
    let host = if host.is_empty() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else if let Some((ip, port)) = host.rsplit_once(':') {
        let port = if port.is_empty() {
            0
        } else {
            port.parse().map_err(|_| ERROR)?
        };
        if ip.is_empty() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
        } else {
            let ip = ip
                .strip_prefix('[')
                .and_then(|ip| ip.strip_suffix(']'))
                .unwrap_or(ip);
            SocketAddr::new(ip.parse().map_err(|_| ERROR)?, port)
        }
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, host.parse().map_err(|_| ERROR)?))
    };
    Ok(Forward {
        direction: Direction::ToGuest,
        transport,
        host,
        guest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_specifications_preserve_the_direction_and_destination() -> anyhow::Result<()> {
        for (input, direction, transport, host, guest) in [
            (
                "8080=80",
                Direction::ToGuest,
                Transport::Tcp,
                "127.0.0.1:8080",
                80,
            ),
            (
                "host:8080=guest:80",
                Direction::ToGuest,
                Transport::Tcp,
                "127.0.0.1:8080",
                80,
            ),
            (
                "host:0.0.0.0:8080=guest:80",
                Direction::ToGuest,
                Transport::Tcp,
                "0.0.0.0:8080",
                80,
            ),
            (
                "guest:5432=host:5432",
                Direction::ToHost,
                Transport::Tcp,
                "127.0.0.1:5432",
                5432,
            ),
            (
                "guest:8080=host:192.168.1.10:80",
                Direction::ToHost,
                Transport::Tcp,
                "192.168.1.10:80",
                8080,
            ),
            (
                "5353=53/udp",
                Direction::ToGuest,
                Transport::Udp,
                "127.0.0.1:5353",
                53,
            ),
            (
                "guest:5353=host:53/udp",
                Direction::ToHost,
                Transport::Udp,
                "127.0.0.1:53",
                5353,
            ),
        ] {
            let forward: Forward = input.parse().map_err(anyhow::Error::msg)?;
            assert_eq!(
                forward,
                Forward {
                    direction,
                    transport,
                    host: host.parse()?,
                    guest
                }
            );
            assert_eq!(Ok(forward), forward.to_string().parse());
        }
        for input in [
            "8080:80",
            "guest:80=guest:80",
            "host:80=host:80",
            "80=0",
            "guest:80=host:0",
            "guest:80=host:0.0.0.0:8080",
            "80=80/sctp",
        ] {
            assert!(input.parse::<Forward>().is_err(), "{input}");
        }
        Ok(())
    }

    #[test]
    fn docker_publish_defaults_and_explicit_addresses() -> anyhow::Result<()> {
        for (input, transport, host) in [
            ("80", Transport::Tcp, "0.0.0.0:0"),
            ("8080:80", Transport::Tcp, "0.0.0.0:8080"),
            ("127.0.0.1:8080:80", Transport::Tcp, "127.0.0.1:8080"),
            ("127.0.0.1::80/udp", Transport::Udp, "127.0.0.1:0"),
            ("[::1]:8080:80", Transport::Tcp, "[::1]:8080"),
        ] {
            assert_eq!(
                parse_publish(input),
                Ok(Forward {
                    direction: Direction::ToGuest,
                    transport,
                    host: host.parse()?,
                    guest: 80,
                })
            );
        }
        assert!(parse_publish("guest:80=host:80").is_err());
        Ok(())
    }
}
