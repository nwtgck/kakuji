//! The launcher checks every dynamic request against the original CLI rules.
//! No guest routing table, DNS result or hint about a previous check is trusted.
use super::denial::Denial;
use super::relay::{self, Pending};
use crate::network::{Destination, NetworkPolicy, is_reserved};
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::{Duration, Instant};

mod dns;
#[cfg(test)]
mod test;

pub(super) struct Gateway {
    policy: NetworkPolicy,
    names: BTreeMap<String, Ipv4Addr>,
    aliases: BTreeMap<Ipv4Addr, String>,
    pub(super) denials: Option<super::Denials>,
}

impl Gateway {
    pub(super) fn new(policy: NetworkPolicy) -> Self {
        Self {
            policy,
            names: BTreeMap::new(),
            aliases: BTreeMap::new(),
            denials: None,
        }
    }

    fn authorize(&self, peer: SocketAddrV4) -> Option<Destination<'_>> {
        let destination = match self.aliases.get(peer.ip()) {
            Some(name) => Destination::Name(name, peer.port()),
            None => Destination::Ip(peer),
        };
        if self.policy.allows(destination) {
            return Some(destination);
        }
        if let Some(channel) = self.denials.as_ref().and_then(super::Denials::active) {
            let ip;
            let host = match destination {
                Destination::Name(name, _) => name,
                Destination::Ip(address) => {
                    ip = address.ip().to_string();
                    &ip
                }
            };
            Denial::Tcp {
                host,
                port: peer.port(),
            }
            .send(channel);
        }
        None
    }

    fn name_address(&mut self, name: String) -> Option<Ipv4Addr> {
        if let Some(&address) = self.names.get(&name) {
            return Some(address);
        }
        if self.names.len() >= 4096 {
            return None;
        }
        let address =
            Ipv4Addr::from(u32::from(Ipv4Addr::new(198, 18, 0, 3)) + self.names.len() as u32);
        self.aliases.insert(address, name.clone());
        self.names.insert(name, address);
        Some(address)
    }
}

impl relay::Gateway for Gateway {
    fn resolve(&mut self, query: &[u8]) -> Option<Vec<u8>> {
        dns::answer(query, self)
    }

    fn start(&self, peer: SocketAddrV4) -> io::Result<Pending> {
        let name = match self.authorize(peer) {
            Some(Destination::Name(name, _)) => Some(name.to_owned()),
            Some(Destination::Ip(_)) => None,
            None => return Err(io::ErrorKind::PermissionDenied.into()),
        };

        // A blocking host resolver must never stall other guests or forwarded
        // ports. The relay polls for EOF, which also wakes it on a worker panic.
        let (ready, notify) = UnixStream::pair()?;
        let (tx, result) = mpsc::channel();
        std::thread::Builder::new()
            .name("kakuji-dial".into())
            .spawn(move || {
                let _ = tx.send(match name {
                    Some(name) => dial_name(&name, peer.port()),
                    None => dial(std::iter::once(peer.into())),
                });
                drop(notify);
            })?;
        Ok(Pending { ready, result })
    }
}

fn dial_name(name: &str, port: u16) -> io::Result<TcpStream> {
    // Keep host aliases such as localhost usable. Dotted DNS names are absolute.
    let query = if name.contains('.') {
        format!("{name}.")
    } else {
        name.to_owned()
    };
    let addresses = (query.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| io::ErrorKind::HostUnreachable)?;
    dial(
        addresses.filter(|address| match address.ip().to_canonical() {
            IpAddr::V4(address) => {
                !is_reserved(address)
                    && !address.is_unspecified()
                    && !address.is_broadcast()
                    && !address.is_multicast()
            }
            IpAddr::V6(address) => !address.is_unspecified() && !address.is_multicast(),
        }),
    )
}

fn dial(addresses: impl Iterator<Item = SocketAddr>) -> io::Result<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut error = io::Error::from(io::ErrorKind::HostUnreachable);
    for address in addresses.take(32) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match TcpStream::connect_timeout(&address, remaining) {
            Ok(peer) => {
                peer.set_nonblocking(true)?;
                peer.set_nodelay(true)?;
                return Ok(peer);
            }
            Err(failure) => error = failure,
        }
    }
    Err(error)
}
