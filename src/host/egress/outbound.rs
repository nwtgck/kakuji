//! The launcher checks every dynamic request against the original CLI rules.
//! No guest routing table, DNS result or hint about a previous check is trusted.
use super::denial::Denial;
use super::relay::{self, Pending};
use crate::network::{Destination, NetworkPolicy, Transport, is_reserved};
use rustix::event::PollFd;
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::{Duration, Instant};

mod dns;
#[cfg(test)]
mod test;
mod udp;

pub(super) struct Gateway {
    policy: NetworkPolicy,
    names: BTreeMap<String, Ipv4Addr>,
    aliases: BTreeMap<Ipv4Addr, String>,
    udp: udp::Peers,
    pub(super) denials: Option<super::Denials>,
}

impl Gateway {
    pub(super) fn new(policy: NetworkPolicy) -> Self {
        Self {
            policy,
            names: BTreeMap::new(),
            aliases: BTreeMap::new(),
            udp: udp::Peers::default(),
            denials: None,
        }
    }

    fn authorize(&self, transport: Transport, peer: SocketAddrV4) -> Option<Destination<'_>> {
        let destination = match self.aliases.get(peer.ip()) {
            Some(name) => Destination::Name(name, peer.port()),
            None => Destination::Ip(peer),
        };
        if self.policy.allows(transport, destination) {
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
            let port = peer.port();
            match transport {
                Transport::Tcp => Denial::Tcp { host, port },
                Transport::Udp => Denial::Udp { host, port },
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
        let name = match self.authorize(Transport::Tcp, peer) {
            Some(Destination::Name(name, _)) => Some(name.to_owned()),
            Some(Destination::Ip(_)) => None,
            None => return Err(io::ErrorKind::PermissionDenied.into()),
        };

        background(move || match name {
            Some(name) => dial(addresses(&name, peer.port())?),
            None => dial(std::iter::once(peer.into())),
        })
    }

    fn send_udp(&mut self, id: u32, peer: SocketAddrV4, data: &[u8]) {
        // An ID is only a return route. Even an existing socket must never
        // stand in for authorizing the packet's requested destination.
        if self.authorize(Transport::Udp, peer).is_some() {
            self.udp.send(
                id,
                peer,
                self.aliases.get(peer.ip()).map(String::as_str),
                data,
            );
        }
    }

    fn collect_udp(&mut self, buffer: &mut [u8], packets: &mut relay::UdpQueue) {
        self.udp.collect(buffer, packets);
    }

    fn poll_udp<'a>(&'a self, fds: &mut Vec<PollFd<'a>>, receive: bool) {
        self.udp.poll_fds(fds, receive);
    }

    fn udp_deadline(&self) -> Option<Instant> {
        self.udp.deadline()
    }
}

// A blocking host resolver must never stall other connections or forwarded
// ports. The relay polls for EOF, which also wakes it on a worker panic.
fn background<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<Pending<T>> {
    let (ready, notify) = UnixStream::pair()?;
    let (tx, result) = mpsc::channel();
    std::thread::Builder::new()
        .name("kakuji-dial".into())
        .spawn(move || {
            let _ = tx.send(work());
            drop(notify);
        })?;
    Ok(Pending { ready, result })
}

fn addresses(name: &str, port: u16) -> io::Result<impl Iterator<Item = SocketAddr>> {
    // Keep host aliases such as localhost usable. Dotted DNS names are absolute.
    let query = if name.contains('.') {
        format!("{name}.")
    } else {
        name.to_owned()
    };
    let addresses = (query.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| io::ErrorKind::HostUnreachable)?;
    Ok(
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
