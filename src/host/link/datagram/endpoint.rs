//! A connecting socket always uses its attached peer. Only the listener
//! replies to addresses returned by recvfrom, never to an address on the wire.
use super::super::inherited::{Inherited, ReservedLink};
use crate::host::policy::links::LinkSocketHostPolicy;
use crate::host::unix::{self, UnixSocketAddress};
use rustix::io::Errno;
use rustix::net::{self, RecvFlags, SendFlags, SocketAddrAny};
use std::fs::File;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::OwnedFd;

pub(super) struct Endpoint {
    pub(super) socket: File,
    connected: bool,
    _path: Option<unix::SocketPath>,
}

impl Endpoint {
    pub(super) fn open(host_policy: ReservedLink, listener: bool) -> io::Result<Self> {
        match host_policy {
            ReservedLink::Direct(Inherited::Datagram { socket, .. }) => Ok(Self::connected(socket)),
            ReservedLink::Socket(LinkSocketHostPolicy::Udp(address)) => udp(address, listener),
            ReservedLink::Socket(LinkSocketHostPolicy::UnixDatagram(address)) => {
                local(address, listener)
            }
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    pub(super) fn connected(socket: File) -> Self {
        Self {
            socket,
            connected: true,
            _path: None,
        }
    }

    // A path MTU or ICMP error can be reported on a later call. In
    // particular, an unconnected UDP listener serves several peers.
    fn packet_loss(&self, error: Errno) -> bool {
        error == Errno::MSGSIZE
            || (!self.connected
                && matches!(
                    error,
                    Errno::CONNREFUSED | Errno::HOSTUNREACH | Errno::NETUNREACH
                ))
    }

    pub(super) fn failed(&self) -> io::Result<bool> {
        Ok(match net::sockopt::socket_error(&self.socket)? {
            Err(error) => !self.packet_loss(error),
            Ok(()) => false,
        })
    }

    pub(super) fn send(&self, address: Option<&SocketAddrAny>, buf: &[u8]) -> io::Result<()> {
        let result = match address {
            None => net::send(&self.socket, buf, SendFlags::DONTWAIT),
            Some(addr) => net::sendto(&self.socket, buf, SendFlags::DONTWAIT, addr),
        };
        match result {
            Ok(n) if n == buf.len() => Ok(()),
            Ok(_) => Err(io::ErrorKind::WriteZero.into()),
            // Full queues are packet loss. Never split a datagram across sends.
            Err(Errno::AGAIN | Errno::INTR | Errno::NOBUFS) => Ok(()),
            Err(error) if self.packet_loss(error) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub(super) fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, Option<SocketAddrAny>)> {
        if self.connected {
            return match net::recv(&self.socket, buf, RecvFlags::DONTWAIT) {
                Ok((_, n)) => Ok((n, None)),
                Err(error) if self.packet_loss(error) => Ok((0, None)),
                Err(error) => Err(error.into()),
            };
        }
        let (_, n, address) = match net::recvfrom(&self.socket, buf, RecvFlags::DONTWAIT) {
            Ok(record) => record,
            Err(error) if self.packet_loss(error) => return Ok((0, None)),
            Err(error) => return Err(error.into()),
        };
        let Some(source) = address else {
            return Ok((0, None));
        };
        // Unix DGRAM clients use a private abstract address, so the provider
        // never follows a pathname supplied by a sender when returning data.
        #[cfg(target_os = "linux")]
        if source.address_family() == net::AddressFamily::UNIX
            && net::SocketAddrUnix::try_from(source.clone())?
                .abstract_name()
                .is_none()
        {
            return Ok((0, None));
        }
        Ok((n, Some(source)))
    }
}

pub(super) fn udp(address: SocketAddr, listener: bool) -> io::Result<Endpoint> {
    let socket = if listener {
        UdpSocket::bind(address)?
    } else {
        let socket = UdpSocket::bind(if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })?;
        socket.connect(address)?;
        socket
    };
    Ok(Endpoint {
        socket: File::from(OwnedFd::from(socket)),
        connected: !listener,
        _path: None,
    })
}

#[cfg(target_os = "linux")]
fn local(address: UnixSocketAddress, listener: bool) -> io::Result<Endpoint> {
    use std::os::unix::net::UnixDatagram;
    let (socket, path) = if listener {
        match address {
            UnixSocketAddress::Path(path) => {
                let (socket, guard) = unix::bind_socket(&path, || UnixDatagram::bind(&path))?;
                (socket, Some(guard))
            }
            UnixSocketAddress::Abstract(name) => (
                UnixDatagram::bind_addr(&unix::abstract_address(&name)?)?,
                None,
            ),
        }
    } else {
        let mut name = [0; 16];
        getrandom::fill(&mut name).map_err(io::Error::other)?;
        let socket = UnixDatagram::bind_addr(&unix::abstract_address(&name)?)?;
        match address {
            UnixSocketAddress::Path(path) => socket.connect(path)?,
            UnixSocketAddress::Abstract(name) => {
                socket.connect_addr(&unix::abstract_address(&name)?)?
            }
        }
        (socket, None)
    };
    Ok(Endpoint {
        socket: File::from(OwnedFd::from(socket)),
        connected: !listener,
        _path: path,
    })
}

#[cfg(not(target_os = "linux"))]
fn local(_: UnixSocketAddress, _: bool) -> io::Result<Endpoint> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Named Unix datagram links require Linux. Use a connected descriptor instead",
    ))
}
