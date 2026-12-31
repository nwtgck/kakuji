//! Only the launcher binds and connects. An established connection can
//! exchange bytes, never request another host operation.
use super::peer::Peer;
use crate::host::policy::links::LinkSocketHostPolicy;
use crate::host::unix::{self, BoundUnixListener, UnixSocketAddress};
use std::fs::File;
use std::io;
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

pub(super) enum Listener {
    Unix(BoundUnixListener),
    Abstract(UnixListener),
    Tcp(TcpListener),
    #[cfg(target_os = "linux")]
    Seqpacket {
        socket: OwnedFd,
        _path: Option<unix::SocketPath>,
    },
}

impl AsFd for Listener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Unix(s) => s.as_fd(),
            Self::Abstract(s) => s.as_fd(),
            Self::Tcp(s) => s.as_fd(),
            #[cfg(target_os = "linux")]
            Self::Seqpacket { socket, .. } => socket.as_fd(),
        }
    }
}

pub(super) fn bind(host_policy: LinkSocketHostPolicy) -> io::Result<Listener> {
    match host_policy {
        LinkSocketHostPolicy::Udp(_)
        | LinkSocketHostPolicy::UdpName { .. }
        | LinkSocketHostPolicy::UnixDatagram(_) => Err(io::ErrorKind::InvalidInput.into()),
        LinkSocketHostPolicy::Unix(UnixSocketAddress::Path(path)) => {
            BoundUnixListener::bind(&path).map(Listener::Unix)
        }
        LinkSocketHostPolicy::Unix(UnixSocketAddress::Abstract(name)) => {
            let listener = UnixListener::bind_addr(&unix::abstract_address(&name)?)?;
            listener.set_nonblocking(true)?;
            Ok(Listener::Abstract(listener))
        }
        LinkSocketHostPolicy::UnixSeqpacket(address) => bind_seqpacket(address),
        LinkSocketHostPolicy::Tcp(address) => {
            let listener = TcpListener::bind(address)?;
            listener.set_nonblocking(true)?;
            Ok(Listener::Tcp(listener))
        }
        LinkSocketHostPolicy::TcpName { .. } => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a numeric guest network listener address",
        )),
    }
}

impl Listener {
    pub(super) fn accept(&self) -> io::Result<Peer> {
        match self {
            Self::Unix(listener) => unix_peer(listener.accept()?),
            Self::Abstract(listener) => unix_peer(listener.accept()?.0),
            Self::Tcp(listener) => tcp_peer(listener.accept()?.0),
            #[cfg(target_os = "linux")]
            Self::Seqpacket { socket, .. } => {
                let fd = rustix::net::accept_with(
                    socket,
                    rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
                )?;
                unix::verify_user(&fd)?;
                Ok(Peer::Packet(File::from(fd)))
            }
        }
    }
}

pub(super) fn connect(host_policy: LinkSocketHostPolicy) -> io::Result<Peer> {
    let timeout = Duration::from_secs(10);
    match host_policy {
        LinkSocketHostPolicy::Udp(_)
        | LinkSocketHostPolicy::UdpName { .. }
        | LinkSocketHostPolicy::UnixDatagram(_) => Err(io::ErrorKind::InvalidInput.into()),
        #[cfg(target_os = "linux")]
        LinkSocketHostPolicy::Unix(address) => {
            connect_unix(address, rustix::net::SocketType::STREAM)
        }
        #[cfg(target_os = "linux")]
        LinkSocketHostPolicy::UnixSeqpacket(address) => {
            connect_unix(address, rustix::net::SocketType::SEQPACKET)
        }
        #[cfg(not(target_os = "linux"))]
        LinkSocketHostPolicy::Unix(UnixSocketAddress::Path(path)) => {
            unix_peer(UnixStream::connect(path)?)
        }
        #[cfg(not(target_os = "linux"))]
        LinkSocketHostPolicy::Unix(UnixSocketAddress::Abstract(_))
        | LinkSocketHostPolicy::UnixSeqpacket(_) => Err(io::ErrorKind::Unsupported.into()),
        LinkSocketHostPolicy::Tcp(address) => {
            tcp_peer(TcpStream::connect_timeout(&address, timeout)?)
        }
        LinkSocketHostPolicy::TcpName { host, port } => {
            let mut candidates = (host.as_str(), port).to_socket_addrs()?;
            let end = Instant::now() + timeout;
            let mut last = io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "No address for guest network provider",
            );
            while let Some(address) = candidates.next() {
                let remaining = end.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let timeout = super::candidate_timeout(remaining, candidates.len());
                match TcpStream::connect_timeout(&address, timeout) {
                    Ok(stream) => return tcp_peer(stream),
                    Err(error) => last = error,
                }
            }
            Err(last)
        }
    }
}

fn unix_peer(stream: UnixStream) -> io::Result<Peer> {
    unix::verify_user(&stream)?;
    stream.set_nonblocking(true)?;
    socket(stream.into())
}

fn tcp_peer(stream: TcpStream) -> io::Result<Peer> {
    stream.set_nodelay(true)?;
    stream.set_nonblocking(true)?;
    socket(stream.into())
}

fn socket(fd: OwnedFd) -> io::Result<Peer> {
    #[cfg(target_os = "macos")]
    rustix::net::sockopt::set_socket_nosigpipe(&fd, true)?;
    Ok(Peer::Stream(File::from(fd)))
}

#[cfg(target_os = "linux")]
fn unix_socket(
    address: &UnixSocketAddress,
    socket_type: rustix::net::SocketType,
) -> io::Result<(OwnedFd, rustix::net::SocketAddrUnix)> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, socket_with};
    let addr = match address {
        UnixSocketAddress::Path(path) => SocketAddrUnix::new(path)?,
        UnixSocketAddress::Abstract(name) => SocketAddrUnix::new_abstract_name(name)?,
    };
    let fd = socket_with(
        AddressFamily::UNIX,
        socket_type,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    Ok((fd, addr))
}

#[cfg(target_os = "linux")]
fn bind_seqpacket(address: UnixSocketAddress) -> io::Result<Listener> {
    let (socket, addr) = unix_socket(&address, rustix::net::SocketType::SEQPACKET)?;
    let bind = || Ok(rustix::net::bind(&socket, &addr)?);
    let guard = match address {
        UnixSocketAddress::Path(path) => Some(unix::bind_socket(&path, bind)?.1),
        UnixSocketAddress::Abstract(_) => {
            bind()?;
            None
        }
    };
    rustix::net::listen(&socket, 16)?;
    Ok(Listener::Seqpacket {
        socket,
        _path: guard,
    })
}

#[cfg(target_os = "linux")]
fn connect_unix(
    address: UnixSocketAddress,
    socket_type: rustix::net::SocketType,
) -> io::Result<Peer> {
    // If the peer has stopped accepting connections, a blocking AF_UNIX
    // connect could wait forever before the handshake deadline even starts.
    let (socket, addr) = unix_socket(&address, socket_type)?;
    rustix::net::connect(&socket, &addr)?;
    unix::verify_user(&socket)?;
    let file = File::from(socket);
    Ok(if socket_type == rustix::net::SocketType::SEQPACKET {
        Peer::Packet(file)
    } else {
        Peer::Stream(file)
    })
}

#[cfg(not(target_os = "linux"))]
fn bind_seqpacket(_: UnixSocketAddress) -> io::Result<Listener> {
    Err(io::ErrorKind::Unsupported.into())
}
