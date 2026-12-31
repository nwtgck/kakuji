//! Host endpoints for guest-to-guest network links. These never grant
//! the guest access to the host's outbound network relay.
use crate::host::unix::UnixSocketAddress;
use std::net::SocketAddr;
use std::path::PathBuf;

mod select;

#[derive(Debug)]
pub(crate) struct LinksHostPolicy {
    from: Option<LinkHostPolicy>,
    provide: Option<LinkHostPolicy>,
}

#[derive(Debug)]
pub(crate) enum LinkHostPolicy {
    Socket(LinkSocketHostPolicy),
    Stdio,
    Fd(i32),
    RwPair {
        read: PipeHostPolicy,
        write: PipeHostPolicy,
    },
}

#[derive(Debug)]
pub(crate) enum PipeHostPolicy {
    Path(PathBuf),
    Fd(i32),
}

#[derive(Debug)]
pub(crate) enum LinkSocketHostPolicy {
    Unix(UnixSocketAddress),
    UnixDatagram(UnixSocketAddress),
    UnixSeqpacket(UnixSocketAddress),
    Udp(SocketAddr),
    UdpName { host: String, port: u16 },
    Tcp(SocketAddr),
    TcpName { host: String, port: u16 },
}
