//! Bind guest-to-host ports before starting the application. Published host
//! ports connect to ordinary Linux sockets in this guest's loopback network.
use crate::relay::{self, Protocol, Relay, Side};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};

pub(super) fn configure(bytes: &[u8]) -> io::Result<Relay> {
    let mut relay = Relay::new(Side::Guest);
    let (entries, tail) = bytes.as_chunks::<3>();
    if !tail.is_empty() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    for &[kind, hi, lo] in entries {
        let port = u16::from_be_bytes([hi, lo]);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        match kind {
            relay::TCP_TARGET => relay.target(Protocol::Tcp, port, address),
            relay::UDP_TARGET => relay.target(Protocol::Udp, port, address),
            relay::TCP_LISTEN => {
                relay.listen(Protocol::Tcp, port, address)?;
            }
            relay::UDP_LISTEN => {
                relay.listen(Protocol::Udp, port, address)?;
            }
            relay::OUTBOUND if port == 0 && relay.redirect.is_none() => {
                crate::outbound::configure(&mut relay)?;
                std::fs::File::create_new("/resolver")?;
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
    Ok(relay)
}
