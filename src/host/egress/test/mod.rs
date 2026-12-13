use super::*;
use crate::network::Forward;
use std::net::{Ipv4Addr, UdpSocket};

#[test]
fn occupied_publication_keeps_the_forward_and_os_error() -> io::Result<()> {
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    for (host, transport) in [
        (tcp.local_addr()?, Transport::Tcp),
        (udp.local_addr()?, Transport::Udp),
    ] {
        let forward = Forward {
            direction: Direction::ToGuest,
            transport,
            host,
            guest: 80,
        };
        let policy = NetworkPolicy {
            forwards: vec![forward],
            ..NetworkPolicy::default()
        };
        let (channel, _worker) = Channel::pair()?;
        let Err(HostError::Context { context, source }) = Broker::new(channel, policy) else {
            panic!("Expected bind failure for {forward}");
        };
        assert_eq!(context.to_string(), format!("Binding {forward}"));
        let HostError::Io(error) = *source else {
            panic!("Expected an I/O error");
        };
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(error.raw_os_error(), Some(Errno::ADDRINUSE.raw_os_error()));
    }
    Ok(())
}
