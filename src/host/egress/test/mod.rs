use super::*;
use crate::network::Forward;
use rustix::io::Errno;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};

#[test]
fn guest_config_contains_only_protocol_direction_and_guest_port() -> Result<(), &'static str> {
    let rules = [
        "host:127.0.0.1:31501=guest:80",
        "guest:443=host:127.0.0.1:31502",
        "31503=53/udp",
        "guest:5353=host:31504/udp",
    ];
    let policy = NetworkPolicy {
        forwards: rules
            .iter()
            .map(|rule| rule.parse())
            .collect::<Result<_, _>>()?,
        ..NetworkPolicy::default()
    };
    assert_eq!(
        guest_ports(policy),
        [
            relay::TCP_TARGET,
            0,
            80,
            relay::TCP_LISTEN,
            1,
            187,
            relay::UDP_TARGET,
            0,
            53,
            relay::UDP_LISTEN,
            20,
            233
        ]
    );
    Ok(())
}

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
        let Err(HostError::Context { context, source }) = configure(&policy, None) else {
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
