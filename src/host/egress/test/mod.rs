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
    let forwards = rules
        .iter()
        .map(|rule| rule.parse())
        .collect::<Result<_, _>>()?;
    let host_policy = NetworkHostPolicy::new(vec![], forwards).unwrap();
    assert_eq!(
        guest_ports(&host_policy).flatten().collect::<Vec<_>>(),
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
    for (host, transport) in [(tcp.local_addr()?, "tcp"), (udp.local_addr()?, "udp")] {
        let forward: Forward = format!("{host}=80/{transport}").parse().unwrap();
        let host_policy = NetworkHostPolicy::new(vec![], vec![forward]).unwrap();
        let Err(HostError::Context { context, source }) = configure(host_policy, None) else {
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

#[test]
fn worker_port_transfer_omits_hosts_and_rules_even_across_packet_boundaries() -> anyhow::Result<()>
{
    let forwards: Vec<Forward> = (443..573)
        .map(|guest| {
            format!("guest:{guest}=host:192.0.2.5:8000")
                .parse()
                .unwrap()
        })
        .collect();
    let host_policy = NetworkHostPolicy::new(
        vec!["*.example.test:443".parse().unwrap()],
        forwards.clone(),
    )?;
    let mut bytes = Vec::new();
    send_guest_ports(&mut bytes, &host_policy)?;
    let expected: Vec<_> = (443u16..573)
        .flat_map(|port| {
            let [high, low] = port.to_be_bytes();
            [relay::TCP_LISTEN, high, low]
        })
        .collect();
    let (ports, outbound) = receive_guest_ports(&bytes[..])?;
    assert!(outbound);
    assert_eq!(&ports[..expected.len()], &expected);
    assert_eq!(&ports[expected.len()..], &[relay::OUTBOUND, 0, 0]);
    assert_eq!(bytes.len(), 4 + ports.len());
    bytes.clear();
    let host_policy = NetworkHostPolicy::new(vec![], forwards)?;
    send_guest_ports(&mut bytes, &host_policy)?;
    assert_eq!(receive_guest_ports(&bytes[..])?, (expected, false));
    Ok(())
}

#[test]
fn the_worker_refuses_invalid_or_incomplete_port_metadata() {
    for bytes in [
        &[0xff; 4][..],
        &[0, 0, 0, 0],
        &[1, 0, 0, 0, relay::TCP_TARGET, 0],
        &[1, 0, 0, 0, relay::UDP_TARGET, 0, 0],
        &[1, 0, 0, 0, relay::OUTBOUND, 0, 1],
        &[1, 0, 0, 0, 255, 0, 1],
        &[2, 0, 0, 0, relay::OUTBOUND, 0, 0, relay::TCP_LISTEN, 0, 80],
    ] {
        assert!(receive_guest_ports(bytes).is_err(), "{bytes:?}");
    }
}
