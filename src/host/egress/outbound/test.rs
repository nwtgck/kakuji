use super::*;
use crate::host::egress::guest_ports;
use crate::host::egress::relay::{Gateway as _, OUTBOUND};

fn gateway(rules: &[&str]) -> Result<Gateway, &'static str> {
    let rules = rules
        .iter()
        .map(|rule| rule.parse())
        .collect::<Result<_, _>>()?;
    let host_policy = NetworkHostPolicy::new(rules, vec![]).unwrap();
    assert_eq!(
        guest_ports(&host_policy).collect::<Vec<_>>(),
        [[OUTBOUND, 0, 0]]
    );
    Ok(Gateway::new(host_policy))
}

fn query(name: &str, kind: u16) -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend(label.as_bytes());
    }
    bytes.push(0);
    bytes.extend(kind.to_be_bytes());
    bytes.extend(1u16.to_be_bytes());
    bytes
}

#[test]
fn aliases_never_authorize_direct_ip_or_other_ports() -> Result<(), &'static str> {
    let mut gw = gateway(&["*.example.test:443", "198.18.0.0/15"])?;
    let alias = Ipv4Addr::new(198, 18, 0, 3);
    let peer = SocketAddrV4::new(alias, 443);
    assert!(gw.authorize(Transport::Tcp, peer).is_none());
    for name in ["example.test", "notexample.test", "a.example.test.invalid"] {
        let denied = gw.resolve(&query(name, 1)).ok_or("DNS response")?;
        assert_eq!(denied[3] & 15, 5);
        assert_eq!(denied[7], 0);
    }
    assert_eq!(
        gw.resolve(&query("one.example.test", 28)).ok_or("AAAA")?[7],
        0
    );
    let response = gw.resolve(&query("ONE.Example.test", 1)).ok_or("A")?;
    assert_eq!(response[7], 1);
    assert!(response.ends_with(&alias.octets()));
    assert_eq!(
        gw.authorize(Transport::Tcp, peer),
        Some(Destination::Name("one.example.test", 443))
    );
    assert!(
        gw.authorize(Transport::Tcp, SocketAddrV4::new(alias, 80))
            .is_none()
    );
    assert!(
        gw.authorize(
            Transport::Tcp,
            SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 4), 443)
        )
        .is_none()
    );
    assert!(
        gw.authorize(
            Transport::Tcp,
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 33), 443)
        )
        .is_none()
    );
    Ok(())
}

#[test]
fn wildcard_depth_is_rechecked_for_each_port() -> Result<(), &'static str> {
    let mut gw = gateway(&["*.example.test:443", "**.Example.Test.:80"])?;
    let alias = Ipv4Addr::new(198, 18, 0, 3);
    let response = gw.resolve(&query("V2.Api.Example.Test", 1)).ok_or("A")?;
    assert!(response.ends_with(&alias.octets()));
    assert_eq!(
        gw.authorize(Transport::Tcp, SocketAddrV4::new(alias, 80)),
        Some(Destination::Name("v2.api.example.test", 80))
    );
    assert!(
        gw.authorize(Transport::Tcp, SocketAddrV4::new(alias, 443))
            .is_none()
    );
    Ok(())
}

#[test]
fn host_checks_the_entire_address_and_port_for_each_request() -> Result<(), &'static str> {
    let gw = gateway(&["192.0.2.5:80", "203.0.113.4/30:8080"])?;
    for (ip, port, expected) in [
        ("192.0.2.5", 80, true),
        ("192.0.2.5", 81, false),
        ("192.0.2.4", 80, false),
        ("203.0.113.3", 8080, false),
        ("203.0.113.4", 8080, true),
        ("203.0.113.7", 8080, true),
        ("203.0.113.8", 8080, false),
        ("203.0.113.5", 8081, false),
    ] {
        let peer = SocketAddrV4::new(ip.parse().expect("test IP"), port);
        assert_eq!(
            gw.authorize(Transport::Tcp, peer),
            expected.then_some(Destination::Ip(peer))
        );
    }
    Ok(())
}

#[test]
fn even_allow_all_rejects_unknown_aliases_and_local_literal_addresses() {
    let mut gw = Gateway::new(
        NetworkHostPolicy::new(vec![crate::network::NetworkRule::ALL], vec![]).unwrap(),
    );
    for ip in [
        "127.0.0.1",
        "127.0.0.2",
        "127.255.255.255",
        "198.18.0.1",
        "198.19.255.255",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
    ] {
        let peer = SocketAddrV4::new(ip.parse().expect("test IP"), 80);
        assert!(gw.authorize(Transport::Tcp, peer).is_none());
        assert!(gw.authorize(Transport::Udp, peer).is_none());
    }
    assert!(gw.resolve(&query("0x7f.0.0.1", 1)).is_none());
    assert!(gw.resolve(&query("127.0.0.1", 1)).is_none());
    assert!(gw.resolve(&[0; 12]).is_none());
    let valid = query("localhost", 1);
    for end in 0..valid.len() {
        assert!(gw.resolve(&valid[..end]).is_none());
    }
    assert!(gw.aliases.is_empty());
}

#[test]
fn udp_checks_name_port_and_protocol_before_opening_a_socket() -> io::Result<()> {
    use crate::host::egress::Denials;
    use crate::network::NetworkRule;
    use std::os::unix::net::UnixDatagram;

    let (send, recv) = UnixDatagram::pair()?;
    recv.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut gw = Gateway::new(
        NetworkHostPolicy::new(
            vec![
                "one.example.test:443"
                    .parse::<NetworkRule>()
                    .unwrap()
                    .for_transport(Transport::Tcp),
                "*.example.test:123"
                    .parse::<NetworkRule>()
                    .unwrap()
                    .for_transport(Transport::Udp),
            ],
            vec![],
        )
        .unwrap(),
    );
    gw.denials = Some(Denials {
        send,
        log: true,
        subscription: None,
    });
    let alias = gw.name_address("one.example.test".into()).unwrap();
    let allowed = SocketAddrV4::new(alias, 123);
    assert_eq!(
        gw.authorize(Transport::Udp, allowed),
        Some(Destination::Name("one.example.test", 123))
    );
    let tcp = SocketAddrV4::new(alias, 443);
    assert!(gw.authorize(Transport::Tcp, tcp).is_some());
    for (peer, host) in [
        (tcp, "one.example.test"),
        (SocketAddrV4::new(alias, 124), "one.example.test"),
        (
            SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 4), 123),
            "198.18.0.4",
        ),
        (SocketAddrV4::new(Ipv4Addr::LOCALHOST, 123), "127.0.0.1"),
    ] {
        gw.send_udp(1, peer, b"denied");
        let mut buf = [0; 512];
        let n = recv.recv(&mut buf)?;
        let record: serde_json::Value = serde_json::from_slice(&buf[..n])?;
        assert_eq!(
            record,
            serde_json::json!([0, {"protocol":"udp","host":host,"port":peer.port()}])
        );
        assert!(gw.udp_deadline().is_none());
    }
    assert!(gw.authorize(Transport::Tcp, allowed).is_none());
    Ok(())
}
