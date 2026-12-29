use super::{NetworkHostPolicy, NetworkRule};
use crate::network::{Destination, Transport};
use std::net::SocketAddrV4;

#[test]
fn empty_and_fixed_routes_grant_no_dynamic_network_access() {
    let access = NetworkHostPolicy::OFFLINE;
    assert!(!access.enabled());
    assert!(access.rules().is_empty());
    assert!(access.forwards().is_empty());
    let routes = vec![
        "guest:80=host:8080".parse().unwrap(),
        "guest:80=host:8081/udp".parse().unwrap(),
        "8082=80".parse().unwrap(),
    ];
    let mut access = NetworkHostPolicy::new(vec![], routes.clone()).unwrap();
    assert!(access.enabled());
    assert!(!access.egress_enabled());
    assert!(!access.allows_lookup("localhost"));
    assert!(!access.allows(Transport::Tcp, Destination::Name("localhost", 8080)));
    assert!(!access.allows(
        Transport::Udp,
        Destination::Ip("192.0.2.1:8081".parse().unwrap())
    ));
    assert_eq!(access.forwards(), routes);
    assert_eq!(access.take_forwards(), routes);
    assert!(!access.enabled());
}

#[test]
fn duplicate_guest_listeners_are_rejected_when_access_is_issued() {
    for protocol in ["tcp", "udp"] {
        let routes =
            [8080, 8081].map(|port| format!("guest:80=host:{port}/{protocol}").parse().unwrap());
        let Err(error) = NetworkHostPolicy::new(vec![], routes.into()) else {
            panic!("duplicate {protocol} listener was accepted");
        };
        assert_eq!(
            error.to_string(),
            format!("Duplicate guest port forwarding rule: {}", routes[1])
        );
    }
}

#[test]
fn direct_ipv4_exclusions_match_their_advertised_boundaries() {
    let access = NetworkHostPolicy::new(vec![NetworkRule::ALL], vec![]).unwrap();
    for (address, eligible) in [
        ("0.0.0.0", false),
        ("0.0.0.1", true),
        ("126.255.255.255", true),
        ("127.0.0.0", false),
        ("127.255.255.255", false),
        ("128.0.0.0", true),
        ("198.17.255.255", true),
        ("198.18.0.0", false),
        ("198.19.255.255", false),
        ("198.20.0.0", true),
        ("223.255.255.255", true),
        ("224.0.0.0", false),
        ("239.255.255.255", false),
        ("240.0.0.0", true),
        ("255.255.255.254", true),
        ("255.255.255.255", false),
    ] {
        let peer = SocketAddrV4::new(address.parse().unwrap(), 443);
        for transport in [Transport::Tcp, Transport::Udp] {
            assert_eq!(
                access.allows(transport, Destination::Ip(peer)),
                eligible,
                "{peer}"
            );
        }
        let resolved = eligible || peer.ip().is_loopback();
        assert_eq!(
            NetworkHostPolicy::allows_resolved((*peer.ip()).into()),
            resolved,
            "{peer}"
        );
        assert_eq!(
            NetworkHostPolicy::allows_resolved(peer.ip().to_ipv6_mapped().into()),
            resolved,
            "{peer}"
        );
    }
}

#[test]
fn only_canonical_names_can_reach_the_host_resolver() {
    let access = NetworkHostPolicy::new(vec![NetworkRule::ALL], vec![]).unwrap();
    for name in [
        "",
        "localhost.",
        "LOCALHOST",
        "..",
        "0x7f.1",
        "127.0.0.1",
        "a..test",
    ] {
        assert!(
            !access.allows(Transport::Udp, Destination::Name(name, 443)),
            "{name}"
        );
    }
    assert!(access.allows(Transport::Udp, Destination::Name("localhost", 443)));
}
