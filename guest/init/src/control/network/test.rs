// Synthetic Linux UAPI replies only. Unit tests must never query host links.
use super::{AF_INET, AF_INET6, Interface, MAX_ADDRESSES, address, interface, lookup, route};
use crate::guest_network::GuestInterfaceIndex;
use crate::outbound::netlink::Message;
use rustix::io::Errno;
use std::net::IpAddr;

#[test]
fn interface_preserves_non_utf8_names_counters_and_local_address() {
    let mut header = vec![0; 16];
    header[4..8].copy_from_slice(&7_u32.to_ne_bytes());
    header[8..12].copy_from_slice(&1_u32.to_ne_bytes());
    let mut msg = Message::with_header(header);
    msg.attr(3, b"n\xff\0"); // IFLA_IFNAME
    msg.attr(4, &1400_u32.to_ne_bytes());
    msg.attr(33, &[0]); // IFLA_CARRIER, independent of IFF_UP.
    msg.attr(1, &[2, 1, 2, 3, 4, 5]);
    let counters = [5_u64, 13, 1 << 35, 1 << 42];
    msg.attr(23, &counters.map(u64::to_ne_bytes).concat());
    let mut links = [interface(msg.as_bytes()).unwrap()];
    let mut header = vec![AF_INET, 30, 0, 0];
    header.extend(7_u32.to_ne_bytes());
    let mut addr = Message::with_header(header);
    addr.attr(2, &[192, 0, 2, 1]);
    addr.attr(1, &[192, 0, 2, 2]);
    let mut total = 0;
    address(addr.as_bytes(), &mut links, &mut total).unwrap();
    let mut bytes = Vec::new();
    links[0].encode(&mut bytes);
    let mut expected = 7_u32.to_le_bytes().to_vec();
    expected.extend(1400_u32.to_le_bytes());
    expected.extend([5, 2, b'n', 255, 6, 2, 1, 2, 3, 4, 5]);
    expected.extend(counters.map(u64::to_le_bytes).concat());
    expected.extend([1, 0, 4, 192, 0, 2, 1, 30]);
    assert_eq!(bytes, expected);
    assert_eq!(total, 1);
}

#[test]
fn address_budget_and_link_disappearance_fail_the_query() {
    let mut header = vec![AF_INET6, 128, 0, 0];
    header.extend(1_u32.to_ne_bytes());
    let mut body = Message::with_header(header);
    body.attr(1, &[0; 16]);
    let mut links = [Interface::new(GuestInterfaceIndex::LOOPBACK, false)];
    let mut total = MAX_ADDRESSES - 1;
    address(body.as_bytes(), &mut links, &mut total).unwrap();
    assert_eq!(
        address(body.as_bytes(), &mut links, &mut total),
        Err(Errno::OVERFLOW)
    );
    let mut total = 0;
    assert_eq!(
        address(body.as_bytes(), &mut [], &mut total),
        Err(Errno::AGAIN)
    );
    assert_eq!(total, 0);
}

#[test]
fn lookup_passes_full_prefix_source_iif_and_protocol_to_linux() {
    let src = IpAddr::from([192, 0, 2, 2]);
    let get = lookup(
        IpAddr::from([203, 0, 113, 1]),
        Some(src),
        Some(GuestInterfaceIndex::from_raw(5)),
        Some(6),
    );
    assert_eq!(get.as_bytes()[4..6], 26_u16.to_ne_bytes());
    assert_eq!(get.as_bytes()[16..19], [AF_INET, 32, 32]);
    assert_eq!(get.as_bytes()[24..28], 0x1000_u32.to_ne_bytes());
    let mut fields = Message::default();
    fields.attr(1, &[203, 0, 113, 1]);
    fields.attr(2, &[192, 0, 2, 2]);
    fields.attr(3, &5_u32.to_ne_bytes());
    fields.attr(27, &[6]);
    assert_eq!(&get.as_bytes()[28..], fields.as_bytes());
    let get = lookup(IpAddr::from([0; 16]), None, None, None);
    assert_eq!(get.as_bytes()[16..19], [AF_INET6, 128, 0]);
    assert_eq!(get.as_bytes().len(), 28 + 4 + 16);
    assert_eq!(get.as_bytes()[24..28], [0; 4]);
    for proto in [1, 58, 255] {
        let get = lookup(src, None, None, Some(proto));
        assert_eq!(get.as_bytes()[40], proto);
    }
}

#[test]
fn a_zero_index_is_invalid_for_a_link_but_valid_for_a_route_without_a_device() {
    let mut link = Message::with_header(vec![0; 16]);
    link.attr(3, b"lo\0");
    assert_eq!(interface(link.as_bytes()).err(), Some(Errno::PROTO));

    let mut msg = Message::with_header(vec![AF_INET, 0, 0, 0, 252, 4, 0, 1, 0, 0, 0, 0]);
    let absent = route(msg.as_bytes()).unwrap();
    msg.attr(4, &0u32.to_ne_bytes());
    let explicit = route(msg.as_bytes()).unwrap();
    assert_eq!(absent.output, GuestInterfaceIndex::UNSPECIFIED);
    assert_eq!(explicit.output, absent.output);
}

#[test]
fn default_route_retains_full_table_number_and_output_name() {
    let mut msg = Message::with_header(vec![AF_INET, 0, 0, 0, 252, 4, 0, 1, 0, 0, 0, 0]);
    msg.attr(4, &9_u32.to_ne_bytes());
    msg.attr(5, &[198, 51, 100, 2]);
    msg.attr(6, &42_u32.to_ne_bytes());
    msg.attr(15, &321_u32.to_ne_bytes());
    let mut bytes = Vec::new();
    route(msg.as_bytes()).unwrap().encode(&mut bytes, b"up0");
    let mut expected = vec![4, 0, 0, 0, 0, 0, 4, 198, 51, 100, 2, 0];
    expected.extend(9_u32.to_le_bytes());
    expected.extend([3, b'u', b'p', b'0']);
    expected.extend(321_u32.to_le_bytes());
    expected.extend(42_u32.to_le_bytes());
    expected.extend([1, 4, 0]);
    assert_eq!(bytes, expected);
}

#[test]
fn forwarding_distinguishes_missing_disabled_and_enabled() {
    for (state, flags) in [(None, 0), (Some(0_u32), 8), (Some(1), 24)] {
        let mut header = vec![0; 16];
        header[4..8].copy_from_slice(&1_u32.to_ne_bytes());
        let mut msg = Message::with_header(header);
        msg.attr(3, b"lo\0");
        if let Some(enabled) = state {
            msg.nested(26, |families| {
                families.nested(2, |inet| {
                    inet.attr(1, &[enabled.to_ne_bytes(), 0_u32.to_ne_bytes()].concat());
                });
            });
        }
        let mut bytes = Vec::new();
        interface(msg.as_bytes()).unwrap().encode(&mut bytes);
        assert_eq!(bytes[8], flags);
    }
}
