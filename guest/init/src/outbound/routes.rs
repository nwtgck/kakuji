//! The ordinary Linux local and main tables take priority over the uplink.
//! Only TCP has an uplink. Its destination policy lives in the launcher.
use super::GATEWAY;
use super::netlink::{CREATE, Message, Netlink};
use std::io;

const ADD_ADDRESS: u16 = 20;
const ADD_ROUTE: u16 = 24;
const ADD_RULE: u16 = 32;
const LOOPBACK: u32 = 1;
const UPLINK: u8 = 200;
const IPV4: u8 = 2;
const LOOKUP: u8 = 1;
const PROHIBIT: u8 = 8;

pub(super) fn install() -> io::Result<()> {
    let net = Netlink::new(None)?;
    let mut addr = Message::default();
    let mut header = [IPV4, 32, 0, 0, 0, 0, 0, 0];
    header[4..].copy_from_slice(&LOOPBACK.to_ne_bytes());
    addr.push(ADD_ADDRESS, CREATE, true, &header, |msg| {
        msg.attr(2, &GATEWAY.octets()); // IFA_LOCAL
    });
    net.send(addr)?;
    let mut route = Message::default();
    // Table 200, RTPROT_STATIC, RT_SCOPE_LINK, RTN_UNICAST.
    let header = [IPV4, 0, 0, 0, UPLINK, 4, 253, 1, 0, 0, 0, 0];
    route.push(ADD_ROUTE, CREATE, true, &header, |msg| {
        msg.attr(4, &LOOPBACK.to_ne_bytes()); // RTA_OIF
        msg.attr(7, &GATEWAY.octets()); // RTA_PREFSRC
    });
    net.send(route)?;
    rule(&net, 40000, LOOKUP)?;
    rule(&net, 40001, PROHIBIT)
}

fn rule(net: &Netlink, priority: u32, action: u8) -> io::Result<()> {
    let mut rule = Message::default();
    let table = if action == LOOKUP { UPLINK } else { 0 };
    let header = [IPV4, 0, 0, 0, table, 0, 0, action, 0, 0, 0, 0];
    rule.push(ADD_RULE, CREATE, true, &header, |msg| {
        msg.attr(6, &priority.to_ne_bytes()); // FRA_PRIORITY
        if action == LOOKUP {
            msg.attr(22, &[6]); // FRA_IP_PROTO = IPPROTO_TCP
        }
    });
    net.send(rule)
}
