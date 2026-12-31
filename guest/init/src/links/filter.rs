//! Linux nftables owns the packet decisions, including conntrack and NAT.
//! Install one atomic inet table before raising any managed interface.
use super::{Link, Links};
use crate::outbound::netlink::header::{
    ACK, APPEND, BATCH_BEGIN, BATCH_END, CREATE, NEW_CHAIN, NEW_RULE, NEW_TABLE, NO_FLAGS,
};
use crate::outbound::netlink::{Message, Netlink};
use rustix::net::netlink;
use std::io;
use std::net::Ipv4Addr;

const TABLE: &[u8] = b"kakuji_links\0";
const GUARD: &[u8] = b"source\0";
const INPUT: &[u8] = b"input\0";
const FORWARD: &[u8] = b"forward\0";
const DOWNSTREAM: &[u8] = b"downstream\0";
const POST: &[u8] = b"postrouting\0";
const DNS: &[u8] = b"dns\0";

const BATCH: &[u8] = &[0, 0, 0, 10];
const INET: &[u8] = &[1, 0, 0, 0];
const REGISTER: u32 = 1;
const DROP: i32 = 0;
const ACCEPT: i32 = 1;
const GOTO: i32 = -4;

const IIF: u32 = 4;
const OIF: u32 = 5;
const IIFNAME: u32 = 6;
const OIFNAME: u32 = 7;
const NFPROTO: u32 = 15;
const L4PROTO: u32 = 16;
const IPV4: u8 = 2;

fn chain(batch: &mut Message, name: &[u8], base: Option<(&[u8], u32, i32)>) {
    batch.push(NEW_CHAIN, CREATE, INET, |chain| {
        chain.attr(1, TABLE);
        chain.attr(3, name);
        if let Some((kind, hook, priority)) = base {
            chain.nested(4, |fields| {
                fields.number(1, hook);
                fields.attr(2, &priority.to_be_bytes());
            });
            chain.attr(7, kind);
        }
    });
}

fn rule(batch: &mut Message, chain: &[u8], expressions: impl FnOnce(&mut Message)) {
    batch.push(NEW_RULE, CREATE | APPEND, INET, |rule| {
        rule.attr(1, TABLE);
        rule.attr(2, chain);
        rule.nested(4, expressions);
    });
}

impl Message {
    fn meta(&mut self, key: u32, value: &[u8], invert: bool) {
        self.expression(b"meta\0", |data| {
            data.number(1, REGISTER);
            data.number(2, key);
        });
        self.cmp(value, invert);
    }

    fn device_name(&mut self, key: u32, name: &str, invert: bool) {
        let mut value = [0; 16];
        value[..name.len()].copy_from_slice(name.as_bytes());
        self.meta(key, &value, invert);
    }

    fn verdict(&mut self, code: i32) {
        self.expression(b"immediate\0", |data| {
            data.number(1, 0); // NFT_REG_VERDICT
            data.nested(2, |value| {
                value.nested(2, |verdict| {
                    verdict.attr(1, &code.to_be_bytes());
                    if code == GOTO {
                        verdict.attr(2, DOWNSTREAM);
                    }
                });
            });
        });
    }

    fn reply_only(&mut self) {
        self.expression(b"ct\0", |data| {
            data.number(1, REGISTER);
            data.number(2, 1); // NFT_CT_DIRECTION
        });
        self.cmp(&[1], false);
        self.expression(b"ct\0", |data| {
            data.number(1, REGISTER);
            data.number(2, 0); // NFT_CT_STATE
        });
        self.expression(b"bitwise\0", |data| {
            data.number(1, REGISTER);
            data.number(2, REGISTER);
            data.number(3, 4);
            data.nested(4, |value| value.attr(1, &6_u32.to_ne_bytes())); // established | related
            data.nested(5, |value| value.attr(1, &[0; 4]));
        });
        self.cmp(&[0; 4], true);
    }

    fn dns_to(&mut self, server: Ipv4Addr) {
        self.expression(b"payload\0", |data| {
            data.number(1, REGISTER);
            data.number(2, 2); // Transport header.
            data.number(3, 2); // Destination port.
            data.number(4, 2);
        });
        self.cmp(&53_u16.to_be_bytes(), false);
        self.expression(b"immediate\0", |data| {
            data.number(1, REGISTER);
            data.nested(2, |value| value.attr(1, &server.octets()));
        });
        self.expression(b"nat\0", |data| {
            data.number(1, 1); // NFT_NAT_DNAT
            data.number(2, u32::from(IPV4));
            data.number(3, REGISTER);
        });
    }
}

fn outgoing(batch: &mut Message, lower: &Link) {
    let index = lower.index.as_raw().to_ne_bytes();
    // Reject spoofed addresses before they reach conntrack.
    rule(batch, GUARD, |r| {
        r.meta(IIF, &index, false);
        r.compare(12, &lower.consumer().octets(), true);
        r.verdict(DROP);
    });
    rule(batch, FORWARD, |r| {
        r.meta(IIF, &index, false);
        r.verdict(GOTO);
    });
    // A downstream cannot reach any downstream, including itself.
    rule(batch, DOWNSTREAM, |r| {
        r.meta(OIF, &index, false);
        r.verdict(DROP);
    });
}

fn incoming(batch: &mut Message, lower: &Link, uplink: Option<&str>) {
    let index = lower.index.as_raw().to_ne_bytes();
    rule(batch, FORWARD, |r| {
        r.meta(OIF, &index, false);
        if let Some(name) = uplink {
            r.device_name(IIFNAME, name, false);
        }
        r.meta(NFPROTO, &[IPV4], false);
        r.compare(16, &lower.consumer().octets(), false);
        r.reply_only();
        r.verdict(ACCEPT);
    });
    rule(batch, FORWARD, |r| {
        r.meta(OIF, &index, false);
        r.verdict(DROP);
    });
}

fn nat(batch: &mut Message, links: &Links<'_>, uplink: &str) {
    chain(batch, POST, Some((b"nat\0", 4, 100)));
    let upstream = links.upstream().filter(|wan| wan.name == uplink);
    if upstream.is_some() {
        chain(batch, DNS, Some((b"nat\0", 0, -100)));
    }
    for lower in links.downstream() {
        let index = lower.index.as_raw().to_ne_bytes();
        rule(batch, POST, |r| {
            r.meta(IIF, &index, false);
            r.device_name(OIFNAME, uplink, false);
            r.meta(NFPROTO, &[IPV4], false);
            r.compare(12, &lower.consumer().octets(), false);
            r.expression(b"masq\0", |_| {});
        });
        // Only another managed supply link has a known DNS address.
        // VPN DNS and any policy for it belong to the provider.
        if let Some(wan) = upstream {
            for protocol in [6, 17] {
                rule(batch, DNS, |r| {
                    r.meta(IIF, &index, false);
                    r.meta(NFPROTO, &[IPV4], false);
                    r.compare(16, &lower.provider().octets(), false);
                    r.meta(L4PROTO, &[protocol], false);
                    r.dns_to(wan.provider());
                });
            }
        }
    }
    // Enabling forwarding on this ingress for return packets must not turn
    // the VM into a router to unrelated interfaces for that upstream.
    rule(batch, FORWARD, |r| {
        r.device_name(IIFNAME, uplink, false);
        r.verdict(DROP);
    });
}

pub(super) fn install(links: &Links<'_>) -> io::Result<()> {
    let mut batch = Message::default();
    batch.push(BATCH_BEGIN, NO_FLAGS, BATCH, |_| {});
    batch.push(NEW_TABLE, CREATE, INET, |table| table.attr(1, TABLE));
    chain(&mut batch, GUARD, Some((b"filter\0", 0, -225)));
    chain(&mut batch, INPUT, Some((b"filter\0", 1, 0)));
    chain(&mut batch, FORWARD, Some((b"filter\0", 2, 0)));
    chain(&mut batch, DOWNSTREAM, None);
    for link in &links.devices {
        let index = link.index.as_raw().to_ne_bytes();
        rule(&mut batch, GUARD, |r| {
            r.meta(IIF, &index, false);
            r.meta(NFPROTO, &[IPV4], true);
            r.verdict(DROP);
        });
        if link.upstream {
            rule(&mut batch, INPUT, |r| {
                r.meta(IIF, &index, false);
                r.reply_only();
                r.verdict(ACCEPT);
            });
        } else {
            outgoing(&mut batch, link);
        }
        rule(&mut batch, INPUT, |r| {
            r.meta(IIF, &index, false);
            r.verdict(DROP);
        });
    }
    // Dispatch all downstream ingress before considering return traffic.
    for lower in links.downstream() {
        incoming(&mut batch, lower, links.uplink);
    }
    if let Some(uplink) = links.uplink {
        rule(&mut batch, DOWNSTREAM, |r| {
            r.device_name(OIFNAME, uplink, true);
            r.verdict(DROP);
        });
        if links.nat {
            nat(&mut batch, links, uplink);
        }
    }
    if let Some(wan) = links.upstream() {
        rule(&mut batch, FORWARD, |r| {
            r.meta(IIF, &wan.index.as_raw().to_ne_bytes(), false);
            r.verdict(DROP);
        });
    }
    batch.push(BATCH_END, ACK, BATCH, |_| {});
    Netlink::new(Some(netlink::NETFILTER))?.send(batch)
}
