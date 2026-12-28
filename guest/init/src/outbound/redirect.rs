//! Configure the guest's IPv4 output chains with one atomic nftables
//! transaction. Linux tracks the original destination on the accepted socket.
use super::netlink::{CREATE, Message, Netlink};
use rustix::net::netlink;
use std::io;

const BEGIN: u16 = 16;
const END: u16 = 17;
const NEW_TABLE: u16 = 10 << 8;
const NEW_CHAIN: u16 = NEW_TABLE | 3;
const NEW_RULE: u16 = NEW_TABLE | 6;
const TABLE: &[u8] = b"kakuji\0";
const CHAIN: &[u8] = b"outbound\0";
const DIAL: &[u8] = b"dial\0";
const BATCH: &[u8] = &[0, 0, 0, 10];
const IPV4: &[u8] = &[2, 0, 0, 0];
const REGISTER: u32 = 1;

impl Message {
    fn number(&mut self, key: u16, value: u32) {
        self.attr(key, &value.to_be_bytes());
    }

    fn expression(&mut self, name: &[u8], fields: impl FnOnce(&mut Self)) {
        self.nested(1, |item| {
            item.attr(1, name);
            item.nested(2, fields);
        });
    }

    // Read a field of the IPv4 header and compare it with a constant.
    fn compare(&mut self, offset: u32, bytes: &[u8], invert: bool) {
        self.expression(b"payload\0", |data| {
            data.number(1, REGISTER);
            data.number(2, 1); // NFT_PAYLOAD_NETWORK_HEADER
            data.number(3, offset);
            data.number(4, bytes.len() as u32);
        });
        self.cmp(bytes, invert);
    }

    fn cmp(&mut self, bytes: &[u8], invert: bool) {
        self.expression(b"cmp\0", |data| {
            data.number(1, REGISTER);
            data.number(2, u32::from(invert)); // NFT_CMP_EQ or NFT_CMP_NEQ
            data.nested(3, |value| value.attr(1, bytes));
        });
    }

    fn chain(&mut self, name: &[u8], kind: &[u8], priority: i32) {
        self.push(NEW_CHAIN, CREATE, false, IPV4, |chain| {
            chain.attr(1, TABLE);
            chain.attr(3, name);
            chain.nested(4, |hook| {
                hook.number(1, 3); // NF_INET_LOCAL_OUT
                hook.attr(2, &priority.to_be_bytes());
            });
            chain.attr(7, kind);
        });
    }

    fn rule(&mut self, chain: &[u8], protocol: u8, action: impl FnOnce(&mut Self)) {
        const APPEND: u16 = 0x800;
        self.push(NEW_RULE, CREATE | APPEND, false, IPV4, |rule| {
            rule.attr(1, TABLE);
            rule.attr(2, chain);
            rule.nested(4, |expressions| {
                // Only the synthetic uplink uses this source. Local traffic,
                // including all of 127/8 and explicit --port mappings, stays local.
                expressions.compare(9, &[protocol], false);
                expressions.compare(12, &super::GATEWAY.octets(), false);
                expressions.compare(16, &[127], true);
                expressions.compare(16, &super::GATEWAY.octets(), true);
                action(expressions);
            });
        });
    }
}

pub(super) fn install(port: u16) -> io::Result<()> {
    let mut request = Message::default();
    request.push(BEGIN, 0, false, BATCH, |_| {});
    request.push(NEW_TABLE, CREATE, false, IPV4, |table| table.attr(1, TABLE));
    // Hold the initial SYN after connection tracking but before redirection.
    request.chain(DIAL, b"filter\0", -110);
    request.chain(CHAIN, b"nat\0", -100);
    request.rule(DIAL, super::UDP, |expressions| {
        expressions.expression(b"queue\0", |data| {
            data.attr(1, &super::queue::DATAGRAMS.to_be_bytes())
        });
    });
    request.rule(DIAL, super::TCP, |expressions| {
        expressions.expression(b"meta\0", |data| {
            data.number(1, REGISTER);
            data.number(2, 3); // NFT_META_MARK
        });
        expressions.cmp(&super::queue::DENIED.to_ne_bytes(), false);
        expressions.expression(b"reject\0", |data| data.number(1, 1)); // NFT_REJECT_TCP_RST
    });
    request.rule(DIAL, super::TCP, |expressions| {
        expressions.expression(b"payload\0", |data| {
            data.number(1, REGISTER);
            data.number(2, 2); // NFT_PAYLOAD_TRANSPORT_HEADER
            data.number(3, 13); // TCP flags
            data.number(4, 1);
        });
        expressions.expression(b"bitwise\0", |data| {
            data.number(1, REGISTER);
            data.number(2, REGISTER);
            data.number(3, 1);
            data.nested(4, |v| v.attr(1, &[2])); // SYN
            data.nested(5, |v| v.attr(1, &[0]));
        });
        expressions.cmp(&[2], false);
        expressions.expression(b"queue\0", |data| {
            data.attr(1, &super::queue::SYN.to_be_bytes())
        });
    });
    request.rule(CHAIN, super::TCP, |expressions| {
        expressions.expression(b"immediate\0", |data| {
            data.number(1, REGISTER);
            data.nested(2, |value| value.attr(1, &port.to_be_bytes()));
        });
        expressions.expression(b"redir\0", |data| data.number(1, REGISTER));
    });
    request.push(END, 0, true, BATCH, |_| {});
    Netlink::new(Some(netlink::NETFILTER))?.send(request)
}
