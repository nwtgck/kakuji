//! Shared nftables expressions. Values in data registers use the byte
//! order of the field being tested. Netlink expression parameters use BE.
use super::Message;

const REGISTER: u32 = 1;

impl Message {
    pub(crate) fn number(&mut self, key: u16, value: u32) {
        self.attr(key, &value.to_be_bytes());
    }

    pub(crate) fn expression(&mut self, name: &[u8], fields: impl FnOnce(&mut Self)) {
        self.nested(1, |item| {
            item.attr(1, name);
            item.nested(2, fields);
        });
    }

    // Read a field of the IPv4 header and compare it with a constant.
    pub(crate) fn compare(&mut self, offset: u32, bytes: &[u8], invert: bool) {
        self.expression(b"payload\0", |data| {
            data.number(1, REGISTER);
            data.number(2, 1); // NFT_PAYLOAD_NETWORK_HEADER
            data.number(3, offset);
            data.number(4, bytes.len() as u32);
        });
        self.cmp(bytes, invert);
    }

    pub(crate) fn cmp(&mut self, bytes: &[u8], invert: bool) {
        self.expression(b"cmp\0", |data| {
            data.number(1, REGISTER);
            data.number(2, u32::from(invert)); // NFT_CMP_EQ or NFT_CMP_NEQ
            data.nested(3, |value| value.attr(1, bytes));
        });
    }
}
