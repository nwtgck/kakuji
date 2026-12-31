//! Linux nlmsghdr has adjacent u16 fields. Only flags can be combined.
use std::ops::BitOr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub(crate) struct NetlinkMessageType(u16);

impl NetlinkMessageType {
    pub(super) fn from_raw(value: u16) -> Self {
        Self(value)
    }

    pub(crate) fn as_raw(self) -> u16 {
        let Self(raw) = self;
        raw
    }
}

pub(crate) const NLMSG_ERROR: NetlinkMessageType = NetlinkMessageType(2);
pub(super) const NLMSG_DONE: NetlinkMessageType = NetlinkMessageType(3);

// NETLINK_ROUTE
pub(crate) const RTM_NEWLINK: NetlinkMessageType = NetlinkMessageType(16);
pub(crate) const RTM_DELLINK: NetlinkMessageType = NetlinkMessageType(17);
pub(crate) const RTM_GETLINK: NetlinkMessageType = NetlinkMessageType(18);
pub(crate) const RTM_SETLINK: NetlinkMessageType = NetlinkMessageType(19);
pub(crate) const RTM_NEWADDR: NetlinkMessageType = NetlinkMessageType(20);
pub(crate) const RTM_GETADDR: NetlinkMessageType = NetlinkMessageType(22);
pub(crate) const RTM_NEWROUTE: NetlinkMessageType = NetlinkMessageType(24);
pub(crate) const RTM_GETROUTE: NetlinkMessageType = NetlinkMessageType(26);
pub(crate) const RTM_NEWRULE: NetlinkMessageType = NetlinkMessageType(32);

// NETLINK_NETFILTER
pub(crate) const BATCH_BEGIN: NetlinkMessageType = NetlinkMessageType(16);
pub(crate) const BATCH_END: NetlinkMessageType = NetlinkMessageType(17);
const QUEUE: u16 = 3 << 8;
pub(crate) const QUEUE_PACKET: NetlinkMessageType = NetlinkMessageType(QUEUE);
pub(crate) const QUEUE_VERDICT: NetlinkMessageType = NetlinkMessageType(QUEUE | 1);
pub(crate) const QUEUE_CONFIG: NetlinkMessageType = NetlinkMessageType(QUEUE | 2);
const NFTABLES: u16 = 10 << 8;
pub(crate) const NEW_TABLE: NetlinkMessageType = NetlinkMessageType(NFTABLES);
pub(crate) const NEW_CHAIN: NetlinkMessageType = NetlinkMessageType(NFTABLES | 3);
pub(crate) const NEW_RULE: NetlinkMessageType = NetlinkMessageType(NFTABLES | 6);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub(crate) struct NetlinkFlags(u16);

impl NetlinkFlags {
    pub(super) fn from_raw(value: u16) -> Self {
        Self(value)
    }

    pub(crate) fn as_raw(self) -> u16 {
        let Self(raw) = self;
        raw
    }

    pub(super) fn contains(self, flags: Self) -> bool {
        self.as_raw() & flags.as_raw() == flags.as_raw()
    }
}

impl BitOr for NetlinkFlags {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.as_raw() | other.as_raw())
    }
}

pub(crate) const NO_FLAGS: NetlinkFlags = NetlinkFlags(0);
pub(crate) const REQUEST: NetlinkFlags = NetlinkFlags(1);
#[cfg(test)]
pub(super) const MULTI: NetlinkFlags = NetlinkFlags(2);
pub(crate) const ACK: NetlinkFlags = NetlinkFlags(4);
pub(super) const DUMP_INTR: NetlinkFlags = NetlinkFlags(0x10);
pub(crate) const DUMP: NetlinkFlags = NetlinkFlags(0x300);
pub(crate) const CREATE: NetlinkFlags = NetlinkFlags(0x400);
pub(crate) const APPEND: NetlinkFlags = NetlinkFlags(0x800);
