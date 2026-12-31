//! Requests to configure and inspect the guest. Netlink fields
//! are native-endian, nftables expressions use network byte order.
pub(crate) mod header;
mod nft;
pub(crate) mod read;
use header::{NLMSG_ERROR, NetlinkFlags, NetlinkMessageType, REQUEST};
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{
    AddressFamily, Protocol, RecvFlags, SendFlags, SocketFlags, SocketType, recvfrom, sendto,
    socket_with,
};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

pub(crate) struct Netlink {
    socket: OwnedFd,
}

impl AsFd for Netlink {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl Netlink {
    pub(crate) fn new(protocol: Option<Protocol>) -> io::Result<Self> {
        socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            protocol,
        )
        .map(|socket| Self { socket })
        .map_err(Into::into)
    }

    // There is one outstanding request on this socket at a time. In nftables
    // batches only the end requests a success acknowledgement. A failure of
    // any message aborts the entire transaction.
    pub(crate) fn send(&self, request: Message) -> io::Result<()> {
        let peer = SocketAddrNetlink::new(0, 0);
        sendto(self, request.as_bytes(), SendFlags::empty(), &peer)?;
        let mut ack = [0; 1024];
        let (n, _, sender) = recvfrom(self, &mut ack[..], RecvFlags::empty())?;
        if sender.and_then(|a| SocketAddrNetlink::try_from(a).ok()) != Some(peer)
            || n < 20
            || ack[4..6] != NLMSG_ERROR.as_raw().to_ne_bytes()
            || ack[8..12] != 1u32.to_ne_bytes()
        {
            return Err(io::Error::other(
                "Invalid network configuration acknowledgement",
            ));
        }
        let status = i32::from_ne_bytes(ack[16..20].try_into().expect("netlink status"));
        match status {
            0 => Ok(()),
            _ => Err(io::Error::from_raw_os_error(-status)),
        }
    }
}

#[derive(Default)]
pub(crate) struct Message {
    bytes: Vec<u8>,
}

impl Message {
    #[cfg(test)]
    pub(crate) fn with_header(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn push(
        &mut self,
        kind: NetlinkMessageType,
        flags: NetlinkFlags,
        header: &[u8],
        fields: impl FnOnce(&mut Self),
    ) {
        let start = self.bytes.len();
        self.bytes.extend(0u32.to_ne_bytes());
        self.bytes.extend(kind.as_raw().to_ne_bytes());
        self.bytes.extend((flags | REQUEST).as_raw().to_ne_bytes());
        self.bytes.extend(1u32.to_ne_bytes());
        self.bytes.extend(0u32.to_ne_bytes());
        self.bytes.extend(header);
        fields(self);
        let n = (self.bytes.len() - start) as u32;
        self.bytes[start..start + 4].copy_from_slice(&n.to_ne_bytes());
    }

    pub(crate) fn attr(&mut self, key: u16, data: &[u8]) {
        self.bytes.extend(((4 + data.len()) as u16).to_ne_bytes());
        self.bytes.extend(key.to_ne_bytes());
        self.bytes.extend(data);
        self.bytes.resize(self.bytes.len().next_multiple_of(4), 0);
    }

    pub(crate) fn nested(&mut self, key: u16, fields: impl FnOnce(&mut Self)) {
        let start = self.bytes.len();
        self.bytes.extend(0u16.to_ne_bytes());
        self.bytes.extend((key | 0x8000).to_ne_bytes());
        fields(self);
        let n = (self.bytes.len() - start) as u16;
        self.bytes[start..start + 2].copy_from_slice(&n.to_ne_bytes());
    }
}

#[test]
fn message_types_and_flags_keep_their_linux_header_fields() {
    use header::{ACK, APPEND, CREATE, DUMP, NEW_RULE, NO_FLAGS, RTM_GETLINK, RTM_NEWADDR};
    for (kind, flags, raw_type, raw_flags) in [
        (RTM_GETLINK, NO_FLAGS, 18u16, 1u16),
        (RTM_GETLINK, DUMP, 18, 0x301),
        (RTM_NEWADDR, CREATE | ACK, 20, 0x405),
        (NEW_RULE, CREATE | APPEND, 0xa06, 0xc01),
    ] {
        let mut message = Message::default();
        message.push(kind, flags, &[], |_| {});
        assert_eq!(message.as_bytes()[4..6], raw_type.to_ne_bytes());
        assert_eq!(message.as_bytes()[6..8], raw_flags.to_ne_bytes());
    }
}
