//! Only the fixed-size requests needed to configure the guest. Netlink fields
//! are native-endian, nftables expressions use network byte order.
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{
    AddressFamily, Protocol, RecvFlags, SendFlags, SocketFlags, SocketType, recv, sendto,
    socket_with,
};
use std::io;
use std::os::fd::OwnedFd;

const REQUEST: u16 = 1;
const ACK: u16 = 4;
pub(super) const CREATE: u16 = 0x400;

pub(super) struct Netlink(pub(super) OwnedFd);

impl Netlink {
    pub(super) fn new(protocol: Option<Protocol>) -> io::Result<Self> {
        socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            protocol,
        )
        .map(Self)
        .map_err(Into::into)
    }

    // There is one outstanding request on this socket at a time. In nftables
    // batches only the end requests a success acknowledgement. A failure of
    // any message aborts the entire transaction.
    pub(super) fn send(&self, request: Message) -> io::Result<()> {
        let Message(bytes) = request;
        let peer = SocketAddrNetlink::new(0, 0);
        sendto(&self.0, &bytes, SendFlags::empty(), &peer)?;
        let mut ack = [0; 1024];
        let (n, _) = recv(&self.0, &mut ack[..], RecvFlags::empty())?;
        const NLMSG_ERROR: u16 = 2;
        if n < 20 || ack[4..6] != NLMSG_ERROR.to_ne_bytes() || ack[8..12] != 1u32.to_ne_bytes() {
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
pub(super) struct Message(pub(super) Vec<u8>);

impl Message {
    pub(super) fn push(
        &mut self,
        kind: u16,
        flags: u16,
        ack: bool,
        header: &[u8],
        fields: impl FnOnce(&mut Self),
    ) {
        let start = self.0.len();
        self.0.extend(0u32.to_ne_bytes());
        self.0.extend(kind.to_ne_bytes());
        let flags = flags | REQUEST | if ack { ACK } else { 0 };
        self.0.extend(flags.to_ne_bytes());
        self.0.extend(1u32.to_ne_bytes());
        self.0.extend(0u32.to_ne_bytes());
        self.0.extend(header);
        fields(self);
        let n = (self.0.len() - start) as u32;
        self.0[start..start + 4].copy_from_slice(&n.to_ne_bytes());
    }

    pub(super) fn attr(&mut self, key: u16, data: &[u8]) {
        self.0.extend(((4 + data.len()) as u16).to_ne_bytes());
        self.0.extend(key.to_ne_bytes());
        self.0.extend(data);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
    }

    pub(super) fn nested(&mut self, key: u16, fields: impl FnOnce(&mut Self)) {
        let start = self.0.len();
        self.0.extend(0u16.to_ne_bytes());
        self.0.extend((key | 0x8000).to_ne_bytes());
        fields(self);
        let n = (self.0.len() - start) as u16;
        self.0[start..start + 2].copy_from_slice(&n.to_ne_bytes());
    }
}
