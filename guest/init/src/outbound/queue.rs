//! Linux holds a TCP SYN until the host approves the connection. A separate
//! queue copies complete UDP datagrams, which need no handshake.
use super::netlink::{Message, Netlink};
use crate::outbound::netlink::header::{ACK, NO_FLAGS, QUEUE_CONFIG, QUEUE_PACKET, QUEUE_VERDICT};
use crate::relay::handshake::{Flow, NfQueuePacketId, Redirect};
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{RecvFlags, SendFlags, netlink, recv, sendto};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsFd, BorrowedFd};

pub(super) const SYN: u16 = 0;
pub(super) const DATAGRAMS: u16 = 1;
pub(super) const DENIED: u32 = 0x4b414b55;

pub(super) struct PacketQueue {
    net: Netlink,
    header: [u8; 4],
}

impl PacketQueue {
    pub(super) fn new(number: u16, copy_range: u32) -> io::Result<Self> {
        let net = Netlink::new(Some(netlink::NETFILTER))?;
        let [hi, lo] = number.to_be_bytes();
        let header = [0, 0, hi, lo];
        let mut request = Message::default();
        request.push(QUEUE_CONFIG, ACK, &header, |cfg| {
            cfg.attr(1, &[1, 0, 0, 2]); // NFQNL_CFG_CMD_BIND IPv4
            let [a, b, c, d] = copy_range.to_be_bytes();
            cfg.attr(2, &[a, b, c, d, 2]); // NFQNL_COPY_PACKET
            cfg.attr(3, &128u32.to_be_bytes());
        });
        net.send(request)?;
        Ok(Self { net, header })
    }

    pub(super) fn socket(&self) -> BorrowedFd<'_> {
        self.net.as_fd()
    }

    pub(super) fn next<'a>(
        &self,
        bytes: &'a mut [u8],
    ) -> io::Result<Option<(NfQueuePacketId, &'a [u8])>> {
        let n = match recv(&self.net, &mut *bytes, RecvFlags::DONTWAIT) {
            Ok((n, _)) => n,
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(parse(&bytes[..n]))
    }

    pub(super) fn discard(&self, token: NfQueuePacketId) -> io::Result<()> {
        self.verdict(token, 0) // NF_DROP
    }

    fn verdict(&self, token: NfQueuePacketId, action: u32) -> io::Result<()> {
        let mut request = Message::default();
        request.push(QUEUE_VERDICT, NO_FLAGS, &self.header, |attrs| {
            let mut verdict = [0; 8];
            verdict[..4].copy_from_slice(&action.to_be_bytes());
            verdict[4..].copy_from_slice(&token.as_raw().to_be_bytes());
            attrs.attr(2, &verdict);
            if action == 4 {
                attrs.attr(3, &DENIED.to_be_bytes());
            }
        });
        sendto(
            &self.net,
            request.as_bytes(),
            SendFlags::DONTWAIT,
            &SocketAddrNetlink::new(0, 0),
        )?;
        Ok(())
    }
}

pub(super) struct Queue {
    packets: PacketQueue,
    listener: TcpListener,
}

impl Queue {
    pub(super) fn new(listener: TcpListener) -> io::Result<Self> {
        Ok(Self {
            packets: PacketQueue::new(SYN, 64)?,
            listener,
        })
    }
}

impl Redirect for Queue {
    fn listener(&self) -> &TcpListener {
        &self.listener
    }
    fn queue(&self) -> BorrowedFd<'_> {
        self.packets.socket()
    }
    fn next(&self) -> io::Result<Option<(NfQueuePacketId, Flow)>> {
        let mut bytes = [0; 1024];
        let Some((token, packet)) = self.packets.next(&mut bytes)? else {
            return Ok(None);
        };
        match tuple(packet, super::TCP) {
            Some((flow, _)) => Ok(Some((token, flow))),
            None => {
                self.discard(token)?;
                Ok(None)
            }
        }
    }
    fn accept(&self, token: NfQueuePacketId) -> io::Result<()> {
        self.packets.verdict(token, 1) // NF_ACCEPT
    }
    fn deny(&self, token: NfQueuePacketId) -> io::Result<()> {
        // NF_REPEAT re-enters our filter chain. Its first rule sees DENIED
        // and has Linux send a TCP reset instead of opening a local connection.
        self.packets.verdict(token, 4)
    }
    fn discard(&self, token: NfQueuePacketId) -> io::Result<()> {
        self.packets.discard(token)
    }
    fn original(&self, socket: &TcpStream) -> Option<Flow> {
        let addr = socket.peer_addr().ok()?;
        if addr.ip() != super::GATEWAY {
            return None;
        }
        let target = rustix::net::sockopt::ip_original_dst(socket).ok()?;
        Some(Flow {
            source: addr.port(),
            target,
        })
    }
}

fn parse(bytes: &[u8]) -> Option<(NfQueuePacketId, &[u8])> {
    let (header, mut tail) = bytes.split_first_chunk::<20>()?;
    if header[4..6] != QUEUE_PACKET.as_raw().to_ne_bytes() {
        return None;
    }
    let mut token = None;
    let mut data = None;
    while let Some((&[a, b, c, d], fields)) = tail.split_first_chunk::<4>() {
        let len = usize::from(u16::from_ne_bytes([a, b]));
        let payload = fields.get(..len.checked_sub(4)?)?;
        match u16::from_ne_bytes([c, d]) {
            1 => {
                token = Some(NfQueuePacketId::from_raw(u32::from_be_bytes(
                    *payload.first_chunk()?,
                )))
            }
            10 => data = Some(payload),
            _ => {}
        }
        // NFQA_PAYLOAD ends at the last packet byte. Linux doesn't append
        // alignment padding when no further Netlink attribute follows.
        if len == tail.len() {
            break;
        }
        tail = tail.get(len.next_multiple_of(4)..)?;
    }
    Some((token?, data?))
}

pub(super) fn tuple(packet: &[u8], protocol: u8) -> Option<(Flow, &[u8])> {
    let ip = packet.first_chunk::<20>()?;
    let ihl = 4 * usize::from(ip[0] & 15);
    if ihl < 20 || ip[0] >> 4 != 4 || ip[9] != protocol || ip[12..16] != super::GATEWAY.octets() {
        return None;
    }
    let transport = packet.get(ihl..)?;
    let &[a, b, c, d] = transport.first_chunk()?;
    let target = SocketAddrV4::new(
        Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]),
        u16::from_be_bytes([c, d]),
    );
    let flow = Flow {
        target,
        source: u16::from_be_bytes([a, b]),
    };
    Some((flow, transport))
}

#[test]
fn final_payload_does_not_need_netlink_padding() {
    let mut message = Message::default();
    message.push(QUEUE_PACKET, NO_FLAGS, &[0, 0, 0, 1], |attrs| {
        attrs.attr(1, &42u32.to_be_bytes());
        attrs.attr(10, b"abc");
    });
    let bytes = message.as_bytes();
    assert_eq!(
        parse(bytes),
        Some((NfQueuePacketId::from_raw(42), &b"abc"[..]))
    );
    let unpadded = &bytes[..bytes.len() - 1]; // Last attribute ends exactly at the last byte.
    assert_eq!(
        parse(unpadded),
        Some((NfQueuePacketId::from_raw(42), &b"abc"[..]))
    );
    assert!(parse(&unpadded[..unpadded.len() - 1]).is_none());
}
