//! NFQUEUE retains the actual guest SYN in Linux. Only its tuple crosses
//! the virtual serial port. Linux, including netfilter, owns TCP state.
use super::netlink::{Message, Netlink};
use crate::relay::handshake::{Flow, Redirect};
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{RecvFlags, SendFlags, netlink, recv, sendto};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsFd, BorrowedFd};

const QUEUE: u16 = 3 << 8;
const VERDICT: u16 = QUEUE | 1;
const CONFIG: u16 = QUEUE | 2;
const HEADER: [u8; 4] = [0, 0, 0, 0];
pub(super) const DENIED: u32 = 0x4b414b55;

pub(super) struct Queue {
    net: Netlink,
    listener: TcpListener,
}

impl Queue {
    pub(super) fn new(listener: TcpListener) -> io::Result<Self> {
        let net = Netlink::new(Some(netlink::NETFILTER))?;
        let mut request = Message::default();
        request.push(CONFIG, 0, true, &HEADER, |cfg| {
            cfg.attr(1, &[1, 0, 0, 2]); // NFQNL_CFG_CMD_BIND IPv4
            cfg.attr(2, &[0, 0, 0, 64, 2]); // first 64 bytes, NFQNL_COPY_PACKET
            cfg.attr(3, &128u32.to_be_bytes());
        });
        net.send(request)?;
        Ok(Self { net, listener })
    }

    fn verdict(&self, token: u32, action: u32) -> io::Result<()> {
        let mut request = Message::default();
        request.push(VERDICT, 0, false, &HEADER, |attrs| {
            let mut verdict = [0; 8];
            verdict[..4].copy_from_slice(&action.to_be_bytes());
            verdict[4..].copy_from_slice(&token.to_be_bytes());
            attrs.attr(2, &verdict);
            if action == 4 {
                attrs.attr(3, &DENIED.to_be_bytes());
            }
        });
        sendto(
            &self.net.0,
            &request.0,
            SendFlags::empty(),
            &SocketAddrNetlink::new(0, 0),
        )?;
        Ok(())
    }
}

impl Redirect for Queue {
    fn listener(&self) -> &TcpListener {
        &self.listener
    }
    fn queue(&self) -> BorrowedFd<'_> {
        self.net.0.as_fd()
    }
    fn next(&self) -> io::Result<Option<(u32, Flow)>> {
        let mut bytes = [0; 1024];
        let n = match recv(&self.net.0, &mut bytes[..], RecvFlags::DONTWAIT) {
            Ok((n, _)) => n,
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let Some((token, packet)) = parse(&bytes[..n]) else {
            return Ok(None);
        };
        match tuple(packet) {
            Some(flow) => Ok(Some((token, flow))),
            None => {
                self.discard(token)?;
                Ok(None)
            }
        }
    }
    fn accept(&self, token: u32) -> io::Result<()> {
        self.verdict(token, 1) // NF_ACCEPT
    }
    fn deny(&self, token: u32) -> io::Result<()> {
        // NF_REPEAT re-enters our filter chain. Its first rule sees DENIED
        // and has Linux send a TCP reset instead of opening a local connection.
        self.verdict(token, 4)
    }
    fn discard(&self, token: u32) -> io::Result<()> {
        self.verdict(token, 0) // NF_DROP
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

fn parse(bytes: &[u8]) -> Option<(u32, &[u8])> {
    let (header, mut tail) = bytes.split_first_chunk::<20>()?;
    if header[4..6] != QUEUE.to_ne_bytes() {
        return None;
    }
    let mut token = None;
    let mut data = None;
    while let Some((&[a, b, c, d], fields)) = tail.split_first_chunk::<4>() {
        let len = usize::from(u16::from_ne_bytes([a, b]));
        let payload = fields.get(..len.checked_sub(4)?)?;
        match u16::from_ne_bytes([c, d]) {
            1 => token = Some(u32::from_be_bytes(*payload.first_chunk()?)),
            10 => data = Some(payload),
            _ => {}
        }
        tail = tail.get(len.next_multiple_of(4)..)?;
    }
    Some((token?, data?))
}

fn tuple(packet: &[u8]) -> Option<Flow> {
    let ip = packet.first_chunk::<20>()?;
    let ihl = 4 * usize::from(ip[0] & 15);
    if ihl < 20 || ip[0] >> 4 != 4 || ip[9] != 6 || ip[12..16] != super::GATEWAY.octets() {
        return None;
    }
    let &[a, b, c, d] = packet.get(ihl..)?.first_chunk()?;
    let target = SocketAddrV4::new(
        Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]),
        u16::from_be_bytes([c, d]),
    );
    Some(Flow {
        target,
        source: u16::from_be_bytes([a, b]),
    })
}
