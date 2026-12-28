//! Only the payload and original destination leave the guest. On the way
//! back, inject a local IPv4 datagram so Linux does the socket lookup,
//! including connected UDP sockets and senders using several destinations.
use super::queue::{self, PacketQueue};
use super::{GATEWAY, UDP};
use crate::relay::RedirectUdp;
use rustix::net::{
    AddressFamily, SendAncillaryBuffer, SendFlags, SocketFlags, SocketType, ipproto, sendmsg_addr,
    socket_with,
};
use std::io::{self, IoSlice};
use std::net::SocketAddrV4;
use std::os::fd::{BorrowedFd, OwnedFd};

pub(super) struct Uplink {
    queue: PacketQueue,
    replies: OwnedFd,
    packet: Vec<u8>,
}

impl Uplink {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            queue: PacketQueue::new(queue::DATAGRAMS, 0)?, // NFQUEUE maximum copy range
            replies: socket_with(
                AddressFamily::INET,
                SocketType::RAW,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                Some(ipproto::RAW),
            )?,
            // One IPv4 packet plus the Netlink header and queue metadata.
            packet: vec![0; usize::from(u16::MAX) + 1024],
        })
    }
}

impl RedirectUdp for Uplink {
    fn socket(&self) -> BorrowedFd<'_> {
        self.queue.socket()
    }

    fn receive(&mut self) -> io::Result<Option<(SocketAddrV4, SocketAddrV4, &[u8])>> {
        let Some((token, packet)) = self.queue.next(&mut self.packet)? else {
            return Ok(None);
        };
        // The relay owns the only copy to be sent. Release the original skb
        // even for a malformed or truncated datagram.
        self.queue.discard(token)?;
        Ok(datagram(packet))
    }

    fn reply(
        &mut self,
        source: SocketAddrV4,
        destination: SocketAddrV4,
        data: &[u8],
    ) -> io::Result<usize> {
        // Always deliver locally to the recorded guest sender. Neither the
        // host nor the remote peer supplies an IP header.
        if *source.ip() != GATEWAY || data.len() > 65_507 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // Linux fills in IPv4 length, ID and header checksum for IPPROTO_RAW.
        // A zero UDP checksum is valid for this local IPv4 delivery.
        let mut header = [0; 28];
        header[0] = 0x45;
        header[8] = 64;
        header[9] = UDP;
        header[12..16].copy_from_slice(&destination.ip().octets());
        header[16..20].copy_from_slice(&GATEWAY.octets());
        header[20..22].copy_from_slice(&destination.port().to_be_bytes());
        header[22..24].copy_from_slice(&source.port().to_be_bytes());
        header[24..26].copy_from_slice(&(8 + data.len() as u16).to_be_bytes());
        let n = sendmsg_addr(
            &self.replies,
            &source,
            &[IoSlice::new(&header), IoSlice::new(data)],
            &mut SendAncillaryBuffer::default(),
            SendFlags::DONTWAIT,
        )?;
        n.checked_sub(header.len())
            .ok_or_else(|| io::ErrorKind::WriteZero.into())
    }
}

fn datagram(packet: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, &[u8])> {
    let (flow, udp) = queue::tuple(packet, UDP)?;
    // The Netlink attribute can carry at most 65,531 bytes. Never relay
    // partial data, including truncated IPv4 packets and fragments.
    if usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
        || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0
        || flow.source == 0
        || flow.target.port() == 0
    {
        return None;
    }
    let (header, payload) = udp.split_first_chunk::<8>()?;
    if usize::from(u16::from_be_bytes([header[4], header[5]])) != udp.len() {
        return None;
    }
    Some((
        SocketAddrV4::new(GATEWAY, flow.source),
        flow.target,
        payload,
    ))
}

#[test]
fn accepts_ip_options_but_never_forwards_a_partial_datagram() {
    let mut packet = [
        0x46, 0, 0, 33, 0, 0, 0x40, 0, 64, UDP, 0, 0, 198, 18, 0, 1, 192, 0, 2, 1, 1, 1, 1,
        0, // Four bytes of IPv4 options.
        0x12, 0x34, 1, 0xbb, 0, 9, 0, 0, b'A',
    ];
    let (source, destination, data) = datagram(&packet).unwrap();
    assert_eq!(source, SocketAddrV4::new(GATEWAY, 0x1234));
    assert_eq!(destination, "192.0.2.1:443".parse().unwrap());
    assert_eq!(data, b"A");
    for n in 0..packet.len() {
        assert!(datagram(&packet[..n]).is_none());
    }
    for (index, invalid) in [(6, 0x20), (7, 1), (9, super::TCP), (15, 2), (29, 8)] {
        let old = packet[index];
        packet[index] = invalid;
        assert!(datagram(&packet).is_none());
        packet[index] = old;
    }
}
