//! Fixed mappings carry only a port. Dynamic TCP and UDP requests use separate
//! tags and must pass the launcher's policy before any network access.
use crate::framed::FramedChannel;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

// The outer FramedChannel prefixes every packet with a two-byte length.
pub(super) const MAX_PAYLOAD: usize = super::DATA_FRAME - HEADER - 2;
pub(super) const MAX_DATAGRAM: usize = 65_507;
const HEADER: usize = 5;
pub(super) const CAPACITY: usize = HEADER + 6 + MAX_DATAGRAM;
pub(crate) type Channel = FramedChannel<CAPACITY>;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Packet<'a> {
    Open(u16),
    Connect(SocketAddrV4),
    Connected,
    Data(&'a [u8]),
    Credit(u8),
    End,
    Close,
    Datagram(u16, &'a [u8]),
    Udp(SocketAddrV4, &'a [u8]),
}

impl Packet<'_> {
    pub(super) fn send(&self, channel: &mut Channel, id: u32) -> io::Result<bool> {
        let port;
        let address;
        let mut endpoint = [0; 6];
        let (tag, prefix, payload): (u8, &[u8], &[u8]) = match self {
            Self::Open(number) => {
                port = number.to_be_bytes();
                (b'O', &port, &[])
            }
            Self::Connect(addr) => {
                port = addr.port().to_be_bytes();
                address = addr.ip().octets();
                (b'I', &port, &address)
            }
            Self::Connected => (b'R', &[], &[]),
            Self::Data(bytes) => (b'D', &[], bytes),
            Self::Credit(count) => (b'A', std::slice::from_ref(count), &[]),
            Self::End => (b'E', &[], &[]),
            Self::Close => (b'C', &[], &[]),
            Self::Datagram(number, bytes) => {
                port = number.to_be_bytes();
                (b'U', &port, bytes)
            }
            Self::Udp(peer, bytes) => {
                endpoint[..2].copy_from_slice(&peer.port().to_be_bytes());
                endpoint[2..].copy_from_slice(&peer.ip().octets());
                (b'V', &endpoint, bytes)
            }
        };
        let mut header = [tag; HEADER];
        header[1..].copy_from_slice(&id.to_le_bytes());
        channel.try_send([&header, prefix, payload])
    }
}

pub(super) fn decode(frame: &[u8]) -> io::Result<(u32, Packet<'_>)> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid port relay frame");
    let (&[tag, a, b, c, d], payload) = frame.split_first_chunk::<HEADER>().ok_or_else(invalid)?;
    let id = u32::from_le_bytes([a, b, c, d]);
    if id == 0 {
        return Err(invalid());
    }
    let packet = match (tag, payload) {
        (b'O', &[p, q]) => Packet::Open(u16::from_be_bytes([p, q])),
        (b'I', &[p, q, a, b, c, d]) => Packet::Connect(SocketAddrV4::new(
            Ipv4Addr::new(a, b, c, d),
            u16::from_be_bytes([p, q]),
        )),
        (b'R', []) => Packet::Connected,
        (b'D', bytes) if !bytes.is_empty() && bytes.len() <= MAX_PAYLOAD => Packet::Data(bytes),
        (b'A', [count]) => Packet::Credit(*count),
        (b'E', []) => Packet::End,
        (b'C', []) => Packet::Close,
        (b'U', &[p, q, ref bytes @ ..]) if bytes.len() <= MAX_DATAGRAM => {
            Packet::Datagram(u16::from_be_bytes([p, q]), bytes)
        }
        (b'V', &[p, q, a, b, c, d, ref bytes @ ..]) if bytes.len() <= MAX_DATAGRAM => Packet::Udp(
            SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), u16::from_be_bytes([p, q])),
            bytes,
        ),
        _ => return Err(invalid()),
    };
    Ok((id, packet))
}

#[test]
fn rejects_malformed_frames_and_distinguishes_empty_datagrams_from_eof() {
    for frame in [
        &b"O\x01\0\0\0\0"[..],
        b"R\0\0\0\0",
        b"C\x01\0\0\0x",
        b"D\x01\0\0\0",
        b"?\x01\0\0\0",
    ] {
        assert_eq!(
            decode(frame).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    assert_eq!(
        decode(b"U\x01\0\0\0\0\x35").unwrap(),
        (1, Packet::Datagram(53, &[]))
    );
    assert_eq!(decode(b"E\x01\0\0\0").unwrap(), (1, Packet::End));
}

#[test]
fn dynamic_udp_preserves_the_destination_and_empty_or_maximum_payloads() -> io::Result<()> {
    let peer = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 443);
    let mut frame = b"V\x01\0\0\0\x01\xbb\xc0\x00\x02\x07".to_vec();
    for len in 0..frame.len() {
        assert!(decode(&frame[..len]).is_err());
    }
    assert_eq!(decode(&frame)?, (1, Packet::Udp(peer, &[])));
    frame.resize(CAPACITY, 42);
    let (id, packet) = decode(&frame)?;
    assert_eq!(id, 1);
    assert_eq!(packet, Packet::Udp(peer, &vec![42; MAX_DATAGRAM]));
    // The larger channel must not increase the old forwarding limit.
    frame[0] = b'U';
    assert!(decode(&frame).is_err());
    frame[0] = b'V';
    frame.push(42);
    assert!(decode(&frame).is_err());
    Ok(())
}
