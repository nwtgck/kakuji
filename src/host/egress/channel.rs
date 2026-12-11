use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, BorrowedFd};

use crate::host::channel::FramedChannel;
use crate::network::{Destination, MAX_DATAGRAM, TcpKeepalive};

pub(crate) const MAX_PAYLOAD: usize = 16 * 1024;
pub(crate) const MAX_STREAMS: usize = 64;
pub(crate) const INCOMING_ID: u32 = 1 << 31;
const HEADER: usize = 5;
pub(crate) const PACKET_CAPACITY: usize = HEADER + 2 + MAX_DATAGRAM;

// Private launcher-worker protocol. Both endpoints run the same executable.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Packet<'a> {
    Open(u32, Destination<'a>),
    Forward(u32, u16),
    Incoming(u32, u16),
    Datagram(u32, u16, &'a [u8]),
    Keepalive(u32, TcpKeepalive),
    Status(u32, i32),
    Data(u32, &'a [u8]),
    Credit(u32),
    End(u32),
    Close(u32),
}

impl Packet<'_> {
    pub(crate) fn id(&self) -> u32 {
        match *self {
            Self::Open(id, _)
            | Self::Forward(id, _)
            | Self::Incoming(id, _)
            | Self::Datagram(id, _, _)
            | Self::Keepalive(id, _)
            | Self::Status(id, _)
            | Self::Data(id, _)
            | Self::Credit(id)
            | Self::End(id)
            | Self::Close(id) => id,
        }
    }
}

pub(crate) struct Channel(FramedChannel<PACKET_CAPACITY>);

impl Channel {
    pub(super) fn pair() -> io::Result<(Self, Self)> {
        let (launcher, worker) = FramedChannel::pair()?;
        Ok((Self(launcher), Self(worker)))
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.0.has_pending()
    }

    pub(crate) fn flush_pending(&mut self) -> io::Result<bool> {
        self.0.flush_pending()
    }

    pub(crate) fn try_send(&mut self, packet: Packet<'_>) -> io::Result<bool> {
        let mut header = [0; HEADER];
        header[1..].copy_from_slice(&packet.id().to_le_bytes());
        let mut extra = [0; 6];
        let (tag, first, second): (u8, &[u8], &[u8]) = match packet {
            Packet::Open(_, Destination::Ip(peer)) => {
                extra[..2].copy_from_slice(&peer.port().to_be_bytes());
                extra[2..].copy_from_slice(&peer.ip().octets());
                (b'I', &extra, &[])
            }
            Packet::Open(_, Destination::Name(name, port)) => {
                extra[..2].copy_from_slice(&port.to_be_bytes());
                (b'N', &extra[..2], name.as_bytes())
            }
            Packet::Forward(_, port) | Packet::Incoming(_, port) => {
                extra[..2].copy_from_slice(&port.to_be_bytes());
                let tag = if matches!(packet, Packet::Forward(..)) {
                    b'F'
                } else {
                    b'R'
                };
                (tag, &extra[..2], &[])
            }
            Packet::Datagram(_, port, data) => {
                extra[..2].copy_from_slice(&port.to_be_bytes());
                (b'U', &extra[..2], data)
            }
            Packet::Keepalive(_, keepalive) => {
                extra[0] = u8::from(keepalive.enabled);
                extra[1..3].copy_from_slice(&keepalive.idle.to_le_bytes());
                extra[3..5].copy_from_slice(&keepalive.interval.to_le_bytes());
                extra[5] = keepalive.probes;
                (b'K', &extra, &[])
            }
            Packet::Status(_, error) => {
                extra[..4].copy_from_slice(&error.to_le_bytes());
                (b'S', &extra[..4], &[])
            }
            Packet::Data(_, data) => (b'D', data, &[]),
            Packet::Credit(_) => (b'A', &[], &[]),
            Packet::End(_) => (b'E', &[], &[]),
            Packet::Close(_) => (b'C', &[], &[]),
        };
        header[0] = tag;
        self.0.try_send([&header, first, second])
    }

    pub(crate) fn try_receive<'a>(
        &mut self,
        buffer: &'a mut [u8; PACKET_CAPACITY],
    ) -> io::Result<Option<Packet<'a>>> {
        let Some(frame) = self.0.try_receive(buffer)? else {
            return Ok(None);
        };
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidData, "Invalid network broker packet");
        let (&[tag, i0, i1, i2, i3], payload) =
            frame.split_first_chunk::<HEADER>().ok_or_else(invalid)?;
        let id = u32::from_le_bytes([i0, i1, i2, i3]);
        if id == 0 {
            return Err(invalid());
        }
        let packet = match (tag, payload) {
            (b'I', &[p0, p1, a, b, c, d]) => Packet::Open(
                id,
                Destination::Ip(SocketAddrV4::new(
                    Ipv4Addr::new(a, b, c, d),
                    u16::from_be_bytes([p0, p1]),
                )),
            ),
            (b'N', &[p0, p1, ref name @ ..]) => Packet::Open(
                id,
                Destination::Name(
                    std::str::from_utf8(name).map_err(|_| invalid())?,
                    u16::from_be_bytes([p0, p1]),
                ),
            ),
            (b'F', &[p0, p1]) => Packet::Forward(id, u16::from_be_bytes([p0, p1])),
            (b'R', &[p0, p1]) => Packet::Incoming(id, u16::from_be_bytes([p0, p1])),
            (b'U', &[p0, p1, ref data @ ..]) => {
                Packet::Datagram(id, u16::from_be_bytes([p0, p1]), data)
            }
            (b'K', &[enabled, i0, i1, t0, t1, probes]) => Packet::Keepalive(
                id,
                TcpKeepalive {
                    enabled: enabled != 0,
                    idle: u16::from_le_bytes([i0, i1]),
                    interval: u16::from_le_bytes([t0, t1]),
                    probes,
                },
            ),
            (b'S', &[b0, b1, b2, b3]) => Packet::Status(id, i32::from_le_bytes([b0, b1, b2, b3])),
            (b'D', data) if !data.is_empty() && data.len() <= MAX_PAYLOAD => Packet::Data(id, data),
            (b'A', []) => Packet::Credit(id),
            (b'E', []) => Packet::End(id),
            (b'C', []) => Packet::Close(id),
            _ => return Err(invalid()),
        };
        Ok(Some(packet))
    }
}

impl From<File> for Channel {
    fn from(file: File) -> Self {
        Self(file.into())
    }
}

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}
