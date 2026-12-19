//! Private frames between one launcher and one socket helper in guest Linux.
//! The helper's IDs are scoped to its pipes. Only the launcher allocates
//! stream numbers visible to a control client.
use std::io;

pub(crate) const HELPER: &str = "control-socket";

const MAX_DATA: usize = 65535;
const MAX_FRAME: usize = 1 + 1 + u8::MAX as usize + MAX_DATA;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Packet {
    Ready(String),
    Accepted(u32, String),
    Data(u32, Vec<u8>),
    Eof(u32),
    Closed(u32, i32),
    Datagram(String, Vec<u8>),
    Shutdown(u32, u8),
    Close(u32),
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn checked_address(address: &str) -> io::Result<u8> {
    if address.as_bytes().contains(&0) {
        return Err(invalid());
    }
    u8::try_from(address.len()).map_err(|_| invalid())
}

fn address(bytes: &[u8]) -> io::Result<String> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    checked_address(text)?;
    Ok(text.to_owned())
}

fn payload(bytes: &[u8]) -> io::Result<&[u8]> {
    if bytes.len() > MAX_DATA {
        return Err(invalid());
    }
    Ok(bytes)
}

impl Packet {
    pub(crate) fn encode(&self) -> io::Result<Vec<u8>> {
        let data = match self {
            Self::Data(_, data) | Self::Datagram(_, data) => payload(data)?,
            _ => &[],
        };
        let mut frame = Vec::with_capacity(9 + data.len());
        frame.extend_from_slice(&[0; 4]);
        match self {
            Self::Ready(local) => {
                checked_address(local)?;
                frame.push(1);
                frame.extend_from_slice(local.as_bytes());
            }
            Self::Accepted(id, peer) if *id != 0 => {
                checked_address(peer)?;
                frame.push(2);
                frame.extend_from_slice(&id.to_le_bytes());
                frame.extend_from_slice(peer.as_bytes());
            }
            Self::Data(id, _) => {
                frame.push(3);
                frame.extend_from_slice(&id.to_le_bytes());
                frame.extend_from_slice(data);
            }
            Self::Eof(id) => {
                frame.push(4);
                frame.extend_from_slice(&id.to_le_bytes());
            }
            Self::Closed(id, errno) if (0..=4095).contains(errno) => {
                frame.push(5);
                frame.extend_from_slice(&id.to_le_bytes());
                frame.extend_from_slice(&errno.to_le_bytes());
            }
            Self::Datagram(peer, _) => {
                frame.push(6);
                frame.push(checked_address(peer)?);
                frame.extend_from_slice(peer.as_bytes());
                frame.extend_from_slice(data);
            }
            Self::Shutdown(id, how) if *how <= 2 => {
                frame.push(7);
                frame.extend_from_slice(&id.to_le_bytes());
                frame.push(*how);
            }
            Self::Close(id) => {
                frame.push(8);
                frame.extend_from_slice(&id.to_le_bytes());
            }
            Self::Accepted(..) | Self::Closed(..) | Self::Shutdown(..) => return Err(invalid()),
        }
        let length = (frame.len() - 4) as u32;
        frame[..4].copy_from_slice(&length.to_le_bytes());
        Ok(frame)
    }

    pub(crate) fn take(bytes: &mut Vec<u8>) -> io::Result<Option<Self>> {
        let Some(prefix) = bytes.first_chunk() else {
            return Ok(None);
        };
        let length = u32::from_le_bytes(*prefix) as usize;
        if !(1..=MAX_FRAME).contains(&length) {
            return Err(invalid());
        }
        let Some(frame) = bytes.get(4..4 + length) else {
            return Ok(None);
        };
        let packet = match frame {
            [1, local @ ..] => Self::Ready(address(local)?),
            [6, n, rest @ ..] => {
                let (peer, data) = rest.split_at_checked(*n as usize).ok_or_else(invalid)?;
                Self::Datagram(address(peer)?, payload(data)?.to_vec())
            }
            [tag, rest @ ..] => {
                let (id, body) = rest.split_first_chunk().ok_or_else(invalid)?;
                let id = u32::from_le_bytes(*id);
                match (tag, body) {
                    (2, peer) if id != 0 => Self::Accepted(id, address(peer)?),
                    (3, data) => Self::Data(id, payload(data)?.to_vec()),
                    (4, []) => Self::Eof(id),
                    (5, data) => {
                        let errno = i32::from_le_bytes(data.try_into().map_err(|_| invalid())?);
                        if !(0..=4095).contains(&errno) {
                            return Err(invalid());
                        }
                        Self::Closed(id, errno)
                    }
                    (7, [how @ 0..=2]) => Self::Shutdown(id, *how),
                    (8, []) => Self::Close(id),
                    _ => return Err(invalid()),
                }
            }
            [] => return Err(invalid()),
        };
        bytes.drain(..4 + length);
        Ok(Some(packet))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_frames_keep_their_boundaries() -> io::Result<()> {
        let packets = [
            Packet::Ready("127.0.0.1:80".into()),
            Packet::Accepted(1, "/tmp/test".into()),
            Packet::Data(1, vec![0, 1, 255]),
            Packet::Eof(1),
            Packet::Closed(1, 0),
            Packet::Datagram("/tmp/peer".into(), vec![]),
            Packet::Shutdown(42, 1),
            Packet::Close(0),
        ];
        let mut input = Vec::new();
        for packet in &packets {
            let encoded = packet.encode()?;
            for byte in &encoded[..encoded.len() - 1] {
                input.push(*byte);
                assert_eq!(Packet::take(&mut input)?, None);
            }
            input.push(encoded[encoded.len() - 1]);
            assert_eq!(Packet::take(&mut input)?.as_ref(), Some(packet));
        }
        let big = Packet::Datagram("a".repeat(255), vec![42; MAX_DATA]);
        input.extend(big.encode()?);
        input.extend(Packet::Close(0).encode()?);
        assert_eq!(Packet::take(&mut input)?, Some(big));
        assert_eq!(Packet::take(&mut input)?, Some(Packet::Close(0)));
        assert!(input.is_empty());
        Ok(())
    }

    #[test]
    fn malformed_frames_are_rejected_before_use() {
        for mut frame in [
            vec![0, 0, 0, 0],
            vec![255; 4],
            vec![1, 0, 0, 0, 3],
            vec![2, 0, 0, 0, 6, 1],
            vec![6, 0, 0, 0, 7, 0, 0, 0, 0, 3],
            vec![2, 0, 0, 0, 1, 255],
        ] {
            assert!(Packet::take(&mut frame).is_err());
        }
        assert!(Packet::Accepted(0, String::new()).encode().is_err());
        assert!(
            Packet::Datagram(String::new(), vec![0; MAX_DATA + 1])
                .encode()
                .is_err()
        );
    }
}
