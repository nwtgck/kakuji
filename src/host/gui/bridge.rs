use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};

use crate::host::channel::FramedChannel;

pub(crate) const MAX_PAYLOAD: usize = 8192;
const HEADER: usize = 5;
pub(crate) const PACKET_CAPACITY: usize = HEADER + MAX_PAYLOAD;

// The launcher and its worker are the same executable. This protocol may
// change incompatibly between Kakuji versions.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Packet<'a> {
    Open(u32),
    Bytes(u32, &'a [u8]),
    End(u32),
    Close(u32),
}

pub(crate) struct GuiChannel(FramedChannel<PACKET_CAPACITY>);

impl GuiChannel {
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
        let (tag, id, data): (u8, u32, &[u8]) = match packet {
            Packet::Open(id) => (b'O', id, &[]),
            Packet::Bytes(id, data) => (b'B', id, data),
            Packet::End(id) => (b'E', id, &[]),
            Packet::Close(id) => (b'C', id, &[]),
        };
        if id == 0 || data.len() > MAX_PAYLOAD || (tag == b'B' && data.is_empty()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut header = [tag; HEADER];
        header[1..].copy_from_slice(&id.to_le_bytes());
        self.0.try_send([&header, data, &[]])
    }

    pub(crate) fn try_receive<'a>(
        &mut self,
        buffer: &'a mut [u8; PACKET_CAPACITY],
    ) -> io::Result<Option<Packet<'a>>> {
        let Some(received) = self.0.try_receive(buffer)? else {
            return Ok(None);
        };
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid GUI channel packet");
        let (&tag, remaining) = received.split_first().ok_or_else(invalid)?;
        let (id, data) = remaining.split_first_chunk::<4>().ok_or_else(invalid)?;
        let id = u32::from_le_bytes(*id);
        if id == 0 {
            return Err(invalid());
        }
        let packet = match tag {
            b'O' if data.is_empty() => Packet::Open(id),
            b'B' if !data.is_empty() => Packet::Bytes(id, data),
            b'E' if data.is_empty() => Packet::End(id),
            b'C' if data.is_empty() => Packet::Close(id),
            _ => return Err(invalid()),
        };
        Ok(Some(packet))
    }
}

impl From<File> for GuiChannel {
    fn from(file: File) -> Self {
        Self(file.into())
    }
}

impl AsFd for GuiChannel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}
