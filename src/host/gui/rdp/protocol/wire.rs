use super::{Event, GLOBAL, MAX_MCS_DATA, MAX_PAYLOAD, SERVER, SHARE};
use std::io;

// Share Control Header pduType includes the protocol version (0x10).
#[repr(transparent)]
#[derive(PartialEq, Eq)]
pub(super) struct ShareType(pub(super) u16);

impl ShareType {
    pub(super) const DEMAND_ACTIVE: Self = Self(0x11);
    pub(super) const CONFIRM_ACTIVE: Self = Self(0x13);
    pub(super) const DATA: Self = Self(0x17);
}

pub(super) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid RDP packet")
}

pub(super) fn check(ok: bool) -> io::Result<()> {
    if ok { Ok(()) } else { Err(invalid()) }
}

pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl<'a> Reader<'a> {
    pub(super) fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let (bytes, tail) = self.0.split_at_checked(len).ok_or_else(invalid)?;
        self.0 = tail;
        Ok(bytes)
    }

    fn fixed<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| invalid())
    }

    pub(super) fn byte(&mut self) -> io::Result<u8> {
        Ok(self.fixed::<1>()?[0])
    }

    pub(super) fn be16(&mut self) -> io::Result<u16> {
        Ok(u16::from_be_bytes(self.fixed()?))
    }

    pub(super) fn le16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.fixed()?))
    }

    pub(super) fn le32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.fixed()?))
    }

    pub(super) fn finish(self) -> io::Result<()> {
        check(self.0.is_empty())
    }

    pub(super) fn per_block(&mut self) -> io::Result<&'a [u8]> {
        let head = self.byte()?;
        let len = match head {
            0..=127 => head as usize,
            128..=191 => usize::from(u16::from_be_bytes([head & 63, self.byte()?])),
            _ => return Err(invalid()),
        };
        self.take(len)
    }
}

pub(super) fn fast_input(bytes: &[u8]) -> io::Result<Option<(usize, Event<'_>)>> {
    // TS_FP_INPUT_PDU. TLS supplies transport protection; standard RDP
    // encryption flags or a second action type change the header format.
    let flags = bytes[0];
    const ACTION: u8 = 0x03;
    const SECURITY_FLAGS: u8 = 0xc0;
    check(flags & (ACTION | SECURITY_FLAGS) == 0)?;
    let Some(&length) = bytes.get(1) else {
        return Ok(None);
    };
    let (size, mut offset) = if length & 0x80 == 0 {
        (usize::from(length), 2)
    } else {
        let Some(&lo) = bytes.get(2) else {
            return Ok(None);
        };
        (usize::from(u16::from_be_bytes([length & 127, lo])), 3)
    };
    check(size > offset)?;
    let Some(packet) = bytes.get(..size) else {
        return Ok(None);
    };
    let mut count = flags >> 2;
    if count == 0 {
        count = packet[offset];
        offset += 1;
    }
    let events = &packet[offset..];
    check(count != 0 && events.len() >= usize::from(count))?;
    Ok(Some((
        size,
        Event::Input {
            fast: true,
            count: count.into(),
            events,
        },
    )))
}

fn prefix(out: &mut Vec<u8>, size: usize) -> io::Result<()> {
    let len = u16::try_from(size + 7).map_err(|_| invalid())?;
    out.extend([3, 0]);
    out.extend(len.to_be_bytes());
    out.extend([2, 0xf0, 0x80]);
    Ok(())
}

pub(super) fn tpkt(out: &mut Vec<u8>, body: &[u8]) -> io::Result<()> {
    prefix(out, body.len())?;
    out.extend(body);
    Ok(())
}

pub(super) fn per_length(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else {
        out.extend((0x8000 | len as u16).to_be_bytes());
    }
}

// Append headers directly to the output queue. Bitmap data only passes
// through once, without per-layer allocations or front insertions.
fn indication(out: &mut Vec<u8>, len: usize) -> io::Result<()> {
    let length_bytes = if len < 128 { 1 } else { 2 };
    let size = 6 + length_bytes + len;
    check(size <= MAX_MCS_DATA)?;
    prefix(out, size)?;
    out.push(0x68); // MCS SendDataIndication
    out.extend(SERVER.per_offset().to_be_bytes());
    out.extend(GLOBAL.to_be_bytes());
    out.push(0x70); // high priority, begin and end of message
    per_length(out, len);
    Ok(())
}

pub(super) fn license(out: &mut Vec<u8>) -> io::Result<()> {
    indication(out, 20)?;
    out.extend(0x80u32.to_le_bytes()); // SEC_LICENSE_PKT
    out.extend([0xff, 3, 16, 0]); // ERROR_ALERT
    out.extend(7u32.to_le_bytes()); // STATUS_VALID_CLIENT
    out.extend(2u32.to_le_bytes()); // ST_NO_TRANSITION
    out.extend([4, 0, 0, 0]); // empty error blob
    Ok(())
}

pub(super) fn share_header(out: &mut Vec<u8>, kind: ShareType, size: usize) -> io::Result<()> {
    indication(out, size)?;
    out.extend((size as u16).to_le_bytes());
    out.extend(kind.0.to_le_bytes());
    out.extend(SERVER.0.to_le_bytes());
    out.extend(SHARE.to_le_bytes());
    Ok(())
}

pub(super) fn send_data(kind: u8, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    check(payload.len() <= MAX_PAYLOAD)?;
    let size = 18 + payload.len();
    share_header(out, ShareType::DATA, size)?;
    out.extend([0, 2]); // padding, STREAM_MED
    out.extend((size as u16).to_le_bytes());
    out.extend([kind, 0, 0, 0]);
    out.extend(payload);
    Ok(())
}
