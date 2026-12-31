//! Translate one display record to one binary WebSocket message.
//! The guest and the viewer own the record contents. Neither gets to
//! supply the other transport's framing or control messages.

use std::io;
use std::net::TcpStream;

// The record length excludes its little-endian prefix.
const MAX_RECORD: usize = 256 * 1024 * 1024;

/// Bytes for the browser socket, distinct from decoded display commands
/// and audio acknowledgements. Reuse the HTTP upgrade response's buffer.
#[cfg_attr(test, derive(Default))]
pub(super) struct BrowserOutput {
    bytes: Vec<u8>,
}

impl BrowserOutput {
    pub(super) fn from_upgrade(response: Vec<u8>) -> Self {
        Self { bytes: response }
    }

    pub(super) fn len(&self) -> usize {
        self.bytes.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub(super) fn write_pending(
        &mut self,
        stream: &mut TcpStream,
        written: &mut usize,
    ) -> io::Result<()> {
        super::write_pending(stream, &mut self.bytes, written)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ProtocolError {
    Invalid,
    Text,
    InvalidUtf8,
    TooLarge,
    OutOfMemory,
}

impl ProtocolError {
    pub(super) fn close_code(self) -> u16 {
        match self {
            Self::Invalid => 1002,
            Self::Text => 1003,
            Self::InvalidUtf8 => 1007,
            Self::TooLarge => 1009,
            Self::OutOfMemory => 1011,
        }
    }
}

pub(super) fn close(out: &mut BrowserOutput, code: u16) {
    append_frame(out, 0x88, &code.to_be_bytes());
}

// Both the display fragments and complete PCM packets fit a 16-bit length.
pub(super) fn binary(out: &mut BrowserOutput, bytes: &[u8]) {
    append_frame(out, 0x82, bytes);
}

fn append_frame(out: &mut BrowserOutput, opcode: u8, bytes: &[u8]) {
    debug_assert!(bytes.len() <= u16::MAX as usize);
    out.bytes.push(opcode);
    if bytes.len() < 126 {
        out.bytes.push(bytes.len() as u8);
    } else {
        out.bytes.push(126);
        out.bytes
            .extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    }
    out.bytes.extend_from_slice(bytes);
}

#[derive(Default)]
pub(super) struct RecordEncoder {
    prefix: [u8; 4],
    filled: usize,
    remaining: usize,
}

impl RecordEncoder {
    pub(super) fn complete(&self) -> bool {
        self.filled == 0 && self.remaining == 0
    }

    // Fragment at guest packet boundaries. This bounds buffering even for
    // large surfaces, and lets control frames pass between fragments.
    pub(super) fn encode(
        &mut self,
        mut bytes: &[u8],
        out: &mut BrowserOutput,
    ) -> Result<(), ProtocolError> {
        const { assert!(super::bridge::MAX_PAYLOAD <= u16::MAX as usize) };
        while !bytes.is_empty() {
            let first = self.remaining == 0;
            if first {
                let n = (4 - self.filled).min(bytes.len());
                self.prefix[self.filled..self.filled + n].copy_from_slice(&bytes[..n]);
                self.filled += n;
                bytes = &bytes[n..];
                if self.filled != 4 {
                    break;
                }
                let len = u32::from_le_bytes(self.prefix) as usize;
                if len == 0 {
                    return Err(ProtocolError::Invalid);
                }
                if len > MAX_RECORD {
                    return Err(ProtocolError::TooLarge);
                }
                if bytes.is_empty() {
                    break;
                }
                self.remaining = len;
                self.filled = 0;
            }
            let n = self
                .remaining
                .min(bytes.len())
                .min(super::bridge::MAX_PAYLOAD);
            self.remaining -= n;
            let fin = self.remaining == 0;
            let opcode = (if fin { 0x80 } else { 0 }) | (if first { 2 } else { 0 });
            append_frame(out, opcode, &bytes[..n]);
            bytes = &bytes[n..];
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct ClientDecoder {
    header: Vec<u8>,
    frame: Option<Frame>,
    fragments: Vec<u8>,
    control: Vec<u8>,
}

struct Frame {
    opcode: u8,
    fin: bool,
    mask: [u8; 4],
    len: usize,
    read: usize,
}

impl Frame {
    fn parse(header: &[u8], fragments: usize, limit: usize) -> Result<Self, ProtocolError> {
        let opcode = header[0] & 0x0f;
        let fin = header[0] & 0x80 != 0;
        let size = header[1] & 0x7f;
        match opcode {
            0 if fragments != 0 => {}
            1 => return Err(ProtocolError::Text),
            2 if fragments == 0 => {}
            8..=10 if fin && size <= 125 => {}
            _ => return Err(ProtocolError::Invalid),
        }
        let (length, mask) = header
            .split_last_chunk::<4>()
            .ok_or(ProtocolError::Invalid)?;
        let len = match size {
            126 => {
                let n = u16::from_be_bytes([length[2], length[3]]);
                if n < 126 {
                    return Err(ProtocolError::Invalid);
                }
                n as usize
            }
            127 => {
                let n =
                    u64::from_be_bytes(length[2..].try_into().map_err(|_| ProtocolError::Invalid)?);
                if n <= u16::MAX as u64 || n > i64::MAX as u64 {
                    return Err(ProtocolError::Invalid);
                }
                usize::try_from(n).map_err(|_| ProtocolError::TooLarge)?
            }
            n => n as usize,
        };
        if opcode <= 2 {
            // In-progress messages include four bytes reserved for the length.
            let buffered = fragments.saturating_sub(4);
            if buffered > limit || len > limit - buffered {
                return Err(ProtocolError::TooLarge);
            }
            if fin && buffered + len == 0 {
                return Err(ProtocolError::Invalid);
            }
        }
        Ok(Self {
            opcode,
            fin,
            mask: *mask,
            len,
            read: 0,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ClientAction {
    Continue,
    Close,
}

impl ClientDecoder {
    // Called with at most one packet of input and drained output queues.
    // A complete binary frame can stream straight through. Only fragmented
    // messages need reassembly because the guest needs the length up front.
    pub(super) fn decode(
        &mut self,
        bytes: &mut [u8],
        records: &mut Vec<u8>,
        to_browser: &mut BrowserOutput,
    ) -> Result<ClientAction, ProtocolError> {
        self.decode_limited(bytes, records, to_browser, MAX_RECORD)
    }

    pub(super) fn decode_limited(
        &mut self,
        mut bytes: &mut [u8],
        records: &mut Vec<u8>,
        to_browser: &mut BrowserOutput,
        limit: usize,
    ) -> Result<ClientAction, ProtocolError> {
        while !bytes.is_empty() {
            let frame = if let Some(frame) = self.frame.as_mut() {
                frame
            } else {
                if self.header.len() < 2 {
                    let n = (2 - self.header.len()).min(bytes.len());
                    self.header.extend_from_slice(&bytes[..n]);
                    bytes = &mut bytes[n..];
                    if self.header.len() < 2 {
                        break;
                    }
                    // Reject unmasked frames immediately: there are no mask
                    // bytes to wait for. No extensions are negotiated.
                    if self.header[0] & 0x70 != 0 || self.header[1] & 0x80 == 0 {
                        return Err(ProtocolError::Invalid);
                    }
                }
                let header_len = match self.header[1] & 0x7f {
                    126 => 8,
                    127 => 14,
                    _ => 6,
                };
                let n = (header_len - self.header.len()).min(bytes.len());
                self.header.extend_from_slice(&bytes[..n]);
                bytes = &mut bytes[n..];
                if self.header.len() < header_len {
                    break;
                }
                let frame = Frame::parse(&self.header, self.fragments.len(), limit)?;
                self.header.clear();
                if frame.opcode == 2 {
                    if frame.fin {
                        records.extend_from_slice(&(frame.len as u32).to_le_bytes());
                    } else {
                        self.fragments.resize(4, 0);
                    }
                }
                self.frame.insert(frame)
            };
            let n = (frame.len - frame.read).min(bytes.len());
            let (chunk, rest) = bytes.split_at_mut(n);
            bytes = rest;
            for (i, byte) in chunk.iter_mut().enumerate() {
                *byte ^= frame.mask[(frame.read + i) % 4];
            }
            frame.read += n;
            if frame.opcode >= 8 {
                self.control.extend_from_slice(chunk);
            } else if self.fragments.is_empty() {
                records.extend_from_slice(chunk);
            } else {
                // Never reserve an advertised length before receiving the bytes.
                // Cap geometric growth too. Reserve room for any following
                // records in this packet before handing the result to the queue.
                let needed = self.fragments.len() + n + if frame.fin { bytes.len() } else { 0 };
                if needed > self.fragments.capacity() {
                    let capacity = (self.fragments.capacity() * 2).min(limit + 4).max(needed);
                    self.fragments
                        .try_reserve_exact(capacity - self.fragments.len())
                        .map_err(|_| ProtocolError::OutOfMemory)?;
                }
                self.fragments.extend_from_slice(chunk);
            }
            if frame.read != frame.len {
                break;
            }
            match frame.opcode {
                8 => {
                    validate_close(&self.control)?;
                    append_frame(to_browser, 0x88, &self.control);
                    return Ok(ClientAction::Close);
                }
                9 => {
                    append_frame(to_browser, 0x8a, &self.control);
                }
                0 if frame.fin => {
                    let len = (self.fragments.len() - 4) as u32;
                    self.fragments[..4].copy_from_slice(&len.to_le_bytes());
                    if records.is_empty() {
                        std::mem::swap(records, &mut self.fragments);
                    } else {
                        records.extend_from_slice(&self.fragments);
                        self.fragments.clear();
                    }
                }
                _ => {}
            }
            self.frame = None;
            self.control.clear();
        }
        Ok(ClientAction::Continue)
    }
}

fn validate_close(payload: &[u8]) -> Result<(), ProtocolError> {
    if payload.is_empty() {
        return Ok(());
    }
    let (code, reason) = payload
        .split_first_chunk::<2>()
        .ok_or(ProtocolError::Invalid)?;
    if !matches!(u16::from_be_bytes(*code), 1000..=1003 | 1007..=1014 | 3000..=4999) {
        return Err(ProtocolError::Invalid);
    }
    std::str::from_utf8(reason).map_err(|_| ProtocolError::InvalidUtf8)?;
    Ok(())
}

#[cfg(test)]
mod test;
