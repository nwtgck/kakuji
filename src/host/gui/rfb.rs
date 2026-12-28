//! RFB 3.3 / 3.7 / 3.8, RFC 6143. One state machine per TCP client.
//! This transport offers None only. The listener owns the binding policy.
//! No access to host input devices or the host clipboard is needed here.
mod keyboard;
mod pixels;

use std::io;

use super::scene::Rect;
use super::{VNC_HEIGHT, VNC_WIDTH};
use keyboard::{KeyEvents, Keyboard};
use pixels::PixelFormat;

pub(super) const MAX_RFB_INPUT: usize = 64 * 1024;
const CURSOR: i32 = -239;
const NAME: &[u8] = b"Kakuji";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RfbEvent {
    Ready,
    Request {
        incremental: bool,
        area: Rect,
    },
    Keys(KeyEvents),
    Pointer {
        x: u16,
        y: u16,
        buttons: u8,
        horizontal: i32,
        vertical: i32,
    },
}

#[derive(Clone, Copy)]
enum Phase {
    Version,
    Security { result: bool },
    ClientInit,
    Message,
    Encodings { left: usize, cursor: bool },
    DiscardText(usize),
}

pub(super) struct RfbClient {
    phase: Phase,
    format: PixelFormat,
    keyboard: Keyboard,
    buttons: u8,
    cursor_pending: bool,
}

impl RfbClient {
    pub(super) fn new(out: &mut Vec<u8>) -> Self {
        out.extend_from_slice(b"RFB 003.008\n");
        Self {
            phase: Phase::Version,
            format: PixelFormat::DEFAULT,
            keyboard: Keyboard::default(),
            buttons: 0,
            cursor_pending: false,
        }
    }

    // Return the consumed prefix, leaving any incomplete fixed-size field for
    // the next read. Large variable fields are consumed in pieces. Errors end
    // only this client connection, never the guest display session.
    pub(super) fn consume(
        &mut self,
        bytes: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<(usize, Option<RfbEvent>)> {
        let Some(&first) = bytes.first() else {
            return Ok((0, None));
        };
        let consumed = match self.phase {
            Phase::Version => {
                let Some(version) = bytes.first_chunk::<12>() else {
                    return Ok((0, None));
                };
                self.phase = match version {
                    b"RFB 003.007\n" | b"RFB 003.008\n" => {
                        out.extend_from_slice(&[1, 1]); // one security type, None
                        Phase::Security {
                            result: version == b"RFB 003.008\n",
                        }
                    }
                    // Section 7.1.1 assigns unknown minor versions the 3.3 handshake.
                    _ if version.starts_with(b"RFB 003.")
                        && version[8..11].iter().all(u8::is_ascii_digit)
                        && version[11] == b'\n' =>
                    {
                        out.extend_from_slice(&1_u32.to_be_bytes());
                        Phase::ClientInit
                    }
                    _ => return Err(invalid("Invalid RFB version")),
                };
                12
            }
            Phase::Security { result } => {
                if first != 1 {
                    return Err(invalid("Unsupported RFB security type"));
                }
                // With None the SecurityResult word exists only in 3.8.
                if result {
                    out.extend_from_slice(&0_u32.to_be_bytes());
                }
                self.phase = Phase::ClientInit;
                1
            }
            Phase::ClientInit => {
                // The shared flag cannot displace a viewer. Ownership is decided
                // by the session, independently of any client-provided flag.
                out.extend_from_slice(&VNC_WIDTH.to_be_bytes());
                out.extend_from_slice(&VNC_HEIGHT.to_be_bytes());
                out.extend_from_slice(&PixelFormat::DEFAULT_BYTES);
                out.extend_from_slice(&(NAME.len() as u32).to_be_bytes());
                out.extend_from_slice(NAME);
                self.phase = Phase::Message;
                return Ok((1, Some(RfbEvent::Ready)));
            }
            Phase::Message => return self.message(first, bytes),
            Phase::Encodings { left, mut cursor } => {
                let count = (bytes.len() / 4).min(left);
                // Raw is always permitted (7.5.2), even if missing from the list.
                for id in bytes[..count * 4].chunks_exact(4) {
                    cursor |= id == CURSOR.to_be_bytes();
                }
                self.phase = if count == left {
                    self.cursor_pending = cursor;
                    Phase::Message
                } else {
                    Phase::Encodings {
                        left: left - count,
                        cursor,
                    }
                };
                count * 4
            }
            Phase::DiscardText(left) => {
                let count = bytes.len().min(left);
                self.phase = if count == left {
                    Phase::Message
                } else {
                    Phase::DiscardText(left - count)
                };
                count
            }
        };
        Ok((consumed, None))
    }

    fn message(&mut self, kind: u8, bytes: &[u8]) -> io::Result<(usize, Option<RfbEvent>)> {
        let len = match kind {
            0 => 20, // SetPixelFormat
            2 => 4,  // SetEncodings header
            3 => 10, // FramebufferUpdateRequest
            4 => 8,  // KeyEvent
            5 => 6,  // PointerEvent
            6 => 8,  // ClientCutText header
            _ => return Err(invalid("Unsupported RFB message")),
        };
        if bytes.len() < len {
            return Ok((0, None));
        }
        let word = |i: usize| u16::from_be_bytes([bytes[i], bytes[i + 1]]);
        let value = || u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let event = match kind {
            0 => {
                self.format = PixelFormat::parse(&bytes[4..20])?;
                None
            }
            2 => {
                let count = usize::from(word(2));
                if count == 0 {
                    self.cursor_pending = false;
                } else {
                    self.phase = Phase::Encodings {
                        left: count,
                        cursor: false,
                    };
                }
                None
            }
            3 => {
                // Intersect before adding dimensions, even for u16::MAX.
                let x = word(2).min(VNC_WIDTH);
                let y = word(4).min(VNC_HEIGHT);
                Some(RfbEvent::Request {
                    incremental: bytes[1] != 0,
                    area: Rect {
                        x,
                        y,
                        width: word(6).min(VNC_WIDTH - x),
                        height: word(8).min(VNC_HEIGHT - y),
                    },
                })
            }
            4 => self
                .keyboard
                .event(value(), bytes[1] != 0)
                .map(RfbEvent::Keys),
            5 => {
                let mask = bytes[1];
                let pressed = mask & !self.buttons;
                self.buttons = mask;
                let step = |button: u8| i32::from(pressed & (1 << (button - 1)) != 0);
                Some(RfbEvent::Pointer {
                    x: word(2).min(VNC_WIDTH - 1),
                    y: word(4).min(VNC_HEIGHT - 1),
                    buttons: mask & 7,
                    horizontal: step(7) - step(6),
                    vertical: step(5) - step(4),
                })
            }
            6 => {
                // Skip clipboard contents without allocating or forwarding them.
                // Extended clipboard messages were not negotiated.
                let count = value();
                if count > 16 * 1024 * 1024 {
                    return Err(invalid("RFB clipboard message too large"));
                }
                if count != 0 {
                    self.phase = Phase::DiscardText(count as usize);
                }
                None
            }
            _ => unreachable!(),
        };
        Ok((len, event))
    }

    pub(super) fn encode(
        &mut self,
        framebuffer: &[u8],
        areas: &[Rect],
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        self.format
            .update(framebuffer, areas, self.cursor_pending, out)?;
        self.cursor_pending = false;
        Ok(())
    }
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[cfg(test)]
mod tests;
