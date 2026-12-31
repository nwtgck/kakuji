//! RFB 3.3 / 3.7 / 3.8, RFC 6143. One state machine per TCP client.
//! The listener chooses either None or VNC Authentication for all viewers.
//! No access to host input devices or the host clipboard is needed here.
mod auth;
mod keyboard;
mod pixels;

use std::io;

use super::display::DisplayMode;
use super::scene::Rect;
use super::wheel::WheelDetents;
use auth::VncChallenge;
pub(super) use auth::VncPassword;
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
        horizontal: WheelDetents,
        vertical: WheelDetents,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum RfbVersion {
    V3_3,
    V3_7,
    V3_8,
}

impl RfbVersion {
    fn parse(version: &[u8; 12]) -> io::Result<Self> {
        match version {
            b"RFB 003.007\n" => Ok(Self::V3_7),
            b"RFB 003.008\n" => Ok(Self::V3_8),
            // Section 7.1.1 assigns unknown minor versions the 3.3 handshake.
            _ if version.starts_with(b"RFB 003.")
                && version[8..11].iter().all(u8::is_ascii_digit)
                && version[11] == b'\n' =>
            {
                Ok(Self::V3_3)
            }
            _ => Err(invalid("Invalid RFB version")),
        }
    }
}

fn security_type(password: Option<&VncPassword>) -> u8 {
    match password {
        None => 1,    // None
        Some(_) => 2, // VNC Authentication
    }
}

enum Phase<'password> {
    Version(Option<&'password VncPassword>),
    Security {
        version: RfbVersion,
        password: Option<&'password VncPassword>,
    },
    Authentication {
        version: RfbVersion,
        password: &'password VncPassword,
        challenge: VncChallenge,
    },
    Rejected,
    ClientInit,
    Message,
    Encodings {
        left: usize,
        cursor: bool,
    },
    DiscardText(usize),
}

impl<'password> Phase<'password> {
    fn authenticate(
        version: RfbVersion,
        password: Option<&'password VncPassword>,
        out: &mut Vec<u8>,
    ) -> io::Result<Self> {
        match password {
            Some(password) => Ok(Self::Authentication {
                version,
                password,
                challenge: VncChallenge::send(out)?,
            }),
            None => {
                // With None the SecurityResult word exists only in 3.8.
                if version == RfbVersion::V3_8 {
                    out.extend_from_slice(&0_u32.to_be_bytes());
                }
                Ok(Self::ClientInit)
            }
        }
    }
}

pub(super) struct RfbClient<'password> {
    phase: Phase<'password>,
    mode: DisplayMode,
    format: PixelFormat,
    keyboard: Keyboard,
    buttons: u8,
    cursor_pending: bool,
}

impl<'password> RfbClient<'password> {
    pub(super) fn new(
        out: &mut Vec<u8>,
        password: Option<&'password VncPassword>,
        mode: DisplayMode,
    ) -> Self {
        out.extend_from_slice(b"RFB 003.008\n");
        Self {
            phase: Phase::Version(password),
            mode,
            format: PixelFormat::DEFAULT,
            keyboard: Keyboard::default(),
            buttons: 0,
            cursor_pending: false,
        }
    }

    // The negotiated framebuffer and pointer coordinates are in physical
    // pixels. Only the compositor converts them to guest logical coordinates.
    pub(super) fn display_mode(&self) -> DisplayMode {
        self.mode
    }

    pub(super) fn rejected(&self) -> bool {
        matches!(self.phase, Phase::Rejected)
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
            Phase::Version(password) => {
                let Some(version) = bytes.first_chunk::<12>() else {
                    return Ok((0, None));
                };
                let version = RfbVersion::parse(version)?;
                let security = security_type(password);
                self.phase = match version {
                    RfbVersion::V3_7 | RfbVersion::V3_8 => {
                        out.extend_from_slice(&[1, security]);
                        Phase::Security { version, password }
                    }
                    RfbVersion::V3_3 => {
                        out.extend_from_slice(&u32::from(security).to_be_bytes());
                        Phase::authenticate(version, password, out)?
                    }
                };
                12
            }
            Phase::Security { version, password } => {
                if first != security_type(password) {
                    return Err(invalid("Unsupported RFB security type"));
                }
                self.phase = Phase::authenticate(version, password, out)?;
                1
            }
            Phase::Authentication {
                version,
                password,
                ref challenge,
            } => {
                let Some(response) = bytes.first_chunk::<16>() else {
                    return Ok((0, None));
                };
                if challenge.verify(password, response) {
                    out.extend_from_slice(&0_u32.to_be_bytes());
                    self.phase = Phase::ClientInit;
                } else {
                    out.extend_from_slice(&1_u32.to_be_bytes());
                    if version == RfbVersion::V3_8 {
                        let reason = b"Authentication failed";
                        out.extend_from_slice(&(reason.len() as u32).to_be_bytes());
                        out.extend_from_slice(reason);
                    }
                    self.phase = Phase::Rejected;
                }
                16
            }
            Phase::Rejected => return Ok((0, None)),
            Phase::ClientInit => {
                // The shared flag cannot displace a viewer. Ownership is decided
                // by the session, independently of any client-provided flag.
                out.extend_from_slice(&self.mode.width.to_be_bytes());
                out.extend_from_slice(&self.mode.height.to_be_bytes());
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
                let x = word(2).min(self.mode.width);
                let y = word(4).min(self.mode.height);
                Some(RfbEvent::Request {
                    incremental: bytes[1] != 0,
                    area: Rect {
                        x,
                        y,
                        width: word(6).min(self.mode.width - x),
                        height: word(8).min(self.mode.height - y),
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
                    x: word(2).min(self.mode.width - 1),
                    y: word(4).min(self.mode.height - 1),
                    buttons: mask & 7,
                    horizontal: WheelDetents::from_raw(step(7) - step(6)),
                    vertical: WheelDetents::from_raw(step(5) - step(4)),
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
            .update(self.mode, framebuffer, areas, self.cursor_pending, out)?;
        self.cursor_pending = false;
        Ok(())
    }
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[cfg(test)]
mod tests;
