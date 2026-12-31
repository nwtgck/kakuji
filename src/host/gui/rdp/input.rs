//! Decode standard and fast-path RDP input into the same seat as the VNC
//! viewer. Physical keys use the guest keymap, never the host's layout.
use crate::host::gui::evdev::EvdevKeyCode;
use crate::host::gui::scene::{MAX_COMMAND_BATCH, Scene};
use crate::host::gui::wheel::WheelDelta120;
use std::io;

#[derive(Default)]
pub(super) struct Input {
    buttons: u8,
    high_surrogate: Option<u16>,
    pause_prefix: bool,
}

enum Event {
    Key {
        code: u16,
        flags: u16,
    },
    Unicode {
        unit: u16,
        down: bool,
    },
    Mouse {
        flags: u16,
        x: u16,
        y: u16,
        extended: bool,
    },
    Sync {
        caps: bool,
        num: bool,
    },
    Unused,
}

const RELEASE: u16 = 0x8000;
const EXTENDED: u16 = 0x0100;
const EXTENDED1: u16 = 0x0200;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid RDP input")
}

fn take<const N: usize>(data: &mut &[u8]) -> io::Result<[u8; N]> {
    let (&bytes, rest) = data.split_first_chunk().ok_or_else(invalid)?;
    *data = rest;
    Ok(bytes)
}

impl Event {
    fn sync(flags: u16) -> Self {
        Self::Sync {
            caps: flags & 4 != 0,
            num: flags & 2 != 0,
        }
    }

    // [MS-RDPBCGR] 2.2.8.1.1.3.1.1. Each event has a 32-bit timestamp
    // (ignored) plus a fixed size union. Ignore the padding, even if nonzero.
    fn slow(data: &mut &[u8]) -> io::Result<Self> {
        let [_, _, _, _, t0, t1, f0, f1, x0, x1, y0, y1] = take(data)?;
        let kind = u16::from_le_bytes([t0, t1]);
        let flags = u16::from_le_bytes([f0, f1]);
        let x = u16::from_le_bytes([x0, x1]);
        let y = u16::from_le_bytes([y0, y1]);
        Ok(match kind {
            0 => Self::sync(x),
            2 => Self::Unused,
            4 => Self::Key { code: x, flags },
            5 => Self::Unicode {
                unit: x,
                down: flags & RELEASE == 0,
            },
            0x8001 | 0x8002 => Self::Mouse {
                flags,
                x,
                y,
                extended: kind == 0x8002,
            },
            _ => return Err(invalid()),
        })
    }

    // [MS-RDPBCGR] 2.2.8.1.2.2. Only the top three bits encode the event.
    fn fast(data: &mut &[u8]) -> io::Result<Self> {
        let [header] = take(data)?;
        let kind = header >> 5;
        let flags = u16::from(header & 0x1f);
        Ok(match kind {
            0 => Self::Key {
                code: u16::from(take::<1>(data)?[0]),
                flags: ((flags & 1) << 15) | ((flags & 6) << 7),
            },
            1 | 2 => Self::Mouse {
                flags: u16::from_le_bytes(take(data)?),
                x: u16::from_le_bytes(take(data)?),
                y: u16::from_le_bytes(take(data)?),
                extended: kind == 2,
            },
            3 => Self::sync(flags),
            4 => Self::Unicode {
                unit: u16::from_le_bytes(take(data)?),
                down: flags & 1 == 0,
            },
            6 => {
                // QoE timestamp, no input associated with it.
                take::<4>(data)?;
                Self::Unused
            }
            _ => return Err(invalid()),
        })
    }
}

// During activation clients can synchronize locks before the new viewer
// owns the seat. Validate all events but retain only the last synchronization.
pub(super) fn initial_locks(
    fast: bool,
    count: u16,
    events: &[u8],
) -> io::Result<Option<(bool, bool)>> {
    let mut locks = None;
    decode(fast, count, events, |event| {
        if let Event::Sync { caps, num } = event {
            locks = Some((caps, num));
        }
        Ok(())
    })?;
    Ok(locks)
}

fn decode(
    fast: bool,
    count: u16,
    mut events: &[u8],
    mut apply: impl FnMut(Event) -> io::Result<()>,
) -> io::Result<()> {
    if count == 0 || (!fast && events.len() != usize::from(count) * 12) {
        return Err(invalid());
    }
    for _ in 0..count {
        let event = if fast {
            Event::fast(&mut events)?
        } else {
            Event::slow(&mut events)?
        };
        apply(event)?;
    }
    if !events.is_empty() {
        return Err(invalid());
    }
    Ok(())
}

impl Input {
    pub(super) fn handle(
        &mut self,
        fast: bool,
        count: u16,
        events: &[u8],
        scene: &mut Scene,
        commands: &mut Vec<u8>,
    ) -> io::Result<()> {
        let start = commands.len();
        decode(fast, count, events, |event| {
            self.apply(event, scene, commands);
            // A single event can emit several calls, including key releases
            // for an old focus. Apply the same cap as the guest record path.
            if commands.len() > MAX_COMMAND_BATCH {
                commands.truncate(start);
                return Err(invalid());
            }
            Ok(())
        })
    }

    fn apply(&mut self, event: Event, scene: &mut Scene, commands: &mut Vec<u8>) {
        if matches!(event, Event::Unused) {
            return;
        }
        let pause = std::mem::take(&mut self.pause_prefix);
        if !matches!(event, Event::Unicode { .. }) {
            self.high_surrogate = None;
        }
        match event {
            Event::Key { code, flags } => {
                // Pause is E1 Ctrl followed by NumLock, for both make
                // and break. Neither physical Ctrl nor NumLock changes.
                let down = flags & RELEASE == 0;
                if flags & EXTENDED1 != 0 {
                    self.pause_prefix = code == 0x1d;
                } else if pause && code == 0x45 {
                    scene.key(EvdevKeyCode::PAUSE, down, commands);
                } else if let Some(code) = scan_code_to_evdev(code, flags & EXTENDED != 0) {
                    scene.key(code, down, commands);
                }
            }
            Event::Unicode { unit, down } => {
                if down && let Some(ch) = self.character(unit) {
                    scene.commit_text(ch, commands);
                }
            }
            Event::Mouse {
                flags,
                x,
                y,
                extended,
            } => {
                if !extended && flags & 0x0600 != 0 {
                    // A signed 9-bit relative rotation. A wheel packet's
                    // coordinates are unspecified, so preserve the hover.
                    let delta = i32::from(((flags << 7) as i16) >> 7);
                    if flags & 0x0200 != 0 {
                        scene.wheel(
                            WheelDelta120::ZERO,
                            WheelDelta120::from_raw(-delta),
                            commands,
                        );
                    } else {
                        scene.wheel(
                            WheelDelta120::from_raw(delta),
                            WheelDelta120::ZERO,
                            commands,
                        );
                    }
                } else {
                    // The scene consumes a complete mask in left, middle,
                    // right, side, extra order. RDP reports transitions.
                    let mask = if extended {
                        (flags & 3) << 3
                    } else {
                        ((flags & 0x1000) >> 12)
                            | ((flags & 0x2000) >> 11)
                            | ((flags & 0x4000) >> 13)
                    } as u8;
                    if flags & 0x8000 != 0 {
                        self.buttons |= mask;
                    } else {
                        self.buttons &= !mask;
                    }
                    if mask != 0 || flags & 0x0800 != 0 {
                        scene.pointer(x, y, self.buttons, commands);
                    }
                }
            }
            Event::Sync { caps, num } => {
                self.buttons = 0;
                scene.synchronize_input(caps, num, commands);
            }
            Event::Unused => {}
        }
    }

    // Unicode keyboard events carry UTF-16 units. Retain a high surrogate
    // across PDU boundaries and its key-up, and never inject a lone half.
    fn character(&mut self, unit: u16) -> Option<char> {
        let high = self.high_surrogate.take();
        match unit {
            0 => None,
            0xd800..=0xdbff => {
                self.high_surrogate = Some(unit);
                None
            }
            0xdc00..=0xdfff => char::decode_utf16([high?, unit]).next()?.ok(),
            _ => char::from_u32(u32::from(unit)),
        }
    }
}

// PC set 1 to Linux input-event-codes.h. Do not treat unrecognized
// extended codes as their non-extended counterparts (e.g. fake Shift).
fn scan_code_to_evdev(code: u16, extended: bool) -> Option<EvdevKeyCode> {
    if !extended {
        return match code {
            1..=83 | 86..=88 => Some(EvdevKeyCode::from_raw(u32::from(code))),
            0x64..=0x6e => Some(EvdevKeyCode::F13.offset(u32::from(code - 0x64))), // F13 to F23
            0x76 => Some(EvdevKeyCode::F24),
            _ => None,
        };
    }
    Some(match code {
        0x1c => EvdevKeyCode::KP_ENTER,
        0x1d => EvdevKeyCode::RIGHT_CTRL,
        0x35 => EvdevKeyCode::KP_SLASH, // keypad /
        0x37 => EvdevKeyCode::SYSRQ,    // Print Screen
        0x38 => EvdevKeyCode::RIGHT_ALT,
        0x45 => EvdevKeyCode::NUM_LOCK,
        0x46 => EvdevKeyCode::PAUSE, // Break
        0x47 => EvdevKeyCode::HOME,
        0x48 => EvdevKeyCode::UP,
        0x49 => EvdevKeyCode::PAGE_UP,
        0x4b => EvdevKeyCode::LEFT,
        0x4d => EvdevKeyCode::RIGHT,
        0x4f => EvdevKeyCode::END,
        0x50 => EvdevKeyCode::DOWN,
        0x51 => EvdevKeyCode::PAGE_DOWN,
        0x52 => EvdevKeyCode::INSERT,
        0x53 => EvdevKeyCode::DELETE,
        0x5b => EvdevKeyCode::LEFT_META,
        0x5c => EvdevKeyCode::RIGHT_META,
        0x5d => EvdevKeyCode::COMPOSE, // Menu
        _ => return None,
    })
}

#[cfg(test)]
mod test;
