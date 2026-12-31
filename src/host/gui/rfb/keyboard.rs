//! RFB keys are X11 keysyms. Convert them to the guest's default US
//! keyboard positions (Linux input-event-codes.h), never the host layout.

use crate::host::gui::evdev::EvdevKeyCode;

#[derive(Default)]
pub(super) struct Keyboard {
    left: bool,
    right: bool,
}

type KeyEvent = (EvdevKeyCode, bool);

#[derive(Debug, PartialEq, Eq)]
pub(in crate::host::gui) struct KeyEvents([Option<KeyEvent>; 5]);

impl IntoIterator for KeyEvents {
    type Item = KeyEvent;
    type IntoIter = std::iter::Flatten<std::array::IntoIter<Option<KeyEvent>, 5>>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter().flatten()
    }
}

impl Keyboard {
    pub(super) fn event(&mut self, keysym: u32, down: bool) -> Option<KeyEvents> {
        let (code, shift) = match keysym {
            // Space is unchanged by Shift. Keep the modifier down for
            // shortcuts such as scrolling up a page with Shift+Space.
            0x20 | 0x0100_0020 | 0xff80 => (EvdevKeyCode::SPACE, None),
            // Some viewers use the Unicode form of an ASCII keysym.
            0x21..=0x7e | 0x0100_0021..=0x0100_007e => {
                let (code, shift) = ascii(keysym as u8)?;
                (code, Some(shift))
            }
            // The client chose a digit instead of a navigation keysym.
            // Deliver that digit even when the guest's NumLock is off.
            0xffb0 => (EvdevKeyCode::DIGIT_0, Some(false)),
            0xffb1..=0xffb9 => (EvdevKeyCode::DIGIT_1.offset(keysym - 0xffb1), Some(false)),
            0xffae => (EvdevKeyCode::DOT, Some(false)), // KP Decimal
            0xfe20 => (EvdevKeyCode::TAB, Some(true)),  // ISO_Left_Tab
            _ => (special(keysym)?, None),
        };
        if code == EvdevKeyCode::LEFT_SHIFT {
            self.left = down;
        } else if code == EvdevKeyCode::RIGHT_SHIFT {
            self.right = down;
        }
        // RFC 6143 section 7.5.4. A printable keysym already carries case
        // and shift information. Bracket the press with any required
        // modifier changes, then restore both physical Shift keys. Preserve
        // Control and Alt, and leave modifier state alone on key release.
        let switch = down && shift.is_some_and(|wanted| wanted != (self.left || self.right));
        let left = switch && (self.left || !self.right);
        let right = switch && self.right;
        Some(KeyEvents([
            left.then_some((EvdevKeyCode::LEFT_SHIFT, !self.left)),
            right.then_some((EvdevKeyCode::RIGHT_SHIFT, !self.right)),
            Some((code, down)),
            right.then_some((EvdevKeyCode::RIGHT_SHIFT, self.right)),
            left.then_some((EvdevKeyCode::LEFT_SHIFT, self.left)),
        ]))
    }
}

fn ascii(symbol: u8) -> Option<(EvdevKeyCode, bool)> {
    // Each row is in evdev code order, starting at the row's first code.
    const ROWS: [(EvdevKeyCode, &[u8], &[u8]); 4] = [
        (EvdevKeyCode::DIGIT_1, b"1234567890-=", b"!@#$%^&*()_+"),
        (EvdevKeyCode::Q, b"qwertyuiop[]", b"QWERTYUIOP{}"),
        (EvdevKeyCode::A, b"asdfghjkl;'\x60", b"ASDFGHJKL:\"~"),
        (EvdevKeyCode::BACKSLASH, b"\\zxcvbnm,./", b"|ZXCVBNM<>?"),
    ];
    for (base, plain, shifted) in ROWS {
        for (row, shift) in [(plain, false), (shifted, true)] {
            if let Some(offset) = row.iter().position(|&key| key == symbol) {
                return Some((base.offset(offset as u32), shift));
            }
        }
    }
    None
}

fn special(keysym: u32) -> Option<EvdevKeyCode> {
    // Lock state belongs to the client. Printable symbols above are
    // authoritative. Unmapped keys must not terminate a working session.
    Some(match keysym {
        0xff08 => EvdevKeyCode::BACKSPACE,
        0xff09 | 0xff89 => EvdevKeyCode::TAB,
        0xff0d => EvdevKeyCode::ENTER, // Return
        0xff13 => EvdevKeyCode::PAUSE,
        0xff1b => EvdevKeyCode::ESC,
        0xff50 | 0xff95 => EvdevKeyCode::HOME,
        0xff51 | 0xff96 => EvdevKeyCode::LEFT,
        0xff52 | 0xff97 => EvdevKeyCode::UP,
        0xff53 | 0xff98 => EvdevKeyCode::RIGHT,
        0xff54 | 0xff99 => EvdevKeyCode::DOWN,
        0xff55 | 0xff9a => EvdevKeyCode::PAGE_UP,
        0xff56 | 0xff9b => EvdevKeyCode::PAGE_DOWN,
        0xff57 | 0xff9c => EvdevKeyCode::END,
        0xff61 => EvdevKeyCode::SYSRQ, // Print
        0xff63 | 0xff9e => EvdevKeyCode::INSERT,
        0xff67 => EvdevKeyCode::COMPOSE, // Menu
        0xffff | 0xff9f => EvdevKeyCode::DELETE,
        0xff8d => EvdevKeyCode::KP_ENTER,
        0xffaa => EvdevKeyCode::KP_ASTERISK, // KP Multiply
        0xffab => EvdevKeyCode::KP_PLUS,     // KP Add
        0xffac => EvdevKeyCode::KP_COMMA,    // KP Separator
        0xffad => EvdevKeyCode::KP_MINUS,    // KP Subtract
        0xffaf => EvdevKeyCode::KP_SLASH,    // KP Divide
        0xffbd => EvdevKeyCode::KP_EQUAL,
        0xffbe..=0xffc7 => EvdevKeyCode::F1.offset(keysym - 0xffbe), // F1 to F10
        0xffc8..=0xffc9 => EvdevKeyCode::F11.offset(keysym - 0xffc8), // F11 to F12
        0xffca..=0xffd5 => EvdevKeyCode::F13.offset(keysym - 0xffca), // F13 to F24
        0xffe1 => EvdevKeyCode::LEFT_SHIFT,
        0xffe2 => EvdevKeyCode::RIGHT_SHIFT,
        0xffe3 => EvdevKeyCode::LEFT_CTRL,
        0xffe4 => EvdevKeyCode::RIGHT_CTRL,
        0xffe7 | 0xffeb => EvdevKeyCode::LEFT_META, // Meta/Super L
        0xffe8 | 0xffec => EvdevKeyCode::RIGHT_META, // Meta/Super R
        0xffe9 => EvdevKeyCode::LEFT_ALT,
        0xffea | 0xfe03 => EvdevKeyCode::RIGHT_ALT, // Alt R, ISO_Level3_Shift
        _ => return None,
    })
}
