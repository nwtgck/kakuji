//! RFB keys are X11 keysyms. Convert them to the guest's default US
//! keyboard positions (Linux input-event-codes.h), never the host layout.

const LEFT_SHIFT: u32 = 42;
const RIGHT_SHIFT: u32 = 54;

#[derive(Default)]
pub(super) struct Keyboard {
    left: bool,
    right: bool,
}

type KeyEvent = (u32, bool);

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
            0x20 | 0x0100_0020 | 0xff80 => (57, None),
            // Some viewers use the Unicode form of an ASCII keysym.
            0x21..=0x7e | 0x0100_0021..=0x0100_007e => {
                let (code, shift) = ascii(keysym as u8)?;
                (code, Some(shift))
            }
            // The client chose a digit instead of a navigation keysym.
            // Deliver that digit even when the guest's NumLock is off.
            0xffb0 => (11, Some(false)),
            0xffb1..=0xffb9 => (keysym - 0xffb1 + 2, Some(false)),
            0xffae => (52, Some(false)), // KP Decimal
            0xfe20 => (15, Some(true)),  // ISO_Left_Tab
            _ => (special(keysym)?, None),
        };
        if code == LEFT_SHIFT {
            self.left = down;
        } else if code == RIGHT_SHIFT {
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
            left.then_some((LEFT_SHIFT, !self.left)),
            right.then_some((RIGHT_SHIFT, !self.right)),
            Some((code, down)),
            right.then_some((RIGHT_SHIFT, self.right)),
            left.then_some((LEFT_SHIFT, self.left)),
        ]))
    }
}

fn ascii(symbol: u8) -> Option<(u32, bool)> {
    // Each row is in evdev code order, starting at the row's first code.
    const ROWS: [(u32, &[u8], &[u8]); 4] = [
        (2, b"1234567890-=", b"!@#$%^&*()_+"),
        (16, b"qwertyuiop[]", b"QWERTYUIOP{}"),
        (30, b"asdfghjkl;'\x60", b"ASDFGHJKL:\"~"),
        (43, b"\\zxcvbnm,./", b"|ZXCVBNM<>?"),
    ];
    for (base, plain, shifted) in ROWS {
        for (row, shift) in [(plain, false), (shifted, true)] {
            if let Some(offset) = row.iter().position(|&key| key == symbol) {
                return Some((base + offset as u32, shift));
            }
        }
    }
    None
}

fn special(keysym: u32) -> Option<u32> {
    // Lock state belongs to the client. Printable symbols above are
    // authoritative. Unmapped keys must not terminate a working session.
    Some(match keysym {
        0xff08 => 14,                             // BackSpace
        0xff09 | 0xff89 => 15,                    // Tab
        0xff0d => 28,                             // Return
        0xff13 => 119,                            // Pause
        0xff1b => 1,                              // Escape
        0xff50 | 0xff95 => 102,                   // Home
        0xff51 | 0xff96 => 105,                   // Left
        0xff52 | 0xff97 => 103,                   // Up
        0xff53 | 0xff98 => 106,                   // Right
        0xff54 | 0xff99 => 108,                   // Down
        0xff55 | 0xff9a => 104,                   // Page Up
        0xff56 | 0xff9b => 109,                   // Page Down
        0xff57 | 0xff9c => 107,                   // End
        0xff61 => 99,                             // Print
        0xff63 | 0xff9e => 110,                   // Insert
        0xff67 => 127,                            // Menu
        0xffff | 0xff9f => 111,                   // Delete
        0xff8d => 96,                             // KP Enter
        0xffaa => 55,                             // KP Multiply
        0xffab => 78,                             // KP Add
        0xffac => 121,                            // KP Separator
        0xffad => 74,                             // KP Subtract
        0xffaf => 98,                             // KP Divide
        0xffbd => 117,                            // KP Equal
        0xffbe..=0xffc7 => keysym - 0xffbe + 59,  // F1 to F10
        0xffc8..=0xffc9 => keysym - 0xffc8 + 87,  // F11 to F12
        0xffca..=0xffd5 => keysym - 0xffca + 183, // F13 to F24
        0xffe1 => LEFT_SHIFT,
        0xffe2 => RIGHT_SHIFT,
        0xffe3 => 29,           // Control L
        0xffe4 => 97,           // Control R
        0xffe7 | 0xffeb => 125, // Meta/Super L
        0xffe8 | 0xffec => 126, // Meta/Super R
        0xffe9 => 56,           // Alt L
        0xffea | 0xfe03 => 100, // Alt R, ISO_Level3_Shift
        _ => return None,
    })
}
