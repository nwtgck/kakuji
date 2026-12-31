//! Key codes shared by the host viewers and the guest's Wayland keyboard.

/// Identifies the Linux input-event-codes.h namespace. Browser records can
/// contain unknown codes, so the guest still checks the range on receipt.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EvdevKeyCode(u32);

impl EvdevKeyCode {
    pub(super) const ESC: Self = Self(1);
    pub(super) const DIGIT_1: Self = Self(2);
    pub(super) const DIGIT_0: Self = Self(11);
    pub(super) const BACKSPACE: Self = Self(14);
    pub(super) const TAB: Self = Self(15);
    pub(super) const Q: Self = Self(16);
    pub(super) const ENTER: Self = Self(28);
    pub(super) const LEFT_CTRL: Self = Self(29);
    pub(super) const A: Self = Self(30);
    pub(super) const LEFT_SHIFT: Self = Self(42);
    pub(super) const BACKSLASH: Self = Self(43);
    pub(super) const DOT: Self = Self(52);
    pub(super) const RIGHT_SHIFT: Self = Self(54);
    pub(super) const KP_ASTERISK: Self = Self(55);
    pub(super) const LEFT_ALT: Self = Self(56);
    pub(super) const SPACE: Self = Self(57);
    pub(super) const F1: Self = Self(59);
    pub(super) const NUM_LOCK: Self = Self(69);
    pub(super) const KP_MINUS: Self = Self(74);
    pub(super) const KP_PLUS: Self = Self(78);
    pub(super) const F11: Self = Self(87);
    pub(super) const KP_ENTER: Self = Self(96);
    pub(super) const RIGHT_CTRL: Self = Self(97);
    pub(super) const KP_SLASH: Self = Self(98);
    pub(super) const SYSRQ: Self = Self(99);
    pub(super) const RIGHT_ALT: Self = Self(100);
    pub(super) const HOME: Self = Self(102);
    pub(super) const UP: Self = Self(103);
    pub(super) const PAGE_UP: Self = Self(104);
    pub(super) const LEFT: Self = Self(105);
    pub(super) const RIGHT: Self = Self(106);
    pub(super) const END: Self = Self(107);
    pub(super) const DOWN: Self = Self(108);
    pub(super) const PAGE_DOWN: Self = Self(109);
    pub(super) const INSERT: Self = Self(110);
    pub(super) const DELETE: Self = Self(111);
    pub(super) const KP_EQUAL: Self = Self(117);
    pub(super) const PAUSE: Self = Self(119);
    pub(super) const KP_COMMA: Self = Self(121);
    pub(super) const LEFT_META: Self = Self(125);
    pub(super) const RIGHT_META: Self = Self(126);
    pub(super) const COMPOSE: Self = Self(127);
    pub(super) const F13: Self = Self(183);
    pub(super) const F24: Self = Self(194);

    pub(super) fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub(super) fn as_raw(self) -> u32 {
        let Self(raw) = self;
        raw
    }

    // Use only within a contiguous run of Linux key codes. For example,
    // the function keys start separate runs at F1, F11 and F13.
    pub(super) fn offset(self, index: u32) -> Self {
        Self(self.as_raw() + index)
    }

    pub(super) fn is_modifier(self) -> bool {
        matches!(
            self,
            Self::LEFT_SHIFT
                | Self::RIGHT_SHIFT
                | Self::LEFT_CTRL
                | Self::RIGHT_CTRL
                | Self::LEFT_ALT
                | Self::RIGHT_ALT
                | Self::LEFT_META
                | Self::RIGHT_META
        )
    }
}
