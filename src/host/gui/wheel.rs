//! RFB buttons report whole detents. RDP and Wayland preserve fractions.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct WheelDetents(i32);

impl WheelDetents {
    pub(super) const ZERO: Self = Self(0);

    pub(super) fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    pub(super) fn to_delta_120(self) -> WheelDelta120 {
        let Self(detents) = self;
        WheelDelta120(detents.saturating_mul(120))
    }
}

/// Signed rotation in units of 1/120 of a detent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct WheelDelta120(i32);

impl WheelDelta120 {
    pub(super) const ZERO: Self = Self(0);

    pub(super) fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    pub(super) fn as_raw(self) -> i32 {
        let Self(raw) = self;
        raw
    }
}
