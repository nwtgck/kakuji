//! STREAM calls shared by the host compositor and guest display server.
//! Browser-only calls are decoded on the guest side. A CALL contains
//! a u16 operation and a u32 argument byte length, all little-endian.
//! Surface dimensions and positions are logical pixels. Init includes
//! integer scale and exact density in 120ths. Pointer coordinates and
//! axis distances use signed Wayland 24.8 units, event times milliseconds.

pub(crate) const CALL: u8 = 15;

/// SURFACE placement state for an xdg_popup with an explicit grab.
/// Separate from the state bits in a configure event.
pub(crate) const POPUP_GRABBED: u32 = 0x10;

/// Identifies the Wayland connection that owns a STREAM surface. Client
/// object IDs can be reused, so the guest assigns its own connection IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DisplayConnectionId(u32);

impl DisplayConnectionId {
    pub(crate) fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub(super) fn as_raw(self) -> u32 {
        let Self(raw) = self;
        raw
    }
}

#[repr(u16)]
pub(crate) enum Call {
    Init = 1,
    SetGpuSource = 2,
    DesktopSize = 4,
    SetSuspended = 5,
    PointerEnter = 6,
    PointerLeave = 7,
    PointerMotion = 8,
    PointerButton = 11,
    PointerAxis = 12,
    KeyboardEnter = 13,
    KeyboardLeave = 14,
    Key = 15,
    KeyboardLocks = 16,
    CommitString = 18,
    SetMinimized = 21,
    PopupDismiss = 22,
    RequestResize = 23,
    SetBounds = 30,
    SetWindowPosition = 33,
}
