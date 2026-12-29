//! wland calls sent over the guest display link by any kind of viewer.

pub(super) const CALL: u8 = 15;

#[repr(u16)]
pub(super) enum Call {
    Init = 1,
    SetGpuSource = 2,
    DesktopSize = 4,
    PointerEnter = 6,
    PointerLeave = 7,
    PointerMotion = 8,
    PointerButton = 11,
    PointerAxis = 12,
    KeyboardEnter = 13,
    KeyboardLeave = 14,
    Key = 15,
    SetMinimized = 21,
    PopupDismiss = 22,
    RequestResize = 23,
    SetBounds = 30,
    SetWindowPosition = 33,
}

pub(super) fn call(out: &mut Vec<u8>, op: Call, words: &[u32]) {
    let bytes = words.len() as u32 * 4;
    out.extend_from_slice(&(bytes + 7).to_le_bytes());
    out.push(CALL);
    out.extend_from_slice(&(op as u16).to_le_bytes());
    out.extend_from_slice(&bytes.to_le_bytes());
    for word in words {
        out.extend_from_slice(&word.to_le_bytes());
    }
}
