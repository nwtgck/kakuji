/// Opaque viewer request ID echoed in the SelectionData event.
#[derive(Clone, Copy)]
pub(crate) struct ClipboardReadId(u32);

impl ClipboardReadId {
    pub(crate) fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    pub(super) fn as_raw(self) -> u32 {
        let Self(raw) = self;
        raw
    }
}
