/// A byte offset relative to the start of rootfs file data. The same value
/// is used in the entry table, on the loader stream and in a prepared image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ImageDataOffset(u64);

impl ImageDataOffset {
    pub(super) fn from_raw(offset: u64) -> Self {
        Self(offset)
    }

    pub(super) fn as_raw(self) -> u64 {
        let Self(offset) = self;
        offset
    }

    pub(super) fn checked_end(self, len: u64) -> Option<Self> {
        self.as_raw().checked_add(len).map(Self)
    }
}

/// A byte offset from the beginning of a backing file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ImageFileOffset(u64);

impl ImageFileOffset {
    pub(super) const START: Self = Self(0);

    pub(super) fn from_raw(offset: u64) -> Self {
        Self(offset)
    }

    pub(super) fn as_raw(self) -> u64 {
        let Self(offset) = self;
        offset
    }

    // The loader checked the entire range against the data capacity.
    pub(super) fn resolve(self, relative: ImageDataOffset) -> Self {
        Self(self.as_raw() + relative.as_raw())
    }
}
