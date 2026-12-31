use super::SECTOR;

/// Byte position in the disk presented to Linux, including its metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DiskByteOffset(u64);

impl DiskByteOffset {
    pub(crate) fn from_raw(offset: u64) -> Self {
        Self(offset)
    }

    pub(crate) fn as_raw(self) -> u64 {
        let Self(offset) = self;
        offset
    }

    pub(crate) fn advance(&mut self, bytes: usize) {
        let Self(offset) = self;
        *offset += bytes as u64;
    }
}

#[derive(Clone, Copy)]
pub(super) struct SectorIndex(u64);

impl SectorIndex {
    pub(super) fn from_raw(index: u64) -> Self {
        Self(index)
    }

    pub(super) fn is_aligned(self, sectors: u32) -> bool {
        let Self(index) = self;
        index.is_multiple_of(u64::from(sectors))
    }
}

#[derive(Clone, Copy)]
pub(super) struct SectorCount(u64);

impl SectorCount {
    pub(super) fn from_bytes(bytes: u64) -> Self {
        debug_assert!(bytes.is_multiple_of(SECTOR));
        Self(bytes / SECTOR)
    }

    pub(super) fn from_raw(count: u32) -> Self {
        Self(u64::from(count))
    }

    pub(super) fn as_raw(self) -> u64 {
        let Self(count) = self;
        count
    }

    /// Check the full request in sectors before multiplying a guest-provided
    /// index. The capacity was calculated from a whole number of disk bytes.
    pub(super) fn checked_offset(self, start: SectorIndex, count: Self) -> Option<DiskByteOffset> {
        let Self(capacity) = self;
        let SectorIndex(first) = start;
        if first > capacity || count.as_raw() > capacity - first {
            return None;
        }
        Some(DiskByteOffset::from_raw(first * SECTOR))
    }
}
