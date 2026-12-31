//! Linux FUSE 7.31 wire layouts (include/uapi/linux/fuse.h). The guest is
//! little endian regardless of the host. Every offset below is in bytes.
use super::MAX_IO;
use crate::host::mount::Metadata;

pub(super) const EINVAL: i32 = 22;
pub(super) const EIO: i32 = 5;
pub(super) type Reply<T> = Result<T, i32>;

mod handle_id {
    #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
    #[repr(transparent)]
    pub(crate) struct FuseHandleId(u64);

    impl FuseHandleId {
        pub(crate) const fn from_raw(value: u64) -> Self {
            Self(value)
        }

        pub(crate) fn as_raw(self) -> u64 {
            let Self(raw) = self;
            raw
        }
    }
}
pub(super) use handle_id::FuseHandleId;

pub(super) struct Input<'a>(pub &'a [u8]);
impl<'a> Input<'a> {
    pub fn word(&self, offset: usize) -> Reply<u32> {
        let data = self.0.get(offset..offset + 4).ok_or(EINVAL)?;
        Ok(u32::from_le_bytes(data.try_into().expect("32-bit field")))
    }

    pub fn long(&self, offset: usize) -> Reply<u64> {
        let data = self.0.get(offset..offset + 8).ok_or(EINVAL)?;
        Ok(u64::from_le_bytes(data.try_into().expect("64-bit field")))
    }

    pub(super) fn handle(&self, offset: usize) -> Reply<FuseHandleId> {
        self.long(offset).map(FuseHandleId::from_raw)
    }

    pub fn name(&self, offset: usize) -> Reply<&'a [u8]> {
        let tail = self.0.get(offset..).ok_or(EINVAL)?;
        let end = tail.iter().position(|&b| b == 0).ok_or(EINVAL)?;
        Ok(&tail[..end])
    }
}

pub(super) fn word(out: &mut [u8], at: usize, n: u32) {
    out[at..at + 4].copy_from_slice(&n.to_le_bytes());
}
pub(super) fn long(out: &mut [u8], at: usize, n: u64) {
    out[at..at + 8].copy_from_slice(&n.to_le_bytes());
}

pub(super) fn init(input: &Input<'_>) -> Reply<Vec<u8>> {
    if input.word(0)? != 7 || input.word(4)? < 31 {
        return Err(71);
    }
    let mut out = vec![0; 64];
    word(&mut out, 0, 7);
    word(&mut out, 4, 31);
    word(&mut out, 8, input.word(8)?.min(MAX_IO as u32));
    // Atomic O_TRUNC and large writes. No writeback cache or DAX.
    word(&mut out, 12, input.word(12)? & ((1 << 3) | (1 << 5)));
    word(&mut out, 20, MAX_IO as u32);
    word(&mut out, 24, 1);
    Ok(out)
}

pub(super) fn attr(node: u64, meta: &Metadata, entry: bool) -> Vec<u8> {
    // Zero validity times keep host edits and replacements visible.
    let header = if entry { 40 } else { 16 };
    let mut out = vec![0; header + 88];
    if entry {
        long(&mut out, 0, node);
    }
    let a = &mut out[header..];
    long(a, 0, node);
    long(a, 8, meta.size);
    long(a, 16, meta.size.div_ceil(512));
    for i in 0..3 {
        long(a, 24 + 8 * i, meta.modified.tv_sec as u64);
        word(a, 48 + 4 * i, meta.modified.tv_nsec as u32);
    }
    word(a, 60, meta.mode as u32);
    word(
        a,
        64,
        if meta.mode & 0o170000 == 0o040000 {
            2
        } else {
            1
        },
    );
    a[68..76].copy_from_slice(&meta.owner);
    word(a, 80, 4096);
    out
}

pub(super) fn opened(handle: FuseHandleId, file: bool) -> Vec<u8> {
    let mut out = vec![0; 16];
    long(&mut out, 0, handle.as_raw());
    // FOPEN_DIRECT_IO for regular files. Read the pinned descriptor even
    // when the host has edited the file since the guest opened it.
    word(&mut out, 8, u32::from(file));
    out
}

pub(super) fn dirent(
    out: &mut Vec<u8>,
    size: usize,
    next: u64,
    node: u64,
    mode: u16,
    name: &[u8],
) -> bool {
    let start = out.len();
    let end = start + (24 + name.len()).next_multiple_of(8);
    if end > size {
        return false;
    }
    out.resize(end, 0);
    long(out, start, node);
    long(out, start + 8, next);
    word(out, start + 16, name.len() as u32);
    word(out, start + 20, u32::from(mode >> 12));
    out[start + 24..start + 24 + name.len()].copy_from_slice(name);
    true
}
