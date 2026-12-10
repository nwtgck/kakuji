use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

use anyhow::{Context as _, ensure};

pub(super) const PAGE: usize = 4096;
const PAGE_SIZE: u64 = PAGE as u64;
pub(super) const USER_END: u64 = 1 << 48;
pub(super) const READ: u64 = 1;
pub(super) const WRITE: u64 = 2;
pub(super) const EXECUTE: u64 = 4;
pub(super) const MAP_PRIVATE: u64 = 2;
pub(super) const MAP_FIXED: u64 = 0x10;
pub(super) const MAP_FIXED_NOREPLACE: u64 = 0x100000;
pub(super) const VM_ACCESS: u64 = READ | WRITE | EXECUTE;
pub(super) const VM_MAY_ACCESS: u64 = VM_ACCESS << 4;
pub(super) const VM_GROWSDOWN: u64 = 1 << 8;

const DEFAULT_MAP_BASE: u64 = 0x2000_0000;
const MAX_MAPPED_PAGES: usize = 16384;
const FIXED_PRIVATE: u64 = MAP_PRIVATE | MAP_FIXED;
const FIXED_NEW_PRIVATE: u64 = MAP_PRIVATE | MAP_FIXED_NOREPLACE;

#[derive(Debug, thiserror::Error)]
pub(super) enum MapError {
    #[error("Invalid guest mapping")]
    Invalid,
    #[error("Guest mapping already exists")]
    Exists,
    #[error("Guest mapping exceeds the probe address-space limit")]
    Limit,
}

impl MapError {
    pub fn errno(&self) -> u64 {
        match self {
            Self::Invalid => -22i64 as u64,
            Self::Exists => -17i64 as u64,
            Self::Limit => -12i64 as u64,
        }
    }
}

#[derive(Clone)]
enum Backing<'a> {
    Zero,
    File(&'a [u8], u64),
    Private(Arc<[u8; PAGE]>),
}

#[derive(Clone)]
struct Page<'a> {
    flags: u64,
    backing: Backing<'a>,
    mapping: u64,
}

impl Page<'_> {
    fn bytes(&self) -> anyhow::Result<&[u8]> {
        Ok(match &self.backing {
            Backing::Zero => &[],
            Backing::File(bytes, offset) => {
                let start = usize::try_from(*offset)?;
                ensure!(
                    start < bytes.len(),
                    "Access to a mapped page beyond the end of the guest file"
                );
                let end = start.saturating_add(PAGE).min(bytes.len());
                &bytes[start..end]
            }
            Backing::Private(bytes) => bytes.as_slice(),
        })
    }

    fn clear(&mut self, range: Range<usize>) -> anyhow::Result<()> {
        ensure!(self.flags & WRITE != 0, "Guest mapping is not writable");
        if self.bytes()?.len() > range.start {
            self.writable_bytes()?[range].fill(0);
        }
        Ok(())
    }

    fn writable_bytes(&mut self) -> anyhow::Result<&mut [u8; PAGE]> {
        ensure!(self.flags & WRITE != 0, "Guest mapping is not writable");
        if !matches!(self.backing, Backing::Private(_)) {
            let original = self.bytes()?;
            let mut copy = [0; PAGE];
            copy[..original.len()].copy_from_slice(original);
            self.backing = Backing::Private(Arc::new(copy));
        }
        let Backing::Private(bytes) = &mut self.backing else {
            unreachable!()
        };
        Ok(Arc::make_mut(bytes))
    }
}

#[derive(Clone, Default)]
pub(super) struct AddressSpace<'a> {
    pages: BTreeMap<u64, Page<'a>>,
    next_mapping: u64,
}

impl<'a> AddressSpace<'a> {
    pub fn range(start: u64, bytes: u64) -> Result<Range<u64>, MapError> {
        if start % PAGE_SIZE != 0 || bytes == 0 {
            return Err(MapError::Invalid);
        }
        let size = bytes
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(MapError::Limit)?;
        let end = start
            .checked_add(size)
            .filter(|&end| end <= USER_END)
            .ok_or(MapError::Limit)?;
        Ok(start..end)
    }

    pub fn map(
        &mut self,
        hint: u64,
        bytes: u64,
        prot: u64,
        flags: u64,
        file: Option<(&'a [u8], u64)>,
    ) -> Result<u64, MapError> {
        if prot & !VM_ACCESS != 0
            || !matches!(flags, MAP_PRIVATE | FIXED_PRIVATE | FIXED_NEW_PRIVATE)
        {
            return Err(MapError::Invalid);
        }
        let range = Self::range(hint, bytes)?;
        let range = if flags == MAP_PRIVATE {
            self.find_free(hint, bytes)?
        } else {
            range
        };
        if flags & MAP_FIXED_NOREPLACE != 0 && self.pages.range(range.clone()).next().is_some() {
            return Err(MapError::Exists);
        }
        self.install_mapping(range, prot | VM_MAY_ACCESS, file)
    }

    pub fn find_free(&self, hint: u64, bytes: u64) -> Result<Range<u64>, MapError> {
        let mut start = if hint == 0 { DEFAULT_MAP_BASE } else { hint };
        loop {
            let range = Self::range(start, bytes)?;
            match self.pages.range(range.clone()).next_back() {
                Some((&used, _)) => start = used + PAGE_SIZE,
                None => return Ok(range),
            }
        }
    }

    pub fn install_mapping(
        &mut self,
        range: Range<u64>,
        flags: u64,
        file: Option<(&'a [u8], u64)>,
    ) -> Result<u64, MapError> {
        let size = range
            .end
            .checked_sub(range.start)
            .ok_or(MapError::Invalid)?;
        if Self::range(range.start, size)? != range
            || file.is_some_and(|(_, offset)| {
                offset % PAGE_SIZE != 0 || offset.checked_add(size).is_none()
            })
        {
            return Err(MapError::Invalid);
        }
        let count = usize::try_from(size / PAGE_SIZE).map_err(|_| MapError::Limit)?;
        let replaced = self.pages.range(range.clone()).count();
        if count > MAX_MAPPED_PAGES - (self.pages.len() - replaced) {
            return Err(MapError::Limit);
        }
        let mapping = {
            let id = self.next_mapping;
            self.next_mapping = id.checked_add(1).ok_or(MapError::Limit)?;
            id
        };
        for start in range.clone().step_by(PAGE) {
            let backing = match file {
                Some((data, offset)) => Backing::File(data, offset + (start - range.start)),
                None => Backing::Zero,
            };
            self.pages.insert(
                start,
                Page {
                    flags,
                    backing,
                    mapping,
                },
            );
        }
        Ok(range.start)
    }

    pub fn unmap(&mut self, address: u64, bytes: u64) -> Result<(), MapError> {
        let range = Self::range(address, bytes)?;
        let mapped: Vec<_> = self.pages.range(range).map(|(&start, _)| start).collect();
        for start in mapped {
            self.pages.remove(&start);
        }
        Ok(())
    }

    pub fn protect(&mut self, range: Range<u64>, flags: u64) -> Result<(), MapError> {
        let size = range
            .end
            .checked_sub(range.start)
            .ok_or(MapError::Invalid)?;
        if Self::range(range.start, size)? != range {
            return Err(MapError::Invalid);
        }
        if self.pages.range(range.clone()).count() as u64 != size / PAGE_SIZE {
            return Err(MapError::Limit);
        }
        for (_, page) in self.pages.range_mut(range) {
            page.flags = flags;
        }
        Ok(())
    }

    pub fn clear_user(&mut self, mut address: u64, mut remaining: u64) -> u64 {
        while remaining != 0 {
            let start = address & !(PAGE_SIZE - 1);
            let offset = (address - start) as usize;
            let count = remaining.min((PAGE - offset) as u64);
            let Some(page) = self.pages.get_mut(&start) else {
                break;
            };
            if page.clear(offset..offset + count as usize).is_err() {
                break;
            }
            address += count;
            remaining -= count;
        }
        remaining
    }

    pub fn write(&mut self, mut address: u64, mut data: &[u8]) -> u64 {
        while !data.is_empty() {
            let start = address & !(PAGE_SIZE - 1);
            let offset = (address - start) as usize;
            let count = data.len().min(PAGE - offset);
            let Some(page) = self.pages.get_mut(&start) else {
                break;
            };
            let Ok(bytes) = page.writable_bytes() else {
                break;
            };
            bytes[offset..offset + count].copy_from_slice(&data[..count]);
            address += count as u64;
            data = &data[count..];
        }
        data.len() as u64
    }

    pub fn strnlen_user(&self, mut address: u64, mut limit: u64) -> u64 {
        let mut scanned = 0;
        while limit != 0 {
            let start = address & !(PAGE_SIZE - 1);
            let offset = (address - start) as usize;
            let count = limit.min((PAGE - offset) as u64) as usize;
            let Some(page) = self.pages.get(&start).filter(|page| page.flags & READ != 0) else {
                return 0;
            };
            let Ok(bytes) = page.bytes() else { return 0 };
            for i in offset..offset + count {
                if bytes.get(i).copied().unwrap_or(0) == 0 {
                    return scanned + (i - offset) as u64 + 1;
                }
            }
            address += count as u64;
            scanned += count as u64;
            limit -= count as u64;
        }
        scanned + 1
    }

    pub fn permissions(&self, address: u64) -> Option<u64> {
        self.pages
            .get(&(address & !(PAGE_SIZE - 1)))
            .map(|page| page.flags & VM_ACCESS)
    }

    pub fn materialize(&self, base: u64) -> anyhow::Result<[u8; PAGE]> {
        let page = self
            .pages
            .get(&base)
            .with_context(|| format!("Guest page is not mapped at {base:#x}"))?;
        let bytes = page.bytes()?;
        let mut image = [0; PAGE];
        image[..bytes.len()].copy_from_slice(bytes);
        Ok(image)
    }

    pub fn snapshot_resident_page(&mut self, base: u64, bytes: [u8; PAGE]) -> anyhow::Result<()> {
        let page = self
            .pages
            .get_mut(&base)
            .context("CPU snapshot included an unmapped page")?;
        let backed = page.bytes()?;
        if bytes[..backed.len()] != *backed || bytes[backed.len()..].iter().any(|&byte| byte != 0) {
            page.backing = Backing::Private(Arc::new(bytes));
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn executable_file_offset(&self, address: u64, file: &[u8]) -> Option<u64> {
        let base = address & !(PAGE_SIZE - 1);
        let page = self.pages.get(&base)?;
        match page.backing {
            Backing::File(bytes, offset)
                if page.flags & EXECUTE != 0 && std::ptr::eq(bytes, file) =>
            {
                let offset = offset + (address - base);
                (offset < bytes.len() as u64).then_some(offset)
            }
            _ => None,
        }
    }

    pub fn next_mapping(&self, start: u64, limit: u64) -> Option<(Range<u64>, u64)> {
        let start = start & !(PAGE_SIZE - 1);
        if start > limit {
            return None;
        }
        let (&at, page) = self.pages.range(start..=limit).next()?;
        let belongs = |other: &Page<'_>| other.mapping == page.mapping && other.flags == page.flags;
        let mut low = at;
        for (&previous, other) in self.pages.range(..at).rev() {
            if previous + PAGE_SIZE != low || !belongs(other) {
                break;
            }
            low = previous;
        }
        let mut high = at + PAGE_SIZE;
        for (&next, other) in self.pages.range(high..) {
            if next != high || !belongs(other) {
                break;
            }
            high += PAGE_SIZE;
        }
        Some((low..high, page.flags))
    }

    #[cfg(test)]
    pub fn read(&self, address: u64, size: usize) -> anyhow::Result<Vec<u8>> {
        let end = address
            .checked_add(u64::try_from(size)?)
            .context("Guest read overflow")?;
        let mut data = Vec::with_capacity(size);
        let mut cursor = address;
        while cursor < end {
            let start = cursor & !(PAGE_SIZE - 1);
            let page = self
                .pages
                .get(&start)
                .with_context(|| format!("Guest page is not mapped at {start:#x}"))?;
            ensure!(page.flags & READ != 0, "Guest mapping is not readable");
            let offset = (cursor - start) as usize;
            let count = (end - cursor).min((PAGE - offset) as u64) as usize;
            let available = page.bytes()?.get(offset..).unwrap_or(&[]);
            data.extend_from_slice(&available[..available.len().min(count)]);
            data.resize(data.len() + count.saturating_sub(available.len()), 0);
            cursor += count as u64;
        }
        Ok(data)
    }
}
