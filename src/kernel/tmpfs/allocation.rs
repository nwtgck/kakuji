//! File size, reserved pages and the immutable image extent are distinct.
//! A hole in the image must keep hiding the original bytes after remapping.
use std::ops::Range;

use super::{
    EIO, ENOSPC, EPERM, FileContents, FileIdentity, PAGE_SIZE, SEAL_GROW, SharedFile, TempNode,
    inotify, wall_time,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::kernel) enum AllocationMode {
    Extend,
    KeepSize,
    PunchHole,
}

impl AllocationMode {
    pub(in crate::kernel) fn parse(flags: u32) -> Option<Self> {
        match flags {
            0 => Some(Self::Extend),
            1 => Some(Self::KeepSize),
            3 => Some(Self::PunchHole), // PUNCH_HOLE requires KEEP_SIZE
            _ => None,
        }
    }
}

impl TempNode {
    pub(in crate::kernel) fn allocate_range(
        &self,
        identity: FileIdentity<'_>,
        mode: AllocationMode,
        range: Range<usize>,
    ) -> Result<(), i32> {
        if self.mounted.is_some() {
            // Truncating a host file would not reserve the requested space.
            return Err(95);
        }
        let mut contents = self.bytes.as_ref().ok_or(19)?.borrow_mut();
        let old_charge = contents.writable_len();
        let FileContents::Shared(file) = &mut *contents else {
            return Err(95);
        };
        if mode == AllocationMode::PunchHole {
            if self.write_sealed() {
                return Err(EPERM);
            }
            file.punch(range)?;
        } else {
            if range.end > file.len && self.seals().unwrap_or_default() & SEAL_GROW != 0 {
                return Err(EPERM);
            }
            if mode == AllocationMode::Extend {
                self.check_growth(file.len, range.end)?;
            }
            let pages = range.start / PAGE_SIZE..range.end.div_ceil(PAGE_SIZE);
            let missing = pages.len() - file.pages.range(pages.clone()).count();
            if missing > file.memory.available_pages() {
                return Err(ENOSPC);
            }
            // Linux initializes an existing reservation when revisited by
            // fallocate. Only publish changes after all allocations succeed.
            let mut new_pages = file.missing_pages(pages.clone())?;
            for (index, entry) in &mut new_pages {
                entry.reserved = !file.image_page(*index);
            }
            for (_, entry) in file.pages.range_mut(pages) {
                entry.reserved = false;
            }
            file.pages.extend(new_pages);
            if mode == AllocationMode::Extend {
                file.len = file.len.max(range.end);
            }
        }
        self.account_resize(old_charge, contents.writable_len());
        if identity.uid != 0 {
            self.drop_setid(identity);
        }
        self.record_modification(wall_time());
        self.notify(inotify::MODIFY);
        Ok(())
    }
}

impl SharedFile {
    pub(super) fn image_page(&self, index: usize) -> bool {
        if index >= self.lower_len().div_ceil(PAGE_SIZE) {
            return false;
        }
        let next = self.holes.partition_point(|hole| hole.end <= index);
        self.holes.get(next).is_none_or(|hole| hole.start > index)
    }

    pub(super) fn allocated_pages(&self) -> usize {
        let lower = self.lower_len().div_ceil(PAGE_SIZE);
        if lower == 0 {
            return self.pages.len();
        }
        let mut count = lower + self.pages.range(lower..).count();
        for hole in &self.holes {
            let end = hole.end.min(lower);
            if hole.start < end {
                count -= end - hole.start - self.pages.range(hole.start..end).count();
            }
        }
        count
    }

    pub(super) fn seek(&self, offset: usize, data: bool) -> Option<usize> {
        let limit = self.len.div_ceil(PAGE_SIZE);
        let lower = self.lower_len().div_ceil(PAGE_SIZE);
        let mut index = offset / PAGE_SIZE;
        while index < limit {
            let next = self.holes.partition_point(|hole| hole.end <= index);
            let hole = self.holes.get(next);
            let image = index < lower && hole.is_none_or(|hole| hole.start > index);
            if (image || self.pages.get(&index).is_some_and(|entry| !entry.reserved)) == data {
                return Some(offset.max(index * PAGE_SIZE));
            }
            if image {
                index = hole.map_or(lower, |hole| hole.start.min(lower));
            } else if data {
                // Skip an arbitrarily large gap in a sparse file.
                let resume = hole.map_or(limit, |hole| hole.end);
                index = self
                    .pages
                    .range(index..)
                    .find(|(_, entry)| !entry.reserved)
                    .map_or(resume, |(&page, _)| page.min(resume));
            } else {
                index += 1;
            }
        }
        (!data).then_some(self.len)
    }

    fn punch(&mut self, range: Range<usize>) -> Result<(), i32> {
        let first = range.start / PAGE_SIZE;
        let last = (range.end - 1) / PAGE_SIZE;
        let full = range.start.div_ceil(PAGE_SIZE)..range.end / PAGE_SIZE;
        let mut edges = Vec::new();
        if !full.contains(&first) {
            edges.push(first);
        }
        if last != first && !full.contains(&last) {
            edges.push(last);
        }
        // Stage any private copies needed for the two partial pages before
        // modifying either. A hole in an already sparse area costs nothing.
        let mut missing = Vec::new();
        for &index in &edges {
            if self.image_page(index) && !self.pages.contains_key(&index) {
                missing.push((index, self.new_page(index)?));
            }
        }
        self.pages.extend(missing);
        for index in edges {
            if let Some(entry) = self.pages.get(&index) {
                let base = index * PAGE_SIZE;
                let start = range.start.saturating_sub(base);
                let end = (range.end - base).min(PAGE_SIZE);
                entry
                    .page
                    .write(start, &[0; PAGE_SIZE][start..end])
                    .map_err(|_| EIO)?;
            }
        }
        if full.is_empty() {
            return Ok(());
        }
        let image_end = full.end.min(self.lower_len().div_ceil(PAGE_SIZE));
        if full.start < image_end {
            self.hide_image(full.start..image_end);
        }
        if self.pages.range(full.clone()).next().is_some() {
            let mut tail = self.pages.split_off(&full.end);
            drop(self.pages.split_off(&full.start));
            self.pages.append(&mut tail);
            self.memory.revise_mappings();
        }
        Ok(())
    }

    // Keep disjoint page intervals so punching a large image file takes
    // space proportional to the number of holes, not their lengths.
    fn hide_image(&mut self, mut range: Range<usize>) {
        let start = self.holes.partition_point(|hole| hole.end < range.start);
        let end = self.holes.partition_point(|hole| hole.start <= range.end);
        if start < end {
            range.start = range.start.min(self.holes[start].start);
            range.end = range.end.max(self.holes[end - 1].end);
        }
        self.holes.splice(start..end, [range]);
    }
}

#[test]
fn reservations_respect_the_guest_budget_and_release_pages() -> Result<(), i32> {
    use super::{SharedMemory, TmpFs};
    use crate::guest::memory_budget::MemoryBudget;

    let budget = MemoryBudget::new((PAGE_SIZE * 2) as u64);
    let memory = SharedMemory::with_budget(budget.clone());
    let mut fs = TmpFs::default();
    let node = fs.memfd(Vec::new(), (0, 0), true)?;
    node.share(&memory)?;
    let allocate = |mode, range| node.allocate_range(FileIdentity::ROOT, mode, range);
    allocate(AllocationMode::KeepSize, 0..PAGE_SIZE)?;
    assert_eq!(budget.used(), PAGE_SIZE as u64);
    assert_eq!(
        allocate(AllocationMode::Extend, 0..3 * PAGE_SIZE),
        Err(ENOSPC)
    );
    assert_eq!(node.content_size(), Ok(0));
    assert_eq!(budget.used(), PAGE_SIZE as u64);
    allocate(AllocationMode::Extend, 0..2 * PAGE_SIZE)?;
    assert_eq!(budget.used(), budget.capacity());
    allocate(AllocationMode::PunchHole, 0..PAGE_SIZE)?;
    assert_eq!(budget.used(), PAGE_SIZE as u64);
    node.truncate(FileIdentity::ROOT, 0)?;
    assert_eq!(budget.used(), 0);
    Ok(())
}
