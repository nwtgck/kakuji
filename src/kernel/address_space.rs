use crate::diagnostic::Required as _;
use crate::diagnostic::{bail, ensure};
use crate::kernel::{KernelError, KernelResult};
use std::collections::BTreeMap;
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

#[cfg(test)]
use anyhow::Context as _;

use crate::guest::memory_budget::{MemoryBudget, Page};
#[cfg(test)]
use crate::image::FileData;
use crate::image::FileReadError;

use super::run::FileState;
use super::sysv_shm::{Attachment, Segment};
use super::tmpfs::{FileShrink, TempNode, WritableMapping};
use super::{FileSource, guest_bind::Binding};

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
pub(super) const VM_LOCKED: u64 = 1 << 13;
pub(super) const VM_SHARED: u64 = 1 << 3;
pub(super) const VM_MAYSHARE: u64 = 1 << 7;

const DEFAULT_MAP_BASE: u64 = 0x2000_0000;
const MAX_PRIVATE_PAGES: usize = 16384;
pub(super) const PRIVATE_MEMORY_LIMIT: u64 = (MAX_PRIVATE_PAGES * PAGE) as u64;
const FIXED_PRIVATE: u64 = MAP_PRIVATE | MAP_FIXED;
const FIXED_NEW_PRIVATE: u64 = MAP_PRIVATE | MAP_FIXED_NOREPLACE;

// Linux arm64 grants read access on writable pages. Keep the requested
// VMA flags unchanged for mprotect, /proc and mapping comparisons.
pub(super) fn page_permissions(flags: u64) -> u64 {
    let access = flags & VM_ACCESS;
    if access & WRITE != 0 {
        access | READ
    } else {
        access
    }
}

// A page-aligned span can be valid arithmetic even when it includes holes
// or runs past the guest address space. Each operation decides how to
// handle those pages and whether an empty span is a no-op.
#[derive(Debug, thiserror::Error)]
pub(super) enum SpanError {
    #[error("Unaligned guest address")]
    Unaligned,
    #[error("Empty guest page span")]
    Empty,
    #[error("Guest page span overflow")]
    Overflow,
}

// Deliberately no From<MapError> for KernelError. Callers decide how
// to deliver the mapping failure to the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum MapError {
    #[error("Invalid guest mapping")]
    Invalid,
    #[error("Guest mapping already exists")]
    Exists,
    #[error("Guest mapping limit reached")]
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

// A page fault, a speculative read and a syscall copying user memory
// handle these failures differently. Do not convert PageError to KernelError.
#[derive(Debug, thiserror::Error)]
pub(super) enum PageError {
    #[error("The mapped page lies beyond the end of the guest file")]
    BeyondEof,
    #[error("Guest memory budget exhausted")]
    OutOfMemory,
    #[error("Reading a mapped guest file")]
    Backing(#[source] std::io::Error),
    #[error("Allocating guest memory")]
    Allocation(#[source] std::io::Error),
    #[error(transparent)]
    Internal(KernelError),
}

impl From<crate::diagnostic::DiagnosticError> for PageError {
    fn from(error: crate::diagnostic::DiagnosticError) -> Self {
        Self::Internal(KernelError::Diagnostic(error))
    }
}

#[derive(Clone)]
enum Backing<'a> {
    Private(FileSource<'a>),
    Shared {
        node: Rc<TempNode>,
        _writable: Option<Rc<WritableMapping>>,
        attachment: Option<Rc<Attachment>>,
    },
}

#[derive(Clone)]
struct Mapping<'a> {
    end: u64,
    flags: u64,
    file: Option<(Backing<'a>, u64)>,
    // Keep the open description across splits, remaps and fork even when
    // every descriptor has closed. POSIX locks still end on close.
    description: Option<Rc<FileState>>,
    binding: Binding,
    id: u64,
}

pub(super) struct VmArea<'a> {
    pub range: Range<u64>,
    pub flags: u64,
    pub offset: u64,
    pub node: Option<&'a Rc<TempNode>>,
    pub binding: &'a Binding,
    pub name: MappingName,
}

pub(super) enum MappingName {
    Anonymous,
    File,
    SharedZero,
    SysV(i32),
}

#[derive(Clone)]
enum PrivatePage {
    Heap(Arc<[u8; PAGE]>),
    Managed(Rc<Page>),
}

#[derive(Default)]
pub(super) struct VmPages {
    pub(super) total: u64,
    pub(super) data: u64,
    pub(super) stack: u64,
    pub(super) locked: u64,
}

#[derive(Clone, Default)]
pub(super) struct AddressSpace<'a> {
    // PR_SET_DUMPABLE is shared by guest threads and copied on fork.
    // Kakuji never changes host dump policy or writes host core files.
    pub(super) dump_restricted: bool,
    mappings: BTreeMap<u64, Mapping<'a>>,
    private_pages: BTreeMap<u64, PrivatePage>,
    next_mapping: u64,
    budget: Option<Rc<MemoryBudget>>,
}

impl<'a> AddressSpace<'a> {
    pub(super) fn with_budget(budget: Option<Rc<MemoryBudget>>) -> Self {
        Self {
            budget,
            ..Self::default()
        }
    }

    pub(super) fn allocation_error(&self, error: std::io::Error) -> PageError {
        if error.kind() == std::io::ErrorKind::OutOfMemory
            && self
                .budget
                .as_ref()
                .is_some_and(|budget| budget.used() == budget.capacity())
        {
            PageError::OutOfMemory
        } else {
            PageError::Allocation(error)
        }
    }

    pub(super) fn file_page_error(&self, errno: i32) -> PageError {
        let error = std::io::Error::from_raw_os_error(errno);
        if error.kind() == std::io::ErrorKind::OutOfMemory {
            self.allocation_error(error)
        } else {
            PageError::Backing(error)
        }
    }

    pub(super) fn managed_page(&self, base: u64) -> Result<Option<Rc<Page>>, PageError> {
        let Some(budget) = &self.budget else {
            return Ok(None);
        };
        if let Some(PrivatePage::Managed(page)) = self.private_pages.get(&base) {
            return Ok(Some(page.clone()));
        }
        budget
            .allocate(&self.materialize(base)?)
            .map(Some)
            .map_err(|error| self.allocation_error(error))
    }

    pub(super) fn snapshot_managed_page(&mut self, base: u64, page: Rc<Page>) {
        self.private_pages.insert(base, PrivatePage::Managed(page));
    }

    // A resident managed page already has an owner in the CPU. Retaining a
    // second reference here would force a copy on the next private write.
    pub(super) fn release_managed_snapshot(&mut self, base: u64) -> bool {
        debug_assert!(self.has_budget());
        self.private_pages.remove(&base).is_some()
    }

    pub(super) fn has_budget(&self) -> bool {
        self.budget.is_some()
    }

    // Prefaulting is optional. Leave room for demand faults and bound the
    // time spent servicing a single request between scheduler ticks.
    pub(super) fn prefetch_limit(&self) -> usize {
        const BATCH: u64 = 64;
        self.budget.as_ref().map_or(0, |budget| {
            let free = budget.capacity() - budget.used();
            (free / PAGE_SIZE / 16).min(BATCH) as usize
        })
    }

    // Query only guest-owned state. In particular, do not probe a host
    // mount or a tar file to infer which pages the host has cached.
    pub(super) fn page_cached(&self, base: u64) -> Option<bool> {
        let (start, mapping) = self.mapping_at(base)?;
        if self.private_pages.contains_key(&base) {
            return Some(true);
        }
        Some(match &mapping.file {
            Some((
                Backing::Shared { node, .. } | Backing::Private(FileSource::Temporary(node)),
                offset,
            )) => node.page_cached(offset + (base - start)),
            _ => false,
        })
    }

    // Keep the guest mount, not a pathname which can change after mmap.
    pub(super) fn bind_mapping(&mut self, base: u64, binding: &Binding) {
        if binding.mount_id().is_some()
            && let Some(mapping) = self.mappings.get_mut(&base)
        {
            mapping.binding = binding.clone();
        }
    }

    pub(super) fn areas(&self) -> impl DoubleEndedIterator<Item = VmArea<'_>> {
        self.mappings.iter().map(|(&base, mapping)| {
            let (node, offset, name) = match &mapping.file {
                Some((
                    Backing::Shared {
                        node, attachment, ..
                    },
                    offset,
                )) => {
                    let name = match attachment {
                        Some(attached) => MappingName::SysV(attached.key()),
                        None if mapping.description.is_none() => MappingName::SharedZero,
                        None => MappingName::File,
                    };
                    (Some(node), *offset, name)
                }
                Some((Backing::Private(FileSource::Temporary(node)), offset)) => {
                    (Some(node), *offset, MappingName::File)
                }
                // Internal stubs and redirected input have no guest pathname.
                Some((Backing::Private(FileSource::Image(_)), _)) | None => {
                    (None, 0, MappingName::Anonymous)
                }
            };
            VmArea {
                range: base..mapping.end,
                flags: mapping.flags,
                offset,
                node,
                binding: &mapping.binding,
                name,
            }
        })
    }

    // Only scan the guest's VMAs when a procfs reader asks for the totals.
    pub(super) fn page_counts(&self) -> VmPages {
        let mut counts = VmPages::default();
        for (&base, mapping) in &self.mappings {
            let pages = (mapping.end - base) / PAGE_SIZE;
            counts.total += pages;
            if mapping.flags & VM_GROWSDOWN != 0 {
                counts.stack += pages;
            } else if mapping.flags & (WRITE | VM_SHARED) == WRITE {
                counts.data += pages;
            }
            if mapping.flags & VM_LOCKED != 0 {
                counts.locked += pages;
            }
        }
        counts
    }

    pub(super) fn file_backed(&self, address: u64) -> bool {
        self.mapping_at(address)
            .is_some_and(|(_, mapping)| mapping.file.is_some())
    }

    pub(super) fn page_span(start: u64, bytes: u64) -> Result<Range<u64>, SpanError> {
        if !start.is_multiple_of(PAGE_SIZE) {
            return Err(SpanError::Unaligned);
        }
        if bytes == 0 {
            return Err(SpanError::Empty);
        }
        let size = bytes
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(SpanError::Overflow)?;
        let end = start.checked_add(size).ok_or(SpanError::Overflow)?;
        Ok(start..end)
    }

    pub fn range(start: u64, bytes: u64) -> Result<Range<u64>, MapError> {
        match Self::page_span(start, bytes) {
            Ok(range) if range.end <= USER_END => Ok(range),
            Ok(_) | Err(SpanError::Overflow) => Err(MapError::Limit),
            Err(SpanError::Unaligned | SpanError::Empty) => Err(MapError::Invalid),
        }
    }

    fn mapping_at(&self, address: u64) -> Option<(u64, &Mapping<'a>)> {
        let (&start, mapping) = self.mappings.range(..=address).next_back()?;
        (address < mapping.end).then_some((start, mapping))
    }

    fn last_overlap(&self, range: &Range<u64>) -> Option<&Mapping<'a>> {
        let (_, mapping) = self.mappings.range(..range.end).next_back()?;
        (mapping.end > range.start).then_some(mapping)
    }

    fn split_at(&mut self, address: u64) {
        let Some((&start, mapping)) = self.mappings.range_mut(..address).next_back() else {
            return;
        };
        if address >= mapping.end {
            return;
        }
        let mut right = mapping.clone();
        if let Some((_, offset)) = &mut right.file {
            *offset += address - start;
        }
        mapping.end = address;
        self.mappings.insert(address, right);
    }

    pub fn map(
        &mut self,
        hint: u64,
        bytes: u64,
        prot: u64,
        flags: u64,
        file: Option<(FileSource<'a>, u64)>,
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
        if flags & MAP_FIXED_NOREPLACE != 0 && self.last_overlap(&range).is_some() {
            return Err(MapError::Exists);
        }
        self.install_mapping(range, prot | VM_MAY_ACCESS, file, None)
    }

    pub fn find_free(&self, hint: u64, bytes: u64) -> Result<Range<u64>, MapError> {
        let mut start = if hint == 0 { DEFAULT_MAP_BASE } else { hint };
        loop {
            let range = Self::range(start, bytes)?;
            match self.last_overlap(&range) {
                Some(mapping) => start = mapping.end,
                None => return Ok(range),
            }
        }
    }

    pub fn install_mapping(
        &mut self,
        range: Range<u64>,
        flags: u64,
        file: Option<(FileSource<'a>, u64)>,
        description: Option<Rc<FileState>>,
    ) -> Result<u64, MapError> {
        if let Some((FileSource::Temporary(node), _)) = &file {
            node.mark_private_mapping();
        }
        self.install(
            range,
            flags,
            file.map(|(data, offset)| (Backing::Private(data), offset)),
            description,
        )
    }

    pub(super) fn install_shared_mapping(
        &mut self,
        range: Range<u64>,
        flags: u64,
        file: Rc<TempNode>,
        offset: u64,
        description: Option<Rc<FileState>>,
    ) -> Result<u64, MapError> {
        let writable = if flags & (WRITE << 4) != 0 {
            file.writable_mapping()
        } else {
            None
        };
        let backing = Backing::Shared {
            node: file,
            _writable: writable,
            attachment: None,
        };
        self.install(range, flags, Some((backing, offset)), description)
    }

    pub(super) fn attach_shared_segment(
        &mut self,
        address: u64,
        permissions: u64,
        replace: bool,
        segment: &Rc<Segment>,
        pid: u32,
    ) -> Result<Range<u64>, MapError> {
        let range = if address == 0 {
            self.find_free(0, segment.size)?
        } else {
            AddressSpace::range(address, segment.size)?
        };
        if !replace && self.last_overlap(&range).is_some() {
            return Err(MapError::Invalid);
        }
        let mut allowed = READ | EXECUTE;
        if permissions & WRITE != 0 {
            allowed |= WRITE;
        }
        let flags = permissions | (allowed << 4) | VM_SHARED | VM_MAYSHARE;
        let backing = Backing::Shared {
            node: segment.node.clone(),
            _writable: None,
            attachment: Some(segment.attach(range.start, pid)),
        };
        self.install(range.clone(), flags, Some((backing, 0)), None)?;
        Ok(range)
    }

    pub(super) fn detach_shared_segment(&mut self, base: u64) -> Vec<Range<u64>> {
        // Fragments retain the original mapping ID after mprotect and munmap.
        let mut fragments = self.mappings.range(base..).filter(|(_, mapping)| {
            matches!(
                &mapping.file,
                Some((Backing::Shared { attachment: Some(attachment), .. }, _))
                    if attachment.base == base
            )
        });
        let Some((&start, mapping)) = fragments.next() else {
            return Vec::new();
        };
        let id = mapping.id;
        let mut ranges = vec![start..mapping.end];
        ranges.extend(
            fragments
                .filter_map(|(&start, mapping)| (mapping.id == id).then_some(start..mapping.end)),
        );
        for range in &ranges {
            self.mappings.remove(&range.start);
            self.remove_private_pages(range.clone());
        }
        ranges
    }

    pub(super) fn fork(&self, pid: u32) -> Self {
        let mut child = self.clone();
        let mut inherited = BTreeMap::new();
        for mapping in child.mappings.values_mut() {
            if let Some((
                Backing::Shared {
                    attachment: Some(attachment),
                    ..
                },
                _,
            )) = &mut mapping.file
            {
                *attachment = inherited
                    .entry(mapping.id)
                    .or_insert_with(|| attachment.inherit(pid))
                    .clone();
            }
        }
        child
    }

    pub(super) fn same_vfork_page(&self, child: &Self, base: u64) -> bool {
        let (Some((_, before)), Some((_, after))) = (self.mapping_at(base), child.mapping_at(base))
        else {
            return false;
        };
        // The child started from a clone of this address space. Splitting a
        // mapping preserves its ID and offsets; replacing it assigns a new ID.
        if before.id != after.id
            || before.flags != after.flags
            || matches!(before.file, Some((Backing::Shared { .. }, _)))
        {
            return false;
        }
        match (
            self.private_pages.get(&base),
            child.private_pages.get(&base),
        ) {
            // A mutable file may have changed underneath a clean mapping.
            // A private snapshot held by both tasks already pins its bytes.
            (None, None) => !matches!(
                before.file,
                Some((Backing::Private(FileSource::Temporary(_)), _))
            ),
            (Some(PrivatePage::Heap(before)), Some(PrivatePage::Heap(after))) => {
                Arc::ptr_eq(before, after)
            }
            (Some(PrivatePage::Managed(before)), Some(PrivatePage::Managed(after))) => {
                Rc::ptr_eq(before, after)
            }
            _ => false,
        }
    }

    fn install(
        &mut self,
        range: Range<u64>,
        flags: u64,
        file: Option<(Backing<'a>, u64)>,
        description: Option<Rc<FileState>>,
    ) -> Result<u64, MapError> {
        let size = range
            .end
            .checked_sub(range.start)
            .ok_or(MapError::Invalid)?;
        if Self::range(range.start, size)? != range
            || file.as_ref().is_some_and(|&(_, offset)| {
                offset % PAGE_SIZE != 0 || offset.checked_add(size).is_none()
            })
        {
            return Err(MapError::Invalid);
        }
        let id = self.next_mapping;
        self.next_mapping = id.checked_add(1).ok_or(MapError::Limit)?;
        if self.last_overlap(&range).is_some() {
            self.remove_mappings(range.clone());
        }
        self.mappings.insert(
            range.start,
            Mapping {
                end: range.end,
                flags,
                file,
                description,
                binding: Binding::default(),
                id,
            },
        );
        Ok(range.start)
    }

    pub fn unmap(&mut self, address: u64, bytes: u64) -> Result<(), MapError> {
        let range = Self::range(address, bytes)?;
        self.remove_mappings(range);
        Ok(())
    }

    pub(super) fn extend_mapping(&mut self, end: u64, new_end: u64) -> bool {
        if new_end > USER_END || new_end <= end || self.last_overlap(&(end..new_end)).is_some() {
            return false;
        }
        let Some((&base, mapping)) = self.mappings.range_mut(..end).next_back() else {
            return false;
        };
        if mapping.end != end
            || mapping
                .file
                .as_ref()
                .is_some_and(|(_, offset)| offset.checked_add(new_end - base).is_none())
        {
            return false;
        }
        mapping.end = new_end;
        true
    }

    // Linux has checked the VMA boundaries. The target may replace an
    // unrelated mapping. Validate all offsets before changing either range.
    pub(super) fn move_mapping(
        &mut self,
        source: Range<u64>,
        target: Range<u64>,
        keep_source: bool,
    ) -> Result<(), MapError> {
        if source.start > source.end
            || source.end > USER_END
            || !source.start.is_multiple_of(PAGE_SIZE)
            || !source.end.is_multiple_of(PAGE_SIZE)
            || source.start < target.end && target.start < source.end
        {
            return Err(MapError::Invalid);
        }
        let (base, mapping) = self.mapping_at(source.start).ok_or(MapError::Invalid)?;
        let flags = mapping.flags;
        let mut file = mapping.file.clone();
        if let Some((backing, offset)) = &mut file {
            *offset = offset
                .checked_add(source.start - base)
                .ok_or(MapError::Invalid)?;
            if let Backing::Shared {
                attachment: Some(attachment),
                ..
            } = backing
            {
                let origin = target.start.checked_sub(*offset).ok_or(MapError::Invalid)?;
                *attachment = attachment.relocated(origin);
            }
        }
        let binding = mapping.binding.clone();
        self.install(target.clone(), flags, file, mapping.description.clone())?;
        self.bind_mapping(target.start, &binding);
        let retained = (source.end - source.start).min(target.end - target.start);
        let pages: Vec<_> = self
            .private_pages
            .range(source.start..source.start + retained)
            .map(|(&base, _)| base)
            .collect();
        for base in pages {
            if let Some(page) = self.private_pages.remove(&base) {
                self.private_pages
                    .insert(target.start + (base - source.start), page);
            }
        }
        if !keep_source && !source.is_empty() {
            self.remove_mappings(source);
        }
        Ok(())
    }

    fn remove_mappings(&mut self, range: Range<u64>) {
        self.split_at(range.start);
        self.split_at(range.end);
        let starts: Vec<_> = self
            .mappings
            .range(range.clone())
            .map(|(&start, _)| start)
            .collect();
        for start in starts {
            self.mappings.remove(&start);
        }
        self.remove_private_pages(range);
    }

    fn remove_private_pages(&mut self, range: Range<u64>) {
        let pages: Vec<_> = self
            .private_pages
            .range(range)
            .map(|(&base, _)| base)
            .collect();
        for base in pages {
            self.private_pages.remove(&base);
        }
    }

    pub(super) fn covers(&self, range: &Range<u64>) -> bool {
        let mut cursor = range.start;
        while cursor < range.end {
            let Some((_, mapping)) = self.mapping_at(cursor) else {
                break;
            };
            cursor = mapping.end;
        }
        cursor >= range.end
    }

    pub fn discard(&mut self, range: Range<u64>) -> bool {
        let covered = self.covers(&range);
        self.remove_private_pages(range);
        covered
    }

    pub fn protect(&mut self, range: Range<u64>, flags: u64) -> Result<(), MapError> {
        let size = range
            .end
            .checked_sub(range.start)
            .ok_or(MapError::Invalid)?;
        if Self::range(range.start, size)? != range {
            return Err(MapError::Invalid);
        }
        let mut cursor = range.start;
        while cursor < range.end {
            let (_, mapping) = self.mapping_at(cursor).ok_or(MapError::Limit)?;
            cursor = mapping.end;
        }
        self.split_at(range.start);
        self.split_at(range.end);
        for (_, mapping) in self.mappings.range_mut(range) {
            mapping.flags = flags;
        }
        Ok(())
    }

    fn write_private(&mut self, base: u64, offset: usize, bytes: &[u8]) -> Result<(), PageError> {
        if !self.private_pages.contains_key(&base) {
            let page = if let Some(page) = self.managed_page(base)? {
                PrivatePage::Managed(page)
            } else {
                if self.private_pages.len() >= MAX_PRIVATE_PAGES {
                    return Err(PageError::OutOfMemory);
                }
                PrivatePage::Heap(Arc::new(self.materialize(base)?))
            };
            self.private_pages.insert(base, page);
        }
        match self
            .private_pages
            .get_mut(&base)
            .or_invariant("Missing private guest page")?
        {
            PrivatePage::Heap(page) => {
                Arc::make_mut(page)[offset..offset + bytes.len()].copy_from_slice(bytes)
            }
            PrivatePage::Managed(page) => {
                if let Err(error) = Page::copy_for_write(page) {
                    return Err(self.allocation_error(error));
                }
                page.write(offset, bytes);
            }
        }
        Ok(())
    }

    pub fn clear_user(&mut self, mut address: u64, mut remaining: u64) -> KernelResult<u64> {
        while remaining != 0 {
            let base = address & !(PAGE_SIZE - 1);
            let offset = (address - base) as usize;
            let count = remaining.min((PAGE - offset) as u64);
            let Some((start, mapping)) = self.mapping_at(base) else {
                break;
            };
            if mapping.flags & WRITE == 0 {
                break;
            }
            let clear = if self.private_pages.contains_key(&base) {
                true
            } else {
                match &mapping.file {
                    Some((Backing::Private(source), file_offset)) => {
                        let at = file_offset + (base - start);
                        let Ok(len) = source.len() else {
                            // Like a failed page read, leave the rest uncleared.
                            break;
                        };
                        if at >= len {
                            break;
                        }
                        len - at > offset as u64
                    }
                    Some((Backing::Shared { .. }, _)) => true,
                    None => false,
                }
            };
            if clear && self.write(address, &[0; PAGE][..count as usize])? != 0 {
                break;
            }
            address += count;
            remaining -= count;
        }
        Ok(remaining)
    }

    // Like copy_to_user, return the byte count that could not be copied.
    pub fn write(&mut self, mut address: u64, mut data: &[u8]) -> KernelResult<u64> {
        while !data.is_empty() {
            let base = address & !(PAGE_SIZE - 1);
            let offset = (address - base) as usize;
            let count = data.len().min(PAGE - offset);
            if !self
                .permissions(base)
                .is_some_and(|flags| flags & WRITE != 0)
            {
                break;
            }
            if let Some((node, file_offset)) = self.shared_mapping(base) {
                let Ok(page) = node.shared_page(file_offset) else {
                    break;
                };
                if page.write(offset, &data[..count]).is_err() {
                    break;
                }
                if self.has_file_description(base) {
                    node.mapped_write();
                }
            } else {
                match self.write_private(base, offset, &data[..count]) {
                    Ok(()) => {}
                    Err(PageError::BeyondEof | PageError::Backing(_) | PageError::OutOfMemory) => {
                        break;
                    }
                    Err(PageError::Allocation(error)) => return Err(KernelError::Io(error)),
                    Err(PageError::Internal(error)) => return Err(error),
                }
            }
            address += count as u64;
            data = &data[count..];
        }
        Ok(data.len() as u64)
    }

    pub fn strnlen_user(&self, mut address: u64, mut limit: u64) -> KernelResult<u64> {
        let mut scanned = 0;
        while limit != 0 {
            let base = address & !(PAGE_SIZE - 1);
            let offset = (address - base) as usize;
            let count = limit.min((PAGE - offset) as u64) as usize;
            if !self
                .permissions(base)
                .is_some_and(|flags| flags & READ != 0)
            {
                return Ok(0);
            }
            let bytes = match self.materialize(base) {
                Ok(bytes) => bytes,
                Err(PageError::BeyondEof | PageError::Backing(_) | PageError::OutOfMemory) => {
                    return Ok(0);
                }
                Err(PageError::Allocation(error)) => return Err(KernelError::Io(error)),
                Err(PageError::Internal(error)) => return Err(error),
            };
            if let Some(end) = bytes[offset..offset + count]
                .iter()
                .position(|&byte| byte == 0)
            {
                return Ok(scanned + end as u64 + 1);
            }
            address += count as u64;
            scanned += count as u64;
            limit -= count as u64;
        }
        Ok(scanned + 1)
    }

    pub fn permissions(&self, address: u64) -> Option<u64> {
        self.mapping_at(address)
            .map(|(_, mapping)| page_permissions(mapping.flags))
    }

    pub(super) fn clean_private_file(&self, base: u64) -> Option<(&Rc<TempNode>, u64)> {
        let (start, mapping) = self.mapping_at(base)?;
        let (Backing::Private(FileSource::Temporary(node)), offset) = mapping.file.as_ref()? else {
            return None;
        };
        (!self.private_pages.contains_key(&base)).then(|| (node, offset + (base - start)))
    }

    // Return the affected ranges and whether each starts with a partial
    // file page. The partial page keeps any private copy made by a write.
    pub(super) fn shrink_private_file(&mut self, shrink: FileShrink) -> Vec<(Range<u64>, bool)> {
        let mut affected = Vec::new();
        for (&start, mapping) in &self.mappings {
            let Some((Backing::Private(FileSource::Temporary(node)), offset)) = &mapping.file
            else {
                continue;
            };
            if node.lock_key() != shrink.key {
                continue;
            }
            let keep = shrink.size.saturating_sub(*offset);
            if keep >= mapping.end - start {
                continue;
            }
            let first = start + keep / PAGE_SIZE * PAGE_SIZE;
            affected.push((first..mapping.end, !keep.is_multiple_of(PAGE_SIZE)));
        }
        for (range, partial) in &affected {
            let discard = range.start + u64::from(*partial) * PAGE_SIZE;
            self.remove_private_pages(discard..range.end);
        }
        affected
    }

    // Anonymous mappings and System V segments use shared pages too, but
    // only a mapped file has an open description and visible timestamps.
    pub(super) fn has_file_description(&self, base: u64) -> bool {
        self.mapping_at(base)
            .is_some_and(|(_, mapping)| mapping.description.is_some())
    }

    pub(super) fn shared_mapping(&self, base: u64) -> Option<(&Rc<TempNode>, u64)> {
        let (start, mapping) = self.mapping_at(base)?;
        let (Backing::Shared { node, .. }, offset) = mapping.file.as_ref()? else {
            return None;
        };
        Some((node, offset + (base - start)))
    }

    pub fn materialize(&self, base: u64) -> Result<[u8; PAGE], PageError> {
        ensure!(
            base.is_multiple_of(PAGE_SIZE),
            "Unaligned guest page address"
        );
        let Some((start, mapping)) = self.mapping_at(base) else {
            return Err(PageError::Internal(KernelError::UnmappedPage(base)));
        };
        if let Some(bytes) = self.private_pages.get(&base) {
            return Ok(match bytes {
                PrivatePage::Heap(bytes) => **bytes,
                PrivatePage::Managed(page) => *page.bytes(),
            });
        }
        let mut page = [0; PAGE];
        if let Some((data, offset)) = &mapping.file {
            let offset = offset + (base - start);
            match data {
                Backing::Private(FileSource::Image(data)) => {
                    match data.read_at(offset, &mut page) {
                        Ok(0) => return Err(PageError::BeyondEof),
                        Ok(_) => {}
                        Err(FileReadError::Io(error)) => return Err(PageError::Backing(error)),
                        Err(FileReadError::InvalidOffset) => bail!("Image file offset overflow"),
                    }
                }
                Backing::Private(FileSource::Temporary(node)) => {
                    let count = node
                        .read_at(offset, &mut page)
                        .map_err(|errno| self.file_page_error(errno))?;
                    if count == 0 {
                        return Err(PageError::BeyondEof);
                    }
                }
                Backing::Shared { node, .. } => {
                    if node.past_end(offset) {
                        return Err(PageError::BeyondEof);
                    }
                    node.read_mapped_page(offset, &mut page)
                        .map_err(|errno| self.file_page_error(errno))?;
                }
            }
        }
        Ok(page)
    }

    pub fn snapshot_resident_page(&mut self, base: u64, bytes: [u8; PAGE]) -> KernelResult<()> {
        // Truncation must invalidate resident pages before the next snapshot.
        let keep = match self.materialize(base) {
            Ok(original) => original != bytes,
            // The CPU already has these bytes. If comparison fails, keep
            // them instead of losing the resident page during a switch.
            Err(PageError::Backing(_)) => true,
            Err(PageError::BeyondEof) => bail!("Resident guest page {base:#x} lies beyond EOF"),
            Err(PageError::Allocation(error)) => return Err(KernelError::Io(error)),
            Err(PageError::Internal(error)) => return Err(error),
            Err(PageError::OutOfMemory) => bail!("Guest memory exhausted during page snapshot"),
        };
        if keep {
            ensure!(
                self.private_pages.contains_key(&base)
                    || self.private_pages.len() < MAX_PRIVATE_PAGES,
                "Guest private page limit reached"
            );
            self.private_pages
                .insert(base, PrivatePage::Heap(Arc::new(bytes)));
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn executable_file_offset(&self, address: u64, file: &[u8]) -> Option<u64> {
        let (start, mapping) = self.mapping_at(address)?;
        if self
            .private_pages
            .contains_key(&(address & !(PAGE_SIZE - 1)))
        {
            return None;
        }
        let (Backing::Private(FileSource::Image(FileData::Bytes(bytes))), offset) =
            mapping.file.as_ref()?
        else {
            return None;
        };
        let offset = offset + (address - start);
        (mapping.flags & EXECUTE != 0 && std::ptr::eq(*bytes, file) && offset < bytes.len() as u64)
            .then_some(offset)
    }

    pub fn next_mapping(&self, start: u64, limit: u64) -> Option<(Range<u64>, u64)> {
        let start = start & !(PAGE_SIZE - 1);
        if start > limit {
            return None;
        }
        let (at, mapping) = self.mapping_at(start).or_else(|| {
            self.mappings
                .range(start..=limit)
                .next()
                .map(|(&at, mapping)| (at, mapping))
        })?;
        let belongs = |other: &Mapping<'_>| other.id == mapping.id && other.flags == mapping.flags;
        let mut low = at;
        for (&previous, other) in self.mappings.range(..at).rev() {
            if other.end != low || !belongs(other) {
                break;
            }
            low = previous;
        }
        let mut high = mapping.end;
        for (&next, other) in self.mappings.range(high..) {
            if next != high || !belongs(other) {
                break;
            }
            high = other.end;
        }
        Some((low..high, mapping.flags))
    }

    #[cfg(test)]
    pub fn read(&self, address: u64, size: usize) -> anyhow::Result<Vec<u8>> {
        let end = address
            .checked_add(u64::try_from(size)?)
            .or_invariant("Guest read overflow")?;
        let mut data = Vec::with_capacity(size);
        let mut cursor = address;
        while cursor < end {
            let base = cursor & !(PAGE_SIZE - 1);
            ensure!(
                self.permissions(base)
                    .is_some_and(|flags| flags & READ != 0),
                "Guest mapping is not readable at {base:#x}"
            );
            let offset = (cursor - base) as usize;
            let count = (end - cursor).min((PAGE - offset) as u64) as usize;
            let page = self.materialize(base)?;
            data.extend_from_slice(&page[offset..offset + count]);
            cursor += count as u64;
        }
        Ok(data)
    }
}

#[test]
fn a_short_user_copy_preserves_only_successful_pages() -> anyhow::Result<()> {
    let budget = MemoryBudget::new(PAGE_SIZE);
    let mut vm = AddressSpace::with_budget(Some(budget.clone()));
    let base = vm.map(0, 2 * PAGE_SIZE, READ | WRITE, MAP_PRIVATE, None)?;
    let boundary = base + PAGE_SIZE;
    assert_eq!(vm.write(boundary - 2, b"abcd")?, 2);
    assert_eq!(vm.read(boundary - 2, 4)?, b"ab\0\0");
    assert_eq!(budget.used(), PAGE_SIZE);
    vm.unmap(base, PAGE_SIZE)?;
    assert_eq!(budget.used(), 0);
    assert_eq!(vm.write(boundary, b"cd")?, 0);
    assert_eq!(vm.read(boundary, 2)?, b"cd");
    assert_eq!(vm.strnlen_user(boundary, 4)?, 3);
    assert_eq!(vm.strnlen_user(base, 4)?, 0);
    Ok(())
}

#[test]
fn failed_image_comparison_keeps_a_resident_snapshot() -> anyhow::Result<()> {
    let file = std::cell::RefCell::new(tempfile::tempfile()?);
    let data = FileData::File {
        source: &file,
        offset: 0,
        len: PAGE_SIZE,
    };
    let mut vm = AddressSpace::default();
    let base = vm.map(
        0,
        PAGE_SIZE,
        READ | WRITE,
        MAP_PRIVATE,
        Some((FileSource::Image(data), 0)),
    )?;
    assert_eq!(vm.strnlen_user(base, PAGE_SIZE)?, 0);
    assert_eq!(vm.write(base, b"xy")?, 2);
    let mut resident = [0; PAGE];
    resident[..2].copy_from_slice(b"ab");
    vm.snapshot_resident_page(base, resident)?;
    assert_eq!(vm.read(base, 3)?, b"ab\0");
    assert_eq!(vm.strnlen_user(base, PAGE_SIZE)?, 3);
    Ok(())
}

#[test]
fn vfork_reuse_requires_an_unchanged_mapping_and_snapshot() -> anyhow::Result<()> {
    let mut parent = AddressSpace::default();
    let base = parent.map(0, 4 * PAGE_SIZE, READ | WRITE, MAP_PRIVATE, None)?;
    let second = base + PAGE_SIZE;
    let third = second + PAGE_SIZE;
    let fourth = third + PAGE_SIZE;
    assert_eq!(parent.write(base, &[1])?, 0);
    assert_eq!(parent.write(second, &[2])?, 0);

    let mut child = parent.clone();
    assert_eq!(child.write(second, &[3])?, 0);
    child
        .protect(third..fourth, READ | VM_MAY_ACCESS)
        .expect("protect test pages");
    child.map(fourth, PAGE_SIZE, READ | WRITE, FIXED_PRIVATE, None)?;
    assert!(parent.same_vfork_page(&child, base));
    assert!(!parent.same_vfork_page(&child, second));
    assert!(!parent.same_vfork_page(&child, third));
    assert!(!parent.same_vfork_page(&child, fourth));
    Ok(())
}

#[test]
fn vfork_reuses_only_identical_private_snapshots_of_mutable_files() -> anyhow::Result<()> {
    use super::credentials::FileIdentity;
    let file = super::tmpfs::TmpFs::default()
        .memfd(Vec::new(), (0, 0), false)
        .map_err(std::io::Error::from_raw_os_error)?;
    file.write_at(FileIdentity::ROOT, 0, b"a")
        .map_err(std::io::Error::from_raw_os_error)?;
    let mut parent = AddressSpace::with_budget(Some(MemoryBudget::new(8 * PAGE_SIZE)));
    let base = parent.map(
        0,
        PAGE_SIZE,
        READ | WRITE,
        MAP_PRIVATE,
        Some((FileSource::Temporary(file.clone()), 0)),
    )?;
    assert!(!parent.same_vfork_page(&parent.clone(), base));
    let snapshot = parent.managed_page(base)?.context("missing managed page")?;
    parent.snapshot_managed_page(base, snapshot);
    let mut child = parent.clone();
    file.write_at(FileIdentity::ROOT, 0, b"b")
        .map_err(std::io::Error::from_raw_os_error)?;
    assert!(parent.same_vfork_page(&child, base));
    assert_eq!(child.materialize(base)?[0], b'a');
    assert_eq!(child.write(base, b"c")?, 0);
    assert!(!parent.same_vfork_page(&child, base));
    assert_eq!(parent.materialize(base)?[0], b'a');
    assert_eq!(child.materialize(base)?[0], b'c');
    Ok(())
}

#[test]
fn large_file_mapping_reads_by_range_and_preserves_offsets_after_splitting() -> anyhow::Result<()> {
    use std::cell::RefCell;
    use std::io::Write as _;

    let mut file = tempfile::tempfile()?;
    file.write_all(b"prefix")?;
    file.write_all(&[1; PAGE])?;
    file.write_all(&[2; PAGE])?;
    file.write_all(&[3; 3])?;
    file.write_all(b"outside the file extent")?;
    let file = RefCell::new(file);
    let data = FileData::File {
        source: &file,
        offset: 6,
        len: 2 * PAGE_SIZE + 3,
    };

    let mut vm = AddressSpace::default();
    let length = 256 * 1024 * 1024;
    let base = vm.map(
        0,
        length,
        READ | WRITE,
        MAP_PRIVATE,
        Some((FileSource::Image(data), 0)),
    )?;
    assert_eq!(vm.mappings.len(), 1);
    assert!(vm.private_pages.is_empty());

    let second = base + PAGE_SIZE;
    let third = second + PAGE_SIZE;
    vm.protect(second..third, READ | VM_MAY_ACCESS)
        .expect("protect test pages");
    assert_eq!(vm.materialize(second)?, [2; PAGE]);
    assert_eq!(&vm.materialize(third)?[..4], &[3, 3, 3, 0]);
    assert_eq!(vm.write(second, &[7])?, 1);
    assert_eq!(vm.write(base, &[7])?, 0);
    assert_eq!(vm.private_pages.len(), 1);

    vm.unmap(second, PAGE_SIZE)?;
    assert!(vm.permissions(second).is_none());
    assert_eq!(vm.materialize(third)?[0], 3);
    vm.map(base, PAGE_SIZE, READ, MAP_PRIVATE | MAP_FIXED, None)?;
    assert_eq!(vm.materialize(base)?, [0; PAGE]);
    assert!(vm.private_pages.is_empty());
    Ok(())
}
