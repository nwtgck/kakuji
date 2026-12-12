#[cfg(test)]
mod test;

use std::collections::BTreeMap;
use std::ops::Range;
use std::rc::Rc;

use super::{EXECUTE, PAGE, WRITE};
use crate::guest::memory_budget::Page as ManagedPage;
use crate::guest::shared_memory::MemoryPage;

const HOT_PAGES: usize = 512;

pub(super) struct Page {
    pub(super) permissions: u64,
    pub(super) contents: Contents,
}

pub(super) enum Contents {
    Private(Box<[u8; PAGE]>),
    Managed(Rc<ManagedPage>),
    Shared(Rc<MemoryPage>),
}

impl Page {
    fn is_private(&self) -> bool {
        !matches!(self.contents, Contents::Shared(_))
    }

    #[inline(always)]
    pub(super) fn with_bytes<T>(&self, read: impl FnOnce(&[u8; PAGE]) -> T) -> T {
        match &self.contents {
            Contents::Private(bytes) => read(bytes),
            Contents::Managed(page) => read(&page.bytes()),
            Contents::Shared(page) => read(&page.bytes()),
        }
    }

    #[inline(always)]
    pub(super) fn prepare_write(&mut self) -> std::io::Result<()> {
        if let Contents::Managed(page) = &mut self.contents {
            ManagedPage::copy_for_write(page)?;
        }
        Ok(())
    }

    #[inline(always)]
    pub(super) fn write(&mut self, start: usize, bytes: &[u8]) {
        match &mut self.contents {
            Contents::Private(page) => page[start..start + bytes.len()].copy_from_slice(bytes),
            Contents::Managed(page) => page.write(start, bytes),
            Contents::Shared(page) => page.write(start, bytes),
        }
    }
}

struct CachedPage {
    page: Option<Page>,
    base: u64,
    index: usize,
}

impl CachedPage {
    const EMPTY: Self = Self {
        page: None,
        base: u64::MAX,
        index: usize::MAX,
    };
}

pub(super) struct Pages {
    // Each mapped page lives either here or at its index in pages. Moving it
    // into the cache keeps the common lookup to one array and never adds a
    // reference that would trigger a copy on the next write.
    hot: Box<[CachedPage; HOT_PAGES]>,
    mapped: BTreeMap<u64, usize>,
    pages: Vec<Option<Page>>,
    free: Vec<usize>,
    private: usize,
}

impl Pages {
    pub(super) fn new() -> Self {
        Self {
            hot: Box::new([CachedPage::EMPTY; HOT_PAGES]),
            mapped: BTreeMap::new(),
            pages: Vec::new(),
            free: Vec::new(),
            private: 0,
        }
    }

    pub(super) fn clear(&mut self) {
        self.hot.fill_with(|| CachedPage::EMPTY);
        self.mapped.clear();
        self.pages = Vec::new();
        self.free = Vec::new();
        self.private = 0;
    }

    pub(super) fn len(&self) -> usize {
        self.mapped.len()
    }

    pub(super) fn private_len(&self) -> usize {
        self.private
    }

    pub(super) fn insert(&mut self, base: u64, page: Page) {
        self.private += usize::from(page.is_private());
        let index = if let Some(index) = self.free.pop() {
            self.pages[index] = Some(page);
            index
        } else {
            let index = self.pages.len();
            self.pages.push(Some(page));
            index
        };
        self.mapped.insert(base, index);
    }

    pub(super) fn get(&mut self, base: u64) -> Option<&mut Page> {
        let slot = cache_slot(base);
        if self.hot[slot].base != base {
            return self.get_cold(base);
        }
        self.hot[slot].page.as_mut()
    }

    #[cold]
    fn get_cold(&mut self, base: u64) -> Option<&mut Page> {
        let index = *self.mapped.get(&base)?;
        let entry = &mut self.hot[cache_slot(base)];
        if let Some(old) = entry.page.take() {
            self.pages[entry.index] = Some(old);
        }
        entry.base = base;
        entry.index = index;
        entry.page = self.pages[index].take();
        entry.page.as_mut()
    }

    pub(super) fn remove_range(&mut self, range: Range<u64>) -> bool {
        let removed: Vec<_> = self
            .mapped
            .range(range)
            .map(|(&base, &index)| (base, index))
            .collect();
        let mut executable = false;
        for (base, index) in removed {
            self.mapped.remove(&base);
            let entry = &mut self.hot[cache_slot(base)];
            let page = if entry.base == base {
                std::mem::replace(entry, CachedPage::EMPTY).page
            } else {
                self.pages[index].take()
            }
            .expect("mapped page");
            executable |= page.permissions & EXECUTE != 0;
            self.private -= usize::from(page.is_private());
            self.free.push(index);
        }
        executable
    }

    pub(super) fn protect(&mut self, range: Range<u64>, permissions: u64) -> bool {
        let mut executable_changed = false;
        for (&base, &index) in self.mapped.range(range) {
            let entry = &mut self.hot[cache_slot(base)];
            let page = if entry.base == base {
                entry.page.as_mut()
            } else {
                self.pages[index].as_mut()
            }
            .expect("mapped page");
            executable_changed |= (page.permissions | permissions) & EXECUTE != 0
                && (page.permissions ^ permissions) & (EXECUTE | WRITE) != 0;
            page.permissions = permissions;
        }
        executable_changed
    }
}

fn cache_slot(base: u64) -> usize {
    let number = base / PAGE as u64;
    (number ^ (number >> 9) ^ (number >> 18)) as usize & (HOT_PAGES - 1)
}
