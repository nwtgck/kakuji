use std::collections::BTreeMap;
use std::ops::Range;
use std::rc::Rc;

use super::{EXECUTE, PAGE};
use crate::guest::shared_memory::MemoryPage;

const HOT_PAGES: usize = 128;

pub(super) struct Page {
    pub(super) permissions: u64,
    pub(super) contents: Contents,
}

pub(super) enum Contents {
    Private(Box<[u8; PAGE]>),
    Shared(Rc<MemoryPage>),
}

impl Page {
    fn is_private(&self) -> bool {
        matches!(self.contents, Contents::Private(_))
    }

    pub(super) fn with_bytes<T>(&self, read: impl FnOnce(&[u8; PAGE]) -> T) -> T {
        match &self.contents {
            Contents::Private(bytes) => read(bytes),
            Contents::Shared(page) => read(&page.bytes()),
        }
    }

    pub(super) fn write(&mut self, start: usize, bytes: &[u8]) {
        match &mut self.contents {
            Contents::Private(page) => page[start..start + bytes.len()].copy_from_slice(bytes),
            Contents::Shared(page) => page.write(start, bytes),
        }
    }
}

struct Slot {
    base: u64,
    page: Page,
}

pub(super) struct Pages {
    hot: Box<[Option<Slot>]>,
    cold: BTreeMap<u64, Page>,
    private: usize,
}

impl Pages {
    pub(super) fn new() -> Self {
        Self {
            hot: std::iter::repeat_with(|| None).take(HOT_PAGES).collect(),
            cold: BTreeMap::new(),
            private: 0,
        }
    }

    pub(super) fn clear(&mut self) {
        self.hot.iter_mut().for_each(|slot| *slot = None);
        self.cold.clear();
        self.private = 0;
    }

    pub(super) fn len(&self) -> usize {
        self.hot.iter().flatten().count() + self.cold.len()
    }

    pub(super) fn private_len(&self) -> usize {
        self.private
    }

    pub(super) fn insert(&mut self, base: u64, page: Page) {
        self.private += usize::from(page.is_private());
        self.cold.insert(base, page);
    }

    pub(super) fn get(&mut self, base: u64) -> Option<&mut Page> {
        let number = base / PAGE as u64;
        let index = (number ^ (number >> 8) ^ (number >> 16)) as usize & (HOT_PAGES - 1);
        let slot = &mut self.hot[index];
        if !slot.as_ref().is_some_and(|entry| entry.base == base) {
            // Move the box between the two lookups without copying the page data.
            let page = self.cold.remove(&base)?;
            if let Some(old) = slot.replace(Slot { base, page }) {
                self.cold.insert(old.base, old.page);
            }
        }
        slot.as_mut().map(|entry| &mut entry.page)
    }

    pub(super) fn remove_range(&mut self, range: Range<u64>) -> bool {
        let mut removed = self.cold.split_off(&range.start);
        self.cold.extend(removed.split_off(&range.end));
        let mut executable = false;
        let mut account_for = |page: &Page| {
            executable |= page.permissions & EXECUTE != 0;
            self.private -= usize::from(page.is_private());
        };
        removed.values().for_each(&mut account_for);
        for slot in &mut self.hot {
            if let Some(entry) = slot.as_ref()
                && range.contains(&entry.base)
            {
                account_for(&entry.page);
                *slot = None;
            }
        }
        executable
    }

    pub(super) fn protect(&mut self, range: Range<u64>, permissions: u64) -> bool {
        let hot = self
            .hot
            .iter_mut()
            .flatten()
            .filter(|entry| range.contains(&entry.base))
            .map(|entry| &mut entry.page);
        let cold = self.cold.range_mut(range.clone()).map(|(_, page)| page);
        let mut executable_changed = false;
        for page in hot.chain(cold) {
            executable_changed |= (page.permissions ^ permissions) & EXECUTE != 0;
            page.permissions = permissions;
        }
        executable_changed
    }
}
