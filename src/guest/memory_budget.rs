use std::cell::{Cell, Ref, RefCell};
use std::collections::BTreeMap;
use std::io;
use std::rc::{Rc, Weak};

use memmap2::MmapMut;

use super::shared_memory::PAGE_SIZE;

const SLAB_PAGES: usize = 64;

pub(crate) struct MemoryBudget {
    pages: u64,
    used: Cell<u64>,
    released: Cell<u64>,
    next_slab: Cell<u64>,
    available: RefCell<BTreeMap<u64, Weak<Slab>>>,
}

struct Slab {
    id: u64,
    bytes: RefCell<MmapMut>,
    free: RefCell<Vec<usize>>,
}

pub(crate) struct Page {
    budget: Rc<MemoryBudget>,
    slab: Rc<Slab>,
    offset: usize,
}

impl MemoryBudget {
    pub(crate) fn new(bytes: u64) -> Rc<Self> {
        Rc::new(Self {
            pages: bytes / PAGE_SIZE as u64,
            used: Cell::new(0),
            released: Cell::new(0),
            next_slab: Cell::new(0),
            available: RefCell::default(),
        })
    }

    pub(crate) fn capacity(&self) -> u64 {
        self.pages * PAGE_SIZE as u64
    }

    pub(crate) fn used(&self) -> u64 {
        self.used.get() * PAGE_SIZE as u64
    }

    pub(crate) fn released_pages(&self) -> u64 {
        self.released.get()
    }

    pub(crate) fn allocate(self: &Rc<Self>, bytes: &[u8; PAGE_SIZE]) -> io::Result<Rc<Page>> {
        if self.used.get() >= self.pages {
            return Err(io::Error::from_raw_os_error(12)); // ENOMEM
        }
        let mut available = self.available.borrow_mut();
        let slab = loop {
            match available.pop_first() {
                Some((_, slab)) => {
                    if let Some(slab) = slab.upgrade() {
                        break slab;
                    }
                }
                None => {
                    let id = self.next_slab.get();
                    let map = MmapMut::map_anon(SLAB_PAGES * PAGE_SIZE)?;
                    self.next_slab.set(id + 1);
                    break Rc::new(Slab {
                        id,
                        bytes: RefCell::new(map),
                        free: RefCell::new((0..SLAB_PAGES).rev().collect()),
                    });
                }
            }
        };
        let mut free = slab.free.borrow_mut();
        let offset = free.pop().expect("slab has free pages") * PAGE_SIZE;
        if !free.is_empty() {
            available.insert(slab.id, Rc::downgrade(&slab));
        }
        drop(free);
        slab.bytes.borrow_mut()[offset..offset + PAGE_SIZE].copy_from_slice(bytes);
        self.used.set(self.used.get() + 1);
        Ok(Rc::new(Page {
            budget: self.clone(),
            slab,
            offset,
        }))
    }
}

impl Page {
    #[inline]
    pub(crate) fn bytes(&self) -> Ref<'_, [u8; PAGE_SIZE]> {
        Ref::map(self.slab.bytes.borrow(), |bytes| {
            bytes[self.offset..self.offset + PAGE_SIZE]
                .try_into()
                .expect("page in slab")
        })
    }

    #[inline(always)]
    pub(crate) fn copy_for_write(page: &mut Rc<Self>) -> io::Result<()> {
        if Rc::strong_count(page) > 1 {
            *page = page.duplicate()?;
        }
        Ok(())
    }

    #[cold]
    fn duplicate(&self) -> io::Result<Rc<Self>> {
        // Copy out before the allocator borrows this slab for another slot.
        let bytes = *self.bytes();
        self.budget.allocate(&bytes)
    }

    #[inline(always)]
    pub(crate) fn write(&self, offset: usize, bytes: &[u8]) {
        let mut slab = self.slab.bytes.borrow_mut();
        let page = &mut slab[self.offset..self.offset + PAGE_SIZE];
        page[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        self.budget.used.set(self.budget.used.get() - 1);
        self.budget
            .released
            .set(self.budget.released.get().wrapping_add(1));
        let mut free = self.slab.free.borrow_mut();
        let was_full = free.is_empty();
        free.push(self.offset / PAGE_SIZE);
        let mut available = self.budget.available.borrow_mut();
        if free.len() == SLAB_PAGES {
            // Only live pages own the mapping. An empty slab is unmapped here.
            available.remove(&self.slab.id);
        } else if was_full {
            available.insert(self.slab.id, Rc::downgrade(&self.slab));
        }
    }
}

// Combine small guest kernel allocations before accounting for whole pages.
// No backing pages are needed here: the caller already owns the Rust storage.
#[derive(Default)]
pub(crate) struct Reservation {
    budget: Option<Rc<MemoryBudget>>,
    pages: Cell<u64>,
}

impl Reservation {
    pub(crate) fn new(budget: Rc<MemoryBudget>) -> Self {
        Self {
            budget: Some(budget),
            pages: Cell::new(0),
        }
    }

    pub(crate) fn resize(&self, bytes: usize) -> bool {
        let Some(budget) = &self.budget else {
            return true;
        };
        let pages = bytes.div_ceil(PAGE_SIZE) as u64;
        let previous = self.pages.get();
        let remaining = budget.used.get() - previous;
        if pages > budget.pages - remaining {
            return false;
        }
        if pages < previous {
            budget
                .released
                .set(budget.released.get().wrapping_add(previous - pages));
        }
        budget.used.set(remaining + pages);
        self.pages.set(pages);
        true
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.resize(0);
    }
}
