use std::cell::{Cell, Ref, RefCell};
use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::rc::Rc;

#[cfg(kakuji_kwemu)]
use rustix::fs::{FallocateFlags, fallocate};
use rustix::io::Errno;

use super::memory_budget::{MemoryBudget, Page};

pub(crate) const CAPACITY: u64 = 64 * 1024 * 1024;
pub(crate) const PAGE_SIZE: usize = 4096;

pub(crate) struct SharedMemory {
    file: Option<Rc<File>>,
    next: Cell<u64>,
    free: RefCell<Vec<(u64, bool)>>,
    revision: Cell<u64>,
    budget: Option<Rc<MemoryBudget>>,
}

impl SharedMemory {
    #[cfg(kakuji_kwemu)]
    pub(crate) fn new(file: File) -> Rc<Self> {
        Self::with_backing(Some(Rc::new(file)), None)
    }

    #[cfg(test)]
    pub(crate) fn in_memory() -> Rc<Self> {
        Self::with_backing(None, None)
    }

    pub(crate) fn with_budget(budget: Rc<MemoryBudget>) -> Rc<Self> {
        Self::with_backing(None, Some(budget))
    }

    pub(crate) fn is_memory_backed(&self) -> bool {
        self.file.is_none()
    }

    fn with_backing(file: Option<Rc<File>>, budget: Option<Rc<MemoryBudget>>) -> Rc<Self> {
        Rc::new(Self {
            file,
            next: Cell::new(0),
            free: RefCell::default(),
            revision: Cell::new(0),
            budget,
        })
    }

    pub(crate) fn available_pages(&self) -> usize {
        match &self.budget {
            Some(budget) => (budget.capacity() - budget.used()) as usize / PAGE_SIZE,
            None => (CAPACITY - self.next.get()) as usize / PAGE_SIZE + self.free.borrow().len(),
        }
    }

    pub(crate) fn allocate(self: &Rc<Self>) -> rustix::io::Result<Rc<SharedPage>> {
        let backing = match &self.file {
            Some(file) => Backing::File(file.clone()),
            None => Backing::Memory(Rc::new(MemoryPage::new(self.budget.as_ref())?)),
        };
        let recycled = self.free.borrow_mut().pop();
        let offset = match recycled {
            Some((offset, cleared)) => {
                if !cleared
                    && let Some(file) = &self.file
                    && file.write_all_at(&[0; PAGE_SIZE], offset).is_err()
                {
                    self.free.borrow_mut().push((offset, false));
                    return Err(rustix::io::Errno::IO);
                }
                offset
            }
            None => {
                let offset = self.next.get();
                let next = offset + PAGE_SIZE as u64;
                if next
                    > self
                        .budget
                        .as_ref()
                        .map_or(CAPACITY, |budget| budget.capacity())
                {
                    return Err(rustix::io::Errno::NOSPC);
                }
                self.next.set(next);
                offset
            }
        };
        Ok(Rc::new(SharedPage {
            memory: self.clone(),
            offset,
            backing,
        }))
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision.get()
    }

    pub(crate) fn revise_mappings(&self) {
        self.revision.set(self.revision.get().wrapping_add(1));
    }
}

pub(crate) struct SharedPage {
    memory: Rc<SharedMemory>,
    offset: u64,
    backing: Backing,
}

enum Backing {
    File(Rc<File>),
    Memory(Rc<MemoryPage>),
}

impl SharedPage {
    // A freshly allocated page can be filled from the immutable lower
    // image before it is mapped. Only subsequent guest writes dirty it.
    pub(crate) fn load_image(&mut self, bytes: &[u8; PAGE_SIZE]) -> std::io::Result<()> {
        match &self.backing {
            Backing::File(file) => file.write_all_at(bytes, self.offset),
            Backing::Memory(page) => {
                page.copy_bytes(0, bytes);
                Ok(())
            }
        }
    }

    pub(crate) fn offset(&self) -> u64 {
        self.offset
    }

    pub(crate) fn contents(&self) -> Option<&Rc<MemoryPage>> {
        match &self.backing {
            Backing::File(_) => None,
            Backing::Memory(page) => Some(page),
        }
    }

    pub(crate) fn revision(&self) -> u64 {
        self.memory.revision()
    }

    pub(crate) fn read(&self, start: usize, bytes: &mut [u8]) -> std::io::Result<()> {
        debug_assert!(start <= PAGE_SIZE && bytes.len() <= PAGE_SIZE - start);
        match &self.backing {
            Backing::File(file) => file.read_exact_at(bytes, self.offset + start as u64)?,
            Backing::Memory(page) => {
                bytes.copy_from_slice(&page.bytes()[start..start + bytes.len()]);
            }
        }
        Ok(())
    }

    pub(crate) fn write(&self, start: usize, bytes: &[u8]) -> std::io::Result<()> {
        debug_assert!(start <= PAGE_SIZE && bytes.len() <= PAGE_SIZE - start);
        match &self.backing {
            Backing::File(file) => file.write_all_at(bytes, self.offset + start as u64)?,
            Backing::Memory(page) => page.write(start, bytes),
        }
        Ok(())
    }
}

impl Drop for SharedPage {
    fn drop(&mut self) {
        let cleared = match &self.backing {
            #[cfg(kakuji_kwemu)]
            Backing::File(file) => fallocate(
                file.as_ref(),
                FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
                self.offset,
                PAGE_SIZE as u64,
            )
            .is_ok(),
            #[cfg(not(kakuji_kwemu))]
            Backing::File(_) => false,
            Backing::Memory(_) => true,
        };
        self.memory.free.borrow_mut().push((self.offset, cleared));
    }
}

pub(crate) struct MemoryPage {
    bytes: PageBytes,
    revision: Cell<u64>,
}

enum PageBytes {
    Heap(RefCell<Box<[u8; PAGE_SIZE]>>),
    Managed(Rc<Page>),
}

impl MemoryPage {
    fn new(budget: Option<&Rc<MemoryBudget>>) -> rustix::io::Result<Self> {
        let bytes = match budget {
            Some(budget) => PageBytes::Managed(
                budget
                    .allocate(&[0; PAGE_SIZE])
                    .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::NOMEM))?,
            ),
            None => PageBytes::Heap(RefCell::new(Box::new([0; PAGE_SIZE]))),
        };
        Ok(Self {
            bytes,
            revision: Cell::new(0),
        })
    }

    pub(crate) fn bytes(&self) -> Ref<'_, [u8; PAGE_SIZE]> {
        match &self.bytes {
            PageBytes::Heap(bytes) => Ref::map(bytes.borrow(), Box::as_ref),
            PageBytes::Managed(page) => page.bytes(),
        }
    }

    pub(crate) fn write_revision(&self) -> u64 {
        self.revision.get()
    }

    pub(crate) fn write(&self, start: usize, bytes: &[u8]) {
        self.copy_bytes(start, bytes);
        self.revision.set(self.revision.get().wrapping_add(1));
    }

    fn copy_bytes(&self, start: usize, bytes: &[u8]) {
        match &self.bytes {
            PageBytes::Heap(page) => {
                page.borrow_mut()[start..start + bytes.len()].copy_from_slice(bytes)
            }
            PageBytes::Managed(page) => page.write(start, bytes),
        }
    }
}
