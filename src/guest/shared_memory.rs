use std::cell::{Cell, RefCell};
use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::rc::Rc;

use rustix::fs::{FallocateFlags, fallocate};

pub(crate) const CAPACITY: u64 = 64 * 1024 * 1024;
pub(crate) const PAGE_SIZE: usize = 4096;

pub(crate) struct SharedMemory {
    file: File,
    next: Cell<u64>,
    free: RefCell<Vec<(u64, bool)>>,
    revision: Cell<u64>,
}

impl SharedMemory {
    pub(crate) fn new(file: File) -> Rc<Self> {
        Rc::new(Self {
            file,
            next: Cell::new(0),
            free: RefCell::default(),
            revision: Cell::new(0),
        })
    }

    pub(crate) fn allocate(self: &Rc<Self>) -> rustix::io::Result<Rc<SharedPage>> {
        let recycled = self.free.borrow_mut().pop();
        let offset = match recycled {
            Some((offset, cleared)) => {
                if !cleared && self.file.write_all_at(&[0; PAGE_SIZE], offset).is_err() {
                    self.free.borrow_mut().push((offset, false));
                    return Err(rustix::io::Errno::IO);
                }
                offset
            }
            None => {
                let offset = self.next.get();
                let next = offset + PAGE_SIZE as u64;
                if next > CAPACITY {
                    return Err(rustix::io::Errno::NOSPC);
                }
                self.next.set(next);
                offset
            }
        };
        Ok(Rc::new(SharedPage {
            memory: self.clone(),
            offset,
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
}

impl SharedPage {
    pub(crate) fn offset(&self) -> u64 {
        self.offset
    }

    pub(crate) fn revision(&self) -> u64 {
        self.memory.revision()
    }

    pub(crate) fn read(&self, start: usize, bytes: &mut [u8]) -> std::io::Result<()> {
        debug_assert!(start <= PAGE_SIZE && bytes.len() <= PAGE_SIZE - start);
        self.memory
            .file
            .read_exact_at(bytes, self.offset + start as u64)
    }

    pub(crate) fn write(&self, start: usize, bytes: &[u8]) -> std::io::Result<()> {
        debug_assert!(start <= PAGE_SIZE && bytes.len() <= PAGE_SIZE - start);
        self.memory
            .file
            .write_all_at(bytes, self.offset + start as u64)
    }
}

impl Drop for SharedPage {
    fn drop(&mut self) {
        let cleared = fallocate(
            &self.memory.file,
            FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
            self.offset,
            PAGE_SIZE as u64,
        )
        .is_ok();
        self.memory.free.borrow_mut().push((self.offset, cleared));
    }
}
