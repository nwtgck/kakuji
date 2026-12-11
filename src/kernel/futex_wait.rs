use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Instant;

// A shared futex names a byte in a backing inode, independent of its address
// in any of the processes mapping it.
pub(super) type SharedFutexKey = (u64, u64);

#[derive(Default)]
pub(super) struct SharedFutexes {
    waiters: RefCell<BTreeMap<SharedFutexKey, Vec<Rc<Waiter>>>>,
}

struct Waiter {
    bitset: u32,
    deadline: Option<Instant>,
    woken: Cell<bool>,
}

pub(super) struct SharedFutexWait {
    futexes: Rc<SharedFutexes>,
    key: SharedFutexKey,
    waiter: Rc<Waiter>,
}

impl SharedFutexes {
    pub(super) fn register(
        self: &Rc<Self>,
        key: SharedFutexKey,
        bitset: u32,
        deadline: Option<Instant>,
    ) -> SharedFutexWait {
        let waiter = Rc::new(Waiter {
            bitset,
            deadline,
            woken: Cell::new(false),
        });
        self.waiters
            .borrow_mut()
            .entry(key)
            .or_default()
            .push(Rc::clone(&waiter));
        SharedFutexWait {
            futexes: Rc::clone(self),
            key,
            waiter,
        }
    }

    pub(super) fn wake(&self, key: SharedFutexKey, bitset: u32, count: usize) -> u64 {
        let now = Instant::now();
        let mut woken = 0;
        self.retain(key, |waiter| {
            if waiter.deadline.is_some_and(|deadline| deadline <= now) {
                return false;
            }
            if woken < count && waiter.bitset & bitset != 0 {
                waiter.woken.set(true);
                woken += 1;
                return false;
            }
            true
        });
        woken as u64
    }

    fn retain(&self, key: SharedFutexKey, keep: impl FnMut(&Rc<Waiter>) -> bool) {
        let mut waiters = self.waiters.borrow_mut();
        if let std::collections::btree_map::Entry::Occupied(mut entry) = waiters.entry(key) {
            entry.get_mut().retain(keep);
            if entry.get().is_empty() {
                entry.remove();
            }
        }
    }
}

impl SharedFutexWait {
    pub(super) fn woken(&self) -> bool {
        self.waiter.woken.get()
    }
}

impl Drop for SharedFutexWait {
    fn drop(&mut self) {
        self.futexes
            .retain(self.key, |waiter| !Rc::ptr_eq(waiter, &self.waiter));
    }
}
