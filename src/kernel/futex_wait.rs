use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Instant;

// A requeue can cross between a private mapping and a shared mapping. Both
// kinds of keys live in the same guest-local table so the waiter can move
// without restarting the syscall or changing its timeout.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum FutexKey {
    Private { space: u64, address: u64 },
    Shared { inode: u64, offset: u64 },
}

#[derive(Default)]
pub(super) struct Futexes {
    next_space: Cell<u64>,
    waiters: RefCell<BTreeMap<FutexKey, Vec<Rc<Waiter>>>>,
}

struct Waiter {
    bitset: u32,
    deadline: Option<Instant>,
    // None means the waiter was removed by a wake, not a timeout.
    key: Cell<Option<FutexKey>>,
    index: u8,
    winner: Option<Rc<Cell<Option<u8>>>>,
}

pub(super) struct FutexWait {
    futexes: Rc<Futexes>,
    entries: Entries,
}

enum Entries {
    One(Rc<Waiter>),
    Vector(Box<[Rc<Waiter>]>),
}

impl Waiter {
    fn pending(&self, now: Instant) -> bool {
        self.deadline.is_none_or(|deadline| deadline > now)
            && self
                .winner
                .as_ref()
                .is_none_or(|winner| winner.get().is_none())
    }

    fn wake(&self) {
        self.key.set(None);
        if let Some(winner) = &self.winner {
            winner.set(Some(self.index));
        }
    }
}

impl Futexes {
    // A requeued waiter can outlive the process that supplied its new
    // private key. Never derive it from a recyclable allocation address.
    pub(super) fn new_space(&self) -> u64 {
        let id = self.next_space.get();
        self.next_space.set(id + 1);
        id
    }

    pub(super) fn register(
        self: &Rc<Self>,
        key: FutexKey,
        bitset: u32,
        deadline: Option<Instant>,
    ) -> FutexWait {
        let waiter = Rc::new(Waiter {
            bitset,
            deadline,
            key: Cell::new(Some(key)),
            index: 0,
            winner: None,
        });
        self.waiters
            .borrow_mut()
            .entry(key)
            .or_default()
            .push(Rc::clone(&waiter));
        FutexWait {
            futexes: Rc::clone(self),
            entries: Entries::One(waiter),
        }
    }

    // Linux validates the entire vector before any waiter is published.
    // Claiming one index immediately makes its siblings ineligible for
    // wake or requeue, even before the waiting thread is scheduled again.
    pub(super) fn register_vector(
        self: &Rc<Self>,
        keys: &[FutexKey],
        deadline: Option<Instant>,
    ) -> FutexWait {
        debug_assert!((1..=128).contains(&keys.len()));
        let winner = Rc::new(Cell::new(None));
        let mut queues = self.waiters.borrow_mut();
        let waiters = keys
            .iter()
            .enumerate()
            .map(|(index, &key)| {
                let waiter = Rc::new(Waiter {
                    bitset: u32::MAX,
                    deadline,
                    key: Cell::new(Some(key)),
                    index: index as u8,
                    winner: Some(winner.clone()),
                });
                queues.entry(key).or_default().push(waiter.clone());
                waiter
            })
            .collect();
        FutexWait {
            futexes: self.clone(),
            entries: Entries::Vector(waiters),
        }
    }

    pub(super) fn wake(&self, key: FutexKey, bitset: u32, count: usize) -> u64 {
        let now = Instant::now();
        let mut woken = 0;
        self.retain(key, |waiter| {
            if !waiter.pending(now) {
                return false;
            }
            if woken < count && waiter.bitset & bitset != 0 {
                waiter.wake();
                woken += 1;
                return false;
            }
            true
        });
        woken as u64
    }

    pub(super) fn requeue(&self, from: FutexKey, to: FutexKey, wake: usize, count: usize) -> u64 {
        let now = Instant::now();
        let mut affected = 0;
        let mut moved = Vec::new();
        self.retain(from, |waiter| {
            if !waiter.pending(now) {
                return false;
            }
            if affected < wake {
                waiter.wake();
            } else if affected - wake < count {
                if from != to {
                    waiter.key.set(Some(to));
                    moved.push(Rc::clone(waiter));
                }
            } else {
                return true;
            }
            affected += 1;
            waiter.key.get() == Some(from)
        });
        if !moved.is_empty() {
            self.waiters
                .borrow_mut()
                .entry(to)
                .or_default()
                .extend(moved);
        }
        affected as u64
    }

    fn retain(&self, key: FutexKey, keep: impl FnMut(&Rc<Waiter>) -> bool) {
        let mut waiters = self.waiters.borrow_mut();
        if let std::collections::btree_map::Entry::Occupied(mut entry) = waiters.entry(key) {
            entry.get_mut().retain(keep);
            if entry.get().is_empty() {
                entry.remove();
            }
        }
    }
}

impl FutexWait {
    fn entries(&self) -> &[Rc<Waiter>] {
        match &self.entries {
            Entries::One(waiter) => std::slice::from_ref(waiter),
            Entries::Vector(waiters) => waiters,
        }
    }

    pub(super) fn woken_index(&self) -> Option<u8> {
        let first = self.entries().first()?;
        match &first.winner {
            Some(winner) => winner.get(),
            None => first.key.get().is_none().then_some(0),
        }
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.entries().first()?.deadline
    }
}

impl Drop for FutexWait {
    fn drop(&mut self) {
        for entry in self.entries() {
            if let Some(key) = entry.key.get() {
                self.futexes
                    .retain(key, |waiter| !Rc::ptr_eq(waiter, entry));
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn a_vector_keeps_its_original_index_after_requeue_and_cleans_up_all_siblings() {
        let table = Rc::new(Futexes::default());
        let a = FutexKey::Private {
            space: 2,
            address: 4,
        };
        let b = FutexKey::Private {
            space: 2,
            address: 8,
        };
        let c = FutexKey::Private {
            space: 2,
            address: 12,
        };
        let group = table.register_vector(&[a, b, a], None);
        assert_eq!(table.requeue(b, c, 0, 1), 1);
        assert_eq!(table.wake(c, 1, 1), 1);
        assert_eq!(table.wake(a, 1, 2), 0);
        assert_eq!(group.woken_index(), Some(1));
        drop(group);
        let cancelled = table.register_vector(&[b, a], None);
        drop(cancelled);
        assert!(table.waiters.borrow().is_empty());
    }

    #[test]
    fn requeue_preserves_deadline_mask_order_and_cancellation() {
        let table = Rc::new(Futexes::default());
        let src = FutexKey::Private {
            space: 2,
            address: 8,
        };
        let dst = FutexKey::Shared {
            inode: 2,
            offset: 8,
        };
        let now = Instant::now();
        let future = now + std::time::Duration::from_secs(10);
        let expired = table.register(src, 1, Some(now));
        let first = table.register(src, 2, None);
        let moved = table.register(src, 4, Some(future));
        let cancelled = table.register(src, 8, None);
        let last = table.register(src, 16, None);
        let earlier = table.register(dst, 4, None);
        assert_eq!(table.requeue(src, dst, 1, 2), 3);
        assert_eq!(expired.woken_index(), None);
        assert_eq!(first.woken_index(), Some(0));
        assert_eq!(moved.deadline(), Some(future));
        drop(cancelled);
        assert_eq!(table.wake(dst, 8, 8), 0);
        assert_eq!(table.wake(dst, 4, 1), 1);
        assert_eq!(earlier.woken_index(), Some(0));
        assert_eq!(moved.woken_index(), None);
        assert_eq!(table.wake(dst, 4, 1), 1);
        assert_eq!(moved.woken_index(), Some(0));
        assert_eq!(table.requeue(src, src, 0, 1), 1);
        assert_eq!(last.woken_index(), None);
        assert_eq!(table.wake(src, u32::MAX, 1), 1);
        assert_eq!(last.woken_index(), Some(0));
        assert!(table.waiters.borrow().is_empty());
    }
}
