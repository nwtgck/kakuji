//! Guest-local POSIX and open file description locks share one byte-range
//! namespace. Use the guest device and inode even for launcher-provided files.
//! Never apply these locks to the backing image or a host file.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ops::Range;
use std::rc::{Rc, Weak};

use super::FileHandle;
use super::run::FileState;
use super::tmpfs::LockKind;

type Key = (u32, u64);

impl FileHandle<'_> {
    // Lock identity does not need the size of a mounted file. SEEK_END
    // alone requires a metadata request to the launcher.
    pub(super) fn lock_key(&self) -> Option<Key> {
        if let Some(node) = &self.temporary {
            return (node.is_file() || node.is_directory()).then(|| node.lock_key());
        }
        let meta = self.metadata?;
        matches!(meta.mode & 0o170000, 0o100000 | 0o040000)
            .then_some((meta.filesystem as u32, meta.inode))
    }
}

// Bound metadata even when a guest repeatedly locks disjoint single bytes.
const MAX_RANGES: usize = 65_536;

#[derive(Clone)]
pub(super) enum Owner {
    Process(u64),
    Description(Weak<FileState>),
}

impl PartialEq for Owner {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Process(a), Self::Process(b)) => a == b,
            (Self::Description(a), Self::Description(b)) => a.ptr_eq(b),
            _ => false,
        }
    }
}

#[derive(Clone)]
pub(super) struct Record {
    pub(super) owner: Owner,
    pub(super) range: Range<u64>,
    pub(super) kind: LockKind,
}

#[derive(Default)]
struct Table {
    files: BTreeMap<Key, Vec<Record>>,
    count: usize,
}

#[derive(Clone, Default)]
pub(super) struct RecordLocks(Rc<RefCell<Table>>);

// A description can outlive the sending process, for example while queued
// in a Unix socket. Only its last reference releases its OFD locks.
pub(super) struct Registration {
    table: RecordLocks,
    key: Key,
    owner: Owner,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.table.release(self.key, &self.owner);
    }
}

impl RecordLocks {
    pub(super) fn description(&self, key: Key, state: &Rc<FileState>) -> Owner {
        let registration = state.record_locks.get_or_init(|| {
            Box::new(Registration {
                table: self.clone(),
                key,
                owner: Owner::Description(Rc::downgrade(state)),
            })
        });
        registration.owner.clone()
    }

    // POSIX locks belong to the process. Closing any fd for the inode
    // releases them even if another fd still refers to that description.
    pub(super) fn close(&self, handle: &FileHandle<'_>, pid: u64) {
        if self.0.borrow().count == 0 {
            return;
        }
        if let Some(key) = handle.lock_key() {
            self.release(key, &Owner::Process(pid));
        }
    }

    fn release(&self, key: Key, owner: &Owner) {
        let mut table = self.0.borrow_mut();
        let Some(locks) = table.files.get_mut(&key) else {
            return;
        };
        let previous = locks.len();
        locks.retain(|lock| &lock.owner != owner);
        let remaining = locks.len();
        if remaining != 0 && remaining < locks.capacity() / 2 {
            locks.shrink_to_fit();
        }
        table.count -= previous - remaining;
        if remaining == 0 {
            table.files.remove(&key);
        }
    }

    pub(super) fn query(
        &self,
        key: Key,
        owner: &Owner,
        range: &Range<u64>,
        kind: Option<LockKind>,
    ) -> Option<Record> {
        let table = self.0.borrow();
        table
            .files
            .get(&key)?
            .iter()
            .filter(|lock| {
                if lock.range.start >= range.end || range.start >= lock.range.end {
                    return false;
                }
                match kind {
                    // F_OFD_GETLK with F_UNLCK queries this description's locks.
                    None => &lock.owner == owner,
                    Some(kind) => {
                        &lock.owner != owner
                            && (kind == LockKind::Write || lock.kind == LockKind::Write)
                    }
                }
            })
            .min_by_key(|lock| lock.range.start)
            .cloned()
    }

    pub(super) fn replace(
        &self,
        key: Key,
        owner: Owner,
        mut range: Range<u64>,
        kind: Option<LockKind>,
    ) -> Result<(), i32> {
        let mut table = self.0.borrow_mut();
        let current = table.files.get(&key).map_or(&[][..], Vec::as_slice);
        let other_count = table.count - current.len();
        let mut next = Vec::new();
        for lock in current {
            if lock.owner != owner || lock.range.end < range.start || range.end < lock.range.start {
                next.push(lock.clone());
            } else if Some(lock.kind) == kind {
                // Adjacent locks of the same kind and owner coalesce.
                range.start = range.start.min(lock.range.start);
                range.end = range.end.max(lock.range.end);
            } else {
                if lock.range.start < range.start {
                    next.push(Record {
                        range: lock.range.start..range.start,
                        ..lock.clone()
                    });
                }
                if range.end < lock.range.end {
                    next.push(Record {
                        range: range.end..lock.range.end,
                        ..lock.clone()
                    });
                }
            }
        }
        if let Some(kind) = kind {
            next.push(Record { owner, range, kind });
        }
        if other_count + next.len() > MAX_RANGES {
            return Err(37); // ENOLCK, leave all existing ranges untouched.
        }
        table.count = other_count + next.len();
        if next.is_empty() {
            table.files.remove(&key);
        } else {
            table.files.insert(key, next);
        }
        Ok(())
    }
}
