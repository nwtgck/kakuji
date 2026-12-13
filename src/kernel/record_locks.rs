//! Guest-local POSIX and open file description locks share one byte-range
//! namespace. Use the guest device and inode even for launcher-provided files.
//! Never apply these locks to the backing image or a host file.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::{self, Write};
use std::ops::Range;
use std::rc::{Rc, Weak};

use super::FileHandle;
use super::run::FileState;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LockKind {
    Read,
    Write,
}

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

pub(super) const EOF: u64 = i64::MAX as u64 + 1;
// Bound metadata even when a guest repeatedly locks disjoint single bytes.
const MAX_RANGES: usize = 65_536;

#[derive(Clone)]
pub(super) enum Owner {
    // POSIX locks belong to a files_struct. Report the process ID to
    // userspace even after threads have separated their descriptor tables.
    Process(u64, Weak<()>, Weak<FileState>),
    Description(Weak<FileState>),
}

impl PartialEq for Owner {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Process(_, x, _), Self::Process(_, y, _)) => x.ptr_eq(y),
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

struct Flock {
    owner: Owner,
    pid: u64,
    kind: LockKind,
}

#[derive(Default)]
struct Table {
    files: BTreeMap<Key, Vec<Record>>,
    // flock and fcntl locks use separate namespaces on local Linux filesystems.
    flocks: BTreeMap<Key, Vec<Flock>>,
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

    // Closing any descriptor for this inode releases the table's POSIX locks.
    pub(super) fn close(&self, handle: &FileHandle<'_>, owner: &Rc<()>) {
        if self.0.borrow().count == 0 {
            return;
        }
        if let Some(key) = handle.lock_key() {
            self.release(key, &Owner::Process(0, Rc::downgrade(owner), Weak::new()));
        }
    }

    // A CLONE_FILES child may outlive the process which created the table.
    pub(super) fn discard_table(&self, owner: &Rc<()>) {
        let mut table = self.0.borrow_mut();
        if table.count == 0 {
            return;
        }
        let key = Rc::downgrade(owner);
        let mut removed = 0;
        table.files.retain(|_, locks| {
            let before = locks.len();
            locks
                .retain(|lock| !matches!(&lock.owner, Owner::Process(_, id, _) if id.ptr_eq(&key)));
            removed += before - locks.len();
            !locks.is_empty()
        });
        table.count -= removed;
    }

    fn release(&self, key: Key, owner: &Owner) {
        let mut table = self.0.borrow_mut();
        if matches!(owner, Owner::Description(_))
            && let Some(locks) = table.flocks.get_mut(&key)
        {
            locks.retain(|lock| &lock.owner != owner);
            if locks.is_empty() {
                table.flocks.remove(&key);
            }
        }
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

    pub(super) fn try_flock(
        &self,
        key: Key,
        state: &Rc<FileState>,
        pid: u64,
        kind: Option<LockKind>,
    ) -> bool {
        let owner = self.description(key, state);
        let mut table = self.0.borrow_mut();
        if let Some(locks) = table.flocks.get_mut(&key) {
            if locks
                .iter()
                .any(|lock| lock.owner == owner && Some(lock.kind) == kind)
            {
                return true;
            }
            // Conversion releases the old lock before trying the new one.
            locks.retain(|lock| lock.owner != owner);
            if locks.is_empty() {
                table.flocks.remove(&key);
            } else if let Some(kind) = kind
                && locks
                    .iter()
                    .any(|lock| lock.kind == LockKind::Write || kind == LockKind::Write)
            {
                return false;
            }
        }
        if let Some(kind) = kind {
            table
                .flocks
                .entry(key)
                .or_default()
                .push(Flock { owner, pid, kind });
        }
        true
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

// Keep the Linux lock id local to each listing. The device is the same
// guest dev_t used in stat, never the backing image's host device.
#[derive(Default)]
struct Listing {
    text: String,
    index: usize,
}

impl Listing {
    fn append(
        &mut self,
        key: Key,
        family: &str,
        kind: LockKind,
        pid: i64,
        range: Range<u64>,
    ) -> fmt::Result {
        self.index += 1;
        let mode = match kind {
            LockKind::Read => "READ",
            LockKind::Write => "WRITE",
        };
        let (dev, inode) = key;
        let major = dev >> 20;
        let minor = dev & 0xfffff;
        write!(
            self.text,
            "{}: {family:<6} ADVISORY  {mode} {pid} {major:02x}:{minor:02x}:{inode} {} ",
            self.index, range.start
        )?;
        if range.end == EOF {
            self.text.push_str("EOF\n");
            Ok(())
        } else {
            writeln!(self.text, "{}", range.end - 1)
        }
    }

    fn flock(&mut self, key: Key, lock: &Flock, pid: u64) -> fmt::Result {
        self.append(key, "FLOCK", lock.kind, pid as i64, 0..EOF)
    }

    fn record(&mut self, key: Key, lock: &Record) -> fmt::Result {
        let (family, pid) = match lock.owner {
            Owner::Process(pid, _, _) => ("POSIX", pid as i64),
            Owner::Description(_) => ("OFDLCK", -1),
        };
        self.append(key, family, lock.kind, pid, lock.range.clone())
    }
}

impl RecordLocks {
    pub(super) fn listing(&self, visible: impl Fn(u64) -> bool) -> Result<String, fmt::Error> {
        let table = self.0.borrow();
        let mut listing = Listing::default();
        for (&key, locks) in &table.flocks {
            for lock in locks {
                if visible(lock.pid) {
                    listing.flock(key, lock, lock.pid)?;
                }
            }
        }
        for (&key, locks) in &table.files {
            for lock in locks {
                listing.record(key, lock)?;
            }
        }
        Ok(listing.text)
    }

    pub(super) fn fd_info(
        &self,
        key: Key,
        state: &Rc<FileState>,
        owner: &Rc<()>,
        visible: impl Fn(u64) -> bool,
    ) -> Result<String, fmt::Error> {
        let table = self.0.borrow();
        let mut listing = Listing::default();
        let file = Rc::downgrade(state);
        if let Some(locks) = table.flocks.get(&key) {
            for lock in locks {
                if let Owner::Description(owner) = &lock.owner
                    && owner.ptr_eq(&file)
                {
                    listing.text.push_str("lock:\t");
                    // flock can outlive the process that acquired it.
                    let owner_pid = if visible(lock.pid) { lock.pid } else { 0 };
                    listing.flock(key, lock, owner_pid)?;
                }
            }
        }
        if let Some(locks) = table.files.get(&key) {
            for lock in locks {
                let held = match &lock.owner {
                    Owner::Process(_, id, source) => {
                        id.ptr_eq(&Rc::downgrade(owner)) && source.ptr_eq(&file)
                    }
                    Owner::Description(source) => source.ptr_eq(&file),
                };
                if held {
                    listing.text.push_str("lock:\t");
                    listing.record(key, lock)?;
                }
            }
        }
        Ok(listing.text)
    }
}
