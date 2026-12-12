//! Guest-local file notifications. Watch descriptors name inodes, so moving a
//! watched file does not reassign its watch to a replacement at the old path.
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::rc::{Rc, Weak};

pub(super) const ACCESS: u32 = 1;
pub(super) const MODIFY: u32 = 2;
pub(super) const ATTRIB: u32 = 4;
const CLOSE_WRITE: u32 = 8;
const CLOSE_NOWRITE: u32 = 16;
pub(super) const OPEN: u32 = 32;
pub(super) const MOVED_FROM: u32 = 64;
pub(super) const MOVED_TO: u32 = 128;
pub(super) const CREATE: u32 = 256;
pub(super) const DELETE: u32 = 512;
pub(super) const DELETE_SELF: u32 = 1024;
pub(super) const MOVE_SELF: u32 = 2048;
const ALL_EVENTS: u32 = 0xfff;
const OVERFLOW: u32 = 0x4000;
const IGNORED: u32 = 0x8000;
pub(super) const ONLYDIR: u32 = 1 << 24;
pub(super) const DONT_FOLLOW: u32 = 1 << 25;
const EXCL_UNLINK: u32 = 1 << 26;
const MASK_CREATE: u32 = 1 << 28;
const MASK_ADD: u32 = 1 << 29;
pub(super) const ISDIR: u32 = 1 << 30;
const ONESHOT: u32 = 1 << 31;

// Instances and watches are limited per guest. Queue space is per instance.
const MAX_INSTANCES: usize = 32;
const MAX_WATCHES: usize = 8192;
const MAX_QUEUE_BYTES: usize = 128 * 1024;
const HEADER: usize = 16;

#[derive(Default)]
pub(super) struct Notifications {
    instances: RefCell<Vec<Weak<Inotify>>>,
    cookie: Cell<u32>,
    watches: Rc<Cell<usize>>,
}

impl Notifications {
    pub(super) fn active(&self) -> bool {
        self.watches.get() != 0
    }

    pub(super) fn create(&self, nonblocking: bool) -> Result<Rc<Inotify>, i32> {
        let mut instances = self.instances.borrow_mut();
        instances.retain(|instance| instance.strong_count() != 0);
        if instances.len() >= MAX_INSTANCES {
            return Err(24); // EMFILE
        }
        let instance = Rc::new(Inotify {
            nonblocking: Cell::new(nonblocking),
            state: RefCell::default(),
            total_watches: self.watches.clone(),
        });
        instances.push(Rc::downgrade(&instance));
        Ok(instance)
    }

    pub(super) fn cookie(&self) -> u32 {
        let next = self.cookie.get().wrapping_add(1).max(1);
        self.cookie.set(next);
        next
    }

    pub(super) fn send(&self, inode: u64, mask: u32, cookie: u32, name: &[u8], unlinked: bool) {
        if self.watches.get() == 0 {
            return;
        }
        for instance in self.instances.borrow().iter().filter_map(Weak::upgrade) {
            let mut state = instance.state.borrow_mut();
            let Some(&(wd, interest)) = state.watches.get(&inode) else {
                continue;
            };
            if unlinked && interest & EXCL_UNLINK != 0 {
                continue;
            }
            let matched = mask & interest & ALL_EVENTS != 0;
            if matched {
                state.push(wd, mask, cookie, name);
            }
            if mask & DELETE_SELF != 0 || (matched && interest & ONESHOT != 0) {
                state.remove(inode, wd);
                self.watches.set(self.watches.get() - 1);
            }
        }
    }
}

pub(super) struct Inotify {
    pub(super) nonblocking: Cell<bool>,
    state: RefCell<State>,
    total_watches: Rc<Cell<usize>>,
}

impl Drop for Inotify {
    fn drop(&mut self) {
        let remaining = self.state.get_mut().watches.len();
        self.total_watches.set(self.total_watches.get() - remaining);
    }
}

impl Inotify {
    pub(super) fn validate(mask: u32) -> Result<(), i32> {
        let allowed =
            ALL_EVENTS | ONLYDIR | DONT_FOLLOW | EXCL_UNLINK | MASK_CREATE | MASK_ADD | ONESHOT;
        if mask & ALL_EVENTS == 0
            || mask & !allowed != 0
            || mask & MASK_ADD != 0 && mask & MASK_CREATE != 0
        {
            return Err(22); // EINVAL
        }
        Ok(())
    }

    pub(super) fn add(&self, inode: u64, mask: u32) -> Result<u32, i32> {
        let mut state = self.state.borrow_mut();
        if let Some((wd, current)) = state.watches.get_mut(&inode) {
            if mask & MASK_CREATE != 0 {
                return Err(17); // EEXIST
            }
            *current = if mask & MASK_ADD != 0 {
                *current | mask
            } else {
                mask
            };
            return Ok(*wd);
        }
        if self.total_watches.get() >= MAX_WATCHES {
            return Err(28); // ENOSPC
        }
        loop {
            state.next = if state.next == i32::MAX as u32 {
                1
            } else {
                state.next + 1
            };
            let wd = state.next;
            if !state.inodes.contains_key(&wd) {
                state.watches.insert(inode, (wd, mask));
                state.inodes.insert(wd, inode);
                self.total_watches.set(self.total_watches.get() + 1);
                return Ok(wd);
            }
        }
    }

    pub(super) fn remove(&self, wd: u32) -> Result<(), i32> {
        let mut state = self.state.borrow_mut();
        let inode = *state.inodes.get(&wd).ok_or(22)?;
        state.remove(inode, wd);
        self.total_watches.set(self.total_watches.get() - 1);
        Ok(())
    }

    pub(super) fn bytes(&self) -> usize {
        self.state.borrow().bytes
    }

    pub(super) fn revision(&self) -> u64 {
        self.state.borrow().revision
    }

    pub(super) fn read(&self, count: u64) -> Result<Vec<u8>, i32> {
        let mut state = self.state.borrow_mut();
        if state.queue.is_empty() {
            return Err(11); // EAGAIN
        }
        let mut output = Vec::new();
        while let Some(event) = state.queue.front() {
            let size = event.len();
            if (output.len() + size) as u64 > count {
                if output.is_empty() {
                    return Err(22); // EINVAL
                }
                break;
            }
            output.extend_from_slice(event);
            if event[4..8] == OVERFLOW.to_le_bytes() {
                state.overflow = false;
            }
            state.bytes -= size;
            state.queue.pop_front();
        }
        Ok(output)
    }
}

#[derive(Default)]
struct State {
    next: u32,
    watches: BTreeMap<u64, (u32, u32)>,
    inodes: BTreeMap<u32, u64>,
    queue: VecDeque<Vec<u8>>,
    bytes: usize,
    revision: u64,
    overflow: bool,
}

impl State {
    fn remove(&mut self, inode: u64, wd: u32) {
        self.watches.remove(&inode);
        self.inodes.remove(&wd);
        self.push(wd, IGNORED, 0, &[]);
    }

    fn push(&mut self, wd: u32, mask: u32, cookie: u32, name: &[u8]) {
        let length = if name.is_empty() {
            0
        } else {
            (name.len() + 1).next_multiple_of(HEADER)
        };
        if self.bytes + HEADER + length > MAX_QUEUE_BYTES && mask != OVERFLOW {
            if !self.overflow {
                self.overflow = true;
                self.push(u32::MAX, OVERFLOW, 0, &[]);
            }
            return;
        }
        let mut record = Vec::with_capacity(HEADER + length);
        for field in [wd, mask, cookie, length as u32] {
            record.extend_from_slice(&field.to_le_bytes());
        }
        record.extend_from_slice(name);
        record.resize(HEADER + length, 0);
        if mask != IGNORED && self.queue.back() == Some(&record) {
            return;
        }
        self.revision = self.revision.wrapping_add(1);
        self.bytes += record.len();
        self.queue.push_back(record);
    }
}

// Duplicated or inherited descriptors share the last-close notification.
pub(super) struct OpenFile {
    node: Rc<super::tmpfs::TempNode>,
    write: bool,
}

impl OpenFile {
    pub(super) fn new(node: Rc<super::tmpfs::TempNode>, write: bool) -> Rc<Self> {
        node.notify(OPEN);
        Rc::new(Self { node, write })
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        self.node.notify(if self.write {
            CLOSE_WRITE
        } else {
            CLOSE_NOWRITE
        });
    }
}

#[cfg(test)]
mod test;
