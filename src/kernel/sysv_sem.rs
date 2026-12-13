// Guest-local System V semaphore sets. Every state transition runs on the
// guest scheduler thread, including the completion of blocked transactions.
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::rc::{Rc, Weak};
use std::time::Instant;

use super::credentials::FileIdentity;
use super::sysv_ipc::{
    Charge, IPC_CREATE, IPC_NOWAIT, Permissions, SLOT_MASK, Storage, allocate_id, now,
};

pub(super) const MAX_OPS: usize = 500;
pub(super) const MAX_SETS: usize = 32_000;
pub(super) const MAX_PER_SET: usize = 32_000;
pub(super) const MAX_TOTAL: usize = MAX_SETS * MAX_PER_SET;
pub(super) const DS_SIZE: usize = 88;
const MAX_VALUE: u16 = 32767;
const SEM_UNDO: u16 = 0x1000;

#[derive(Default)]
pub(super) struct Sets {
    next: u32,
    slots: BTreeMap<i32, Set>,
    next_owner: u64,
}

#[derive(Default, Clone, Copy)]
struct Element {
    value: u16,
    pid: u32,
}

pub(super) struct Set {
    permissions: Permissions,
    storage: Charge,
    elements: Box<[Element]>,
    operated: u64,
    changed: u64,
    undo: BTreeMap<u64, Adjustments>,
    waiters: VecDeque<Weak<Waiter>>,
}

struct Adjustments {
    values: Box<[i16]>,
    _storage: Charge,
}

// A distinct reference belongs to each task that shares an undo list.
// fork starts empty, CLONE_SYSVSEM shares, and exec keeps the caller's list.
pub(super) struct Owner<'image> {
    sets: &'image RefCell<Sets>,
    id: u64,
    pid: u32,
    active: Rc<Cell<bool>>,
}

impl<'image> Owner<'image> {
    pub(super) fn new(sets: &'image RefCell<Sets>, pid: u32) -> Self {
        let mut namespace = sets.borrow_mut();
        let id = namespace.next_owner;
        namespace.next_owner += 1;
        Self {
            sets,
            id,
            pid,
            active: Rc::default(),
        }
    }

    pub(super) fn share(&self, pid: u32) -> Self {
        Self {
            sets: self.sets,
            id: self.id,
            pid,
            active: self.active.clone(),
        }
    }

    pub(super) fn id(&self) -> u64 {
        self.active.set(true);
        self.id
    }
}

impl Drop for Owner<'_> {
    fn drop(&mut self) {
        if self.active.get() && Rc::strong_count(&self.active) == 1 {
            for set in self.sets.borrow_mut().slots.values_mut() {
                set.exit(self.id, self.pid);
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Op {
    index: u16,
    delta: i16,
    flags: u16,
}

impl Op {
    pub(super) fn decode(bytes: &[u8]) -> Self {
        Self {
            index: u16::from_le_bytes([bytes[0], bytes[1]]),
            delta: i16::from_le_bytes([bytes[2], bytes[3]]),
            flags: u16::from_le_bytes([bytes[4], bytes[5]]),
        }
    }

    pub(super) fn undo(&self) -> bool {
        self.flags & SEM_UNDO != 0
    }
}

pub(super) struct Waiter {
    ops: Box<[Op]>,
    blocked: Cell<Op>,
    pid: u32,
    owner: Option<u64>,
    deadline: Option<Instant>,
    result: Cell<Option<Result<(), i32>>>,
    _storage: Charge,
}

impl Waiter {
    pub(super) fn result(&self) -> Option<Result<(), i32>> {
        self.result.get().or_else(|| {
            self.deadline
                .filter(|d| Instant::now() >= *d)
                .map(|_| Err(11))
        })
    }
}

impl Sets {
    pub(super) fn listing(&self) -> Result<String, std::fmt::Error> {
        use std::fmt::Write as _;
        let mut out = String::from(
            "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n",
        );
        for set in self.slots.values() {
            let p = &set.permissions;
            writeln!(
                out,
                "{:10} {:10}  {:4o} {:10} {} {:10} {:10}",
                p.key,
                p.id,
                p.mode(),
                set.elements.len(),
                p.proc_ids(),
                set.operated,
                set.changed
            )?;
        }
        Ok(out)
    }

    pub(super) fn get(
        &mut self,
        key: i32,
        count: usize,
        flags: u32,
        who: FileIdentity<'_>,
        storage: &Rc<Storage>,
    ) -> Result<i32, i32> {
        if count > MAX_PER_SET {
            return Err(22);
        }
        if key != 0 {
            if let Some(set) = self.slots.values().find(|s| s.permissions.key == key) {
                let id = set.permissions.existing(flags, who)?;
                if count > set.len() {
                    return Err(22);
                }
                return Ok(id);
            }
            if flags & IPC_CREATE == 0 {
                return Err(2);
            }
        }
        if count == 0 {
            return Err(22);
        }
        let (slot, id) = allocate_id(&mut self.next, &self.slots, MAX_SETS)?;
        let charge = storage.charge(size_of::<Set>() + 128 + size_of::<Element>() * count)?;
        self.slots.insert(
            slot,
            Set {
                permissions: Permissions::new(id, key, flags, who),
                storage: charge,
                elements: vec![Element::default(); count].into_boxed_slice(),
                operated: 0,
                changed: now(),
                undo: BTreeMap::new(),
                waiters: VecDeque::new(),
            },
        );
        Ok(id)
    }

    pub(super) fn lookup(&mut self, id: i32) -> Result<&mut Set, i32> {
        self.slots
            .get_mut(&(id & SLOT_MASK))
            .filter(|s| s.permissions.id == id)
            .ok_or(22)
    }

    pub(super) fn remove(&mut self, id: i32, uid: u32) -> Result<(), i32> {
        let set = self.lookup(id)?;
        set.permissions.owner_check(uid)?;
        for waiter in set.waiters.drain(..).filter_map(|w| w.upgrade()) {
            waiter.result.set(Some(Err(43)));
        }
        self.slots.remove(&(id & SLOT_MASK));
        Ok(())
    }

    pub(super) fn stat(
        &self,
        id: i32,
        by_slot: bool,
        any: bool,
        who: FileIdentity<'_>,
    ) -> Result<(i32, [u8; DS_SIZE]), i32> {
        let set = self
            .slots
            .get(&(id & SLOT_MASK))
            .filter(|s| {
                if by_slot {
                    id <= SLOT_MASK
                } else {
                    id == s.permissions.id
                }
            })
            .ok_or(22)?;
        if !any {
            set.permissions.access(who, 4)?;
        }
        let mut bytes = [0; DS_SIZE];
        set.permissions.write(&mut bytes);
        for (offset, value) in [
            (48, set.operated),
            (56, set.changed),
            (64, set.len() as u64),
        ] {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        Ok((if by_slot { set.permissions.id } else { 0 }, bytes))
    }

    pub(super) fn info(&self, usage: bool) -> (i32, [u8; 40]) {
        let (size, max_adjustment) = if usage {
            (self.slots.len(), self.slots.values().map(Set::len).sum())
        } else {
            (20, MAX_VALUE as usize)
        };
        let mut bytes = [0; 40];
        for (chunk, value) in bytes.chunks_exact_mut(4).zip([
            MAX_TOTAL,
            MAX_SETS,
            MAX_TOTAL,
            MAX_TOTAL,
            MAX_PER_SET,
            MAX_OPS,
            MAX_OPS,
            size,
            MAX_VALUE as usize,
            max_adjustment,
        ]) {
            chunk.copy_from_slice(&(value as u32).to_le_bytes());
        }
        (self.slots.keys().next_back().copied().unwrap_or(0), bytes)
    }
}

impl Set {
    pub(super) fn len(&self) -> usize {
        self.elements.len()
    }

    pub(super) fn access(&self, who: FileIdentity<'_>, write: bool) -> Result<(), i32> {
        self.permissions.access(who, if write { 2 } else { 4 })
    }

    pub(super) fn update(&mut self, uid: u32, owner: (u32, u32), mode: u16) -> Result<(), i32> {
        self.permissions.update(uid, owner, mode)?;
        self.changed = now();
        Ok(())
    }

    pub(super) fn values(&self) -> Vec<u8> {
        self.elements
            .iter()
            .flat_map(|s| s.value.to_le_bytes())
            .collect()
    }

    pub(super) fn get(&self, index: usize, pid: bool) -> Result<u32, i32> {
        let elem = self.elements.get(index).ok_or(22)?;
        Ok(if pid { elem.pid } else { u32::from(elem.value) })
    }

    pub(super) fn waiting(&self, index: usize, zero: bool) -> Result<u32, i32> {
        if index >= self.len() {
            return Err(22);
        }
        Ok(self
            .waiters
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|waiter| {
                let blocked = waiter.blocked.get();
                blocked.index as usize == index
                    && (blocked.delta == 0) == zero
                    && waiter.result().is_none()
            })
            .count() as u32)
    }

    pub(super) fn set(&mut self, index: usize, value: i32, pid: u32) -> Result<(), i32> {
        if !(0..=i32::from(MAX_VALUE)).contains(&value) {
            return Err(34);
        }
        let elem = self.elements.get_mut(index).ok_or(22)?;
        *elem = Element {
            value: value as u16,
            pid,
        };
        for list in self.undo.values_mut() {
            list.values[index] = 0;
        }
        self.changed = now();
        self.wake();
        Ok(())
    }

    pub(super) fn set_all(&mut self, bytes: &[u8], pid: u32) -> Result<(), i32> {
        let values = bytes
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]));
        if values.clone().any(|value| value > MAX_VALUE) {
            return Err(34);
        }
        for (elem, value) in self.elements.iter_mut().zip(values) {
            *elem = Element { value, pid };
        }
        for list in self.undo.values_mut() {
            list.values.fill(0);
        }
        self.changed = now();
        self.wake();
        Ok(())
    }

    pub(super) fn operate(
        &mut self,
        ops: Box<[Op]>,
        pid: u32,
        owner: Option<u64>,
        deadline: Option<Instant>,
        who: FileIdentity<'_>,
    ) -> Result<Option<Rc<Waiter>>, i32> {
        if ops.iter().any(|op| op.index as usize >= self.len()) {
            return Err(27);
        }
        let alters = ops.iter().any(|op| op.delta != 0);
        self.access(who, alters)?;
        if let Some(id) = owner {
            let count = self.len();
            if let std::collections::btree_map::Entry::Vacant(entry) = self.undo.entry(id) {
                let storage = self.storage.additional(count * size_of::<i16>() + 128)?;
                entry.insert(Adjustments {
                    values: vec![0; count].into_boxed_slice(),
                    _storage: storage,
                });
            }
        }
        let Some(blocked) = self.apply(&ops, pid, owner)? else {
            if alters {
                self.wake();
            }
            return Ok(None);
        };
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(11);
        }
        let storage = self
            .storage
            .additional(size_of::<Waiter>() + 128 + size_of_val(&*ops))?;
        let waiter = Rc::new(Waiter {
            ops,
            blocked: Cell::new(blocked),
            pid,
            owner,
            deadline,
            result: Cell::new(None),
            _storage: storage,
        });
        self.waiters.retain(|w| w.strong_count() != 0);
        if alters {
            self.waiters.push_back(Rc::downgrade(&waiter));
        } else {
            // Zero-only observers see a transition to zero before another
            // transaction can change that element again.
            self.waiters.push_front(Rc::downgrade(&waiter));
        }
        Ok(Some(waiter))
    }

    // Stage only touched indices. Repeated operations on a single index
    // observe each other, but failure leaves both values and undo data intact.
    fn apply(&mut self, ops: &[Op], pid: u32, owner: Option<u64>) -> Result<Option<Op>, i32> {
        let mut undo = owner.and_then(|id| self.undo.get_mut(&id));
        let mut edits = BTreeMap::new();
        for &op in ops {
            let index = op.index as usize;
            let (value, adjustment) = edits.entry(index).or_insert_with(|| {
                (
                    self.elements[index].value,
                    undo.as_ref().map_or(0, |u| u.values[index]),
                )
            });
            let candidate = i32::from(*value) + i32::from(op.delta);
            if candidate < 0 || op.delta == 0 && candidate != 0 {
                if op.flags & IPC_NOWAIT as u16 != 0 {
                    return Err(11);
                }
                return Ok(Some(op));
            }
            if candidate > i32::from(MAX_VALUE) {
                return Err(34);
            }
            if op.undo() {
                *adjustment = adjustment.checked_sub(op.delta).ok_or(34)?;
            }
            *value = candidate as u16;
        }
        for (index, (value, adjustment)) in edits {
            self.elements[index] = Element { value, pid };
            if let Some(u) = &mut undo {
                u.values[index] = adjustment;
            }
        }
        self.operated = now();
        Ok(None)
    }

    // Commit every newly satisfiable transaction before returning to user
    // space. Merely waking a task would let another task steal its resources.
    fn wake(&mut self) {
        let mut index = 0;
        while index < self.waiters.len() {
            let Some(waiter) = self.waiters[index].upgrade() else {
                self.waiters.remove(index);
                continue;
            };
            let result = match waiter.result() {
                Some(result) => result,
                None => match self.apply(&waiter.ops, waiter.pid, waiter.owner) {
                    Ok(Some(blocked)) => {
                        waiter.blocked.set(blocked);
                        index += 1;
                        continue;
                    }
                    Ok(None) => Ok(()),
                    Err(err) => Err(err),
                },
            };
            waiter.result.set(Some(result));
            self.waiters.remove(index);
            if result.is_ok() {
                index = 0;
            }
        }
    }

    fn exit(&mut self, owner: u64, pid: u32) {
        let Some(undo) = self.undo.remove(&owner) else {
            return;
        };
        for (elem, adjustment) in self.elements.iter_mut().zip(undo.values.iter().copied()) {
            if adjustment != 0 {
                elem.value = (i32::from(elem.value) + i32::from(adjustment))
                    .clamp(0, i32::from(MAX_VALUE)) as u16;
                elem.pid = pid;
            }
        }
        self.operated = now();
        self.wake();
    }
}

#[cfg(test)]
mod test;
