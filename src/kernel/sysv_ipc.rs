// Shared AArch64 System V IPC identity, permission checks and ipc64_perm layout.
use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use super::credentials::FileIdentity;
use crate::guest::memory_budget::{MemoryBudget, Reservation};

pub(super) const IPC_CREATE: u32 = 0o1000;
const IPC_EXCLUSIVE: u32 = 0o2000;
pub(super) const IPC_NOWAIT: u32 = 0o4000;
pub(super) const IPC_RMID: u32 = 0;
pub(super) const IPC_SET: u32 = 1;
pub(super) const IPC_STAT: u32 = 2;
pub(super) const IPC_INFO: u32 = 3;
pub(super) const SLOT_MASK: i32 = 0x7fff;

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// Keep the slot index separate from the sequence number. In particular,
// a sleeping task must never operate on an object that reused its slot.
pub(super) fn allocate_id<T>(
    next: &mut u32,
    slots: &BTreeMap<i32, T>,
    limit: usize,
) -> Result<(i32, i32), i32> {
    if slots.len() >= limit {
        return Err(28);
    }
    loop {
        let slot = *next % limit as u32;
        let sequence = *next / limit as u32;
        if sequence > u16::MAX as u32 {
            return Err(28);
        }
        *next += 1;
        if !slots.contains_key(&(slot as i32)) {
            return Ok((slot as i32, (sequence << 15 | slot) as i32));
        }
    }
}

pub(super) struct Permissions {
    pub(super) id: i32,
    pub(super) key: i32,
    creator: (u32, u32),
    owner: (u32, u32),
    mode: u16,
}

impl Permissions {
    pub(super) fn proc_ids(&self) -> impl std::fmt::Display {
        let (uid, gid) = self.owner;
        let (cuid, cgid) = self.creator;
        std::fmt::from_fn(move |f| write!(f, "{uid:5} {gid:5} {cuid:5} {cgid:5}"))
    }

    pub(super) fn mode(&self) -> u16 {
        self.mode
    }

    pub(super) fn new(id: i32, key: i32, flags: u32, who: FileIdentity<'_>) -> Self {
        let owner = (who.uid, who.gid);
        Self {
            id,
            key,
            creator: owner,
            owner,
            mode: flags as u16 & 0o777,
        }
    }

    pub(super) fn existing(&self, flags: u32, who: FileIdentity<'_>) -> Result<i32, i32> {
        if flags & (IPC_CREATE | IPC_EXCLUSIVE) == IPC_CREATE | IPC_EXCLUSIVE {
            return Err(17);
        }
        let mode = flags as u16;
        self.access(who, (mode | mode >> 3 | mode >> 6) & 7)?;
        Ok(self.id)
    }

    pub(super) fn access(&self, who: FileIdentity<'_>, requested: u16) -> Result<(), i32> {
        let shift = if who.uid == self.owner.0 || who.uid == self.creator.0 {
            6
        } else if who.in_group(self.owner.1) || who.in_group(self.creator.1) {
            3
        } else {
            0
        };
        if who.uid == 0 || requested & !(self.mode >> shift) == 0 {
            Ok(())
        } else {
            Err(13)
        }
    }

    pub(super) fn owner_check(&self, uid: u32) -> Result<(), i32> {
        if uid == 0 || uid == self.owner.0 || uid == self.creator.0 {
            Ok(())
        } else {
            Err(1)
        }
    }

    pub(super) fn update(&mut self, uid: u32, owner: (u32, u32), mode: u16) -> Result<(), i32> {
        self.owner_check(uid)?;
        if owner.0 == u32::MAX || owner.1 == u32::MAX {
            return Err(22);
        }
        self.owner = owner;
        self.mode = mode & 0o777;
        Ok(())
    }

    pub(super) fn write(&self, bytes: &mut [u8]) {
        for (offset, value) in [
            (0, self.key as u32),
            (4, self.owner.0),
            (8, self.owner.1),
            (12, self.creator.0),
            (16, self.creator.1),
            (20, u32::from(self.mode)),
            (24, (self.id >> 15) as u32),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
    }
}

// Include the queues, copies retained by sleeping tasks and undo records
// in a single guest-local pool. The separate cap also applies without a
// page budget (the optional diagnostic CPU).
const MAX_STORAGE: usize = 16 * 1024 * 1024;
pub(super) struct Storage {
    used: Cell<usize>,
    limit: usize,
    reservation: Reservation,
}

impl Default for Storage {
    fn default() -> Self {
        Self {
            used: Cell::new(0),
            limit: MAX_STORAGE,
            reservation: Reservation::default(),
        }
    }
}

impl Storage {
    pub(super) fn remaining(&self) -> usize {
        self.limit - self.used.get()
    }

    pub(super) fn new(budget: Rc<MemoryBudget>) -> Self {
        Self {
            used: Cell::new(0),
            limit: (budget.capacity() / 8).min(MAX_STORAGE as u64) as usize,
            reservation: Reservation::new(budget),
        }
    }

    pub(super) fn charge(self: &Rc<Self>, bytes: usize) -> Result<Charge, i32> {
        let used = self.used.get().checked_add(bytes).ok_or(12)?;
        if used > self.limit || !self.reservation.resize(used) {
            return Err(12);
        }
        self.used.set(used);
        Ok(Charge {
            storage: self.clone(),
            bytes,
        })
    }

    #[cfg(test)]
    pub(super) fn used(&self) -> usize {
        self.used.get()
    }
}

pub(super) struct Charge {
    storage: Rc<Storage>,
    bytes: usize,
}

impl Charge {
    pub(super) fn additional(&self, bytes: usize) -> Result<Self, i32> {
        self.storage.charge(bytes)
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        let used = self.storage.used.get() - self.bytes;
        self.storage.used.set(used);
        self.storage.reservation.resize(used);
    }
}

#[cfg(test)]
#[test]
fn each_guest_pays_for_its_own_ipc_storage() {
    let budget = MemoryBudget::new(32 * 4096);
    let storage = Rc::new(Storage::new(budget.clone()));
    let first = storage.charge(1024).unwrap();
    let second = first.additional(1024).unwrap();
    assert_eq!(budget.used(), 4096);
    assert!(storage.charge(4 * 4096).is_err());
    let other = Rc::new(Storage::new(MemoryBudget::new(32 * 4096)));
    let _separate = other.charge(4 * 4096).unwrap();
    let pages: Vec<_> = (0..31)
        .map(|_| budget.allocate(&[0; 4096]).unwrap())
        .collect();
    assert!(storage.charge(4096).is_err());
    drop(pages);
    drop(first);
    assert_eq!(budget.used(), 4096);
    drop(second);
    assert_eq!(budget.used(), 0);
}
