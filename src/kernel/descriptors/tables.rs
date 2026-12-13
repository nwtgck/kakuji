//! Threads normally share the active descriptor table. Only keep additional
//! tables when a thread explicitly unshares or clones without CLONE_FILES.
//! Entries reference the same open files, including offsets and status flags.
use super::{Descriptor, SyscallContext};
use crate::diagnostic::{DiagnosticError, Required as _};
use crate::kernel::sysv_ipc::Charge;
use std::collections::BTreeMap;
use std::ops::Deref;
use std::rc::Rc;

use crate::kernel::record_locks::RecordLocks;

pub(in super::super) struct TableOwner {
    pub(in super::super) key: Rc<()>,
    locks: RecordLocks,
}

impl Drop for TableOwner {
    fn drop(&mut self) {
        self.locks.discard_table(&self.key);
    }
}

pub(in super::super) struct FileTable {
    slots: BTreeMap<u32, Descriptor>,
    pub(in super::super) owner: Rc<TableOwner>,
    peer_capacity: usize,
    // Only cross-process CLONE_FILES needs replication. Keep the smallest
    // span covering edits so changing one descriptor does not scan the table.
    changed: Option<(u32, u32)>,
    _storage: Option<Charge>,
}

impl FileTable {
    pub(in super::super) fn new(locks: &RecordLocks) -> Self {
        Self {
            slots: BTreeMap::new(),
            owner: Rc::new(TableOwner {
                key: Rc::new(()),
                locks: locks.clone(),
            }),
            peer_capacity: usize::MAX,
            changed: None,
            _storage: None,
        }
    }

    pub(super) fn shared(&self) -> bool {
        Rc::strong_count(&self.owner) > 1
    }

    fn mark(&mut self, first: u32, last: u32) {
        if self.shared() {
            self.changed = Some(match self.changed {
                Some((low, high)) => (low.min(first), high.max(last)),
                None => (first, last),
            });
        }
    }

    pub(in super::super) fn insert(&mut self, fd: u32, slot: Descriptor) -> Option<Descriptor> {
        self.mark(fd, fd);
        self.slots.insert(fd, slot)
    }

    pub(in super::super) fn remove(&mut self, fd: &u32) -> Option<Descriptor> {
        self.mark(*fd, *fd);
        self.slots.remove(fd)
    }

    pub(in super::super) fn get_mut(&mut self, fd: &u32) -> Option<&mut Descriptor> {
        self.mark(*fd, *fd);
        self.slots.get_mut(fd)
    }

    pub(super) fn clear_initial_slots(&mut self) {
        debug_assert!(!self.shared());
        self.slots.clear();
    }

    // This process already has its own translated kernel workspace. It can
    // stop publishing changes without replacing any local file addresses.
    fn detach(&mut self) {
        if self.shared() {
            self.owner = Rc::new(TableOwner {
                key: Rc::new(()),
                locks: self.owner.locks.clone(),
            });
            self.peer_capacity = usize::MAX;
        }
    }
}

impl Deref for FileTable {
    type Target = BTreeMap<u32, Descriptor>;
    fn deref(&self) -> &Self::Target {
        &self.slots
    }
}

#[derive(Debug, thiserror::Error)]
pub(in super::super) enum CopyTableError {
    #[error("Cannot allocate a guest descriptor table (errno {0})")]
    Guest(i32),
    #[error(transparent)]
    Invalid(DiagnosticError),
}

const UNSHARE: u32 = 2;
const CLOEXEC: u32 = 4;
const EXCEPT: u32 = 8;
const CLOEXEC_ONLY: u32 = 16;

#[derive(Clone, Copy)]
pub(in super::super) struct CloseRange {
    first: u32,
    last: u32,
    flags: u32,
}

impl CloseRange {
    fn selected(self, fd: u32, slot: &Descriptor) -> bool {
        let inside = (self.first..=self.last).contains(&fd);
        inside != (self.flags & EXCEPT != 0)
            && (self.flags & CLOEXEC_ONLY == 0 || slot.close_on_exec)
    }

    // The new table need not acquire references to files it will close.
    fn copy(self, fd: u32, mut slot: Descriptor) -> Option<Descriptor> {
        if self.selected(fd, &slot) {
            if self.flags & CLOEXEC == 0 {
                return None;
            }
            slot.close_on_exec = true;
        }
        Some(slot)
    }
}

impl SyscallContext<'_, '_> {
    pub(in super::super) fn copy_file_table(
        &mut self,
        range: Option<CloseRange>,
    ) -> Result<u32, CopyTableError> {
        let active = self.threads.controls.file_table;
        // There can be at most one table per live thread. A table can
        // outlive its creator, so a TID alone cannot identify it.
        let id = (0..=self.parked_files.len() as u32 + 1)
            .find(|&id| id != active && !self.parked_files.contains_key(&id))
            .or_invariant("Missing free descriptor table ID")
            .map_err(CopyTableError::Invalid)?;
        let copied = self.files.iter().filter_map(|(&fd, &slot)| {
            let slot = match range {
                Some(filter) => filter.copy(fd, slot)?,
                None => slot,
            };
            Some((fd, slot))
        });
        // Account for the copied B-tree entries before retaining any files.
        let storage = self
            .task
            .rootfs
            .ipc_storage
            .charge(256 + 48 * copied.clone().count())
            .map_err(CopyTableError::Guest)?;
        let entries: BTreeMap<_, _> = copied.collect();
        for file in entries.values().filter_map(|slot| slot.file) {
            self.task
                .files
                .get_mut(&file)
                .or_invariant("Missing file while copying a descriptor table")
                .map_err(CopyTableError::Invalid)?
                .duplicates += 1;
        }
        self.parked_files.insert(
            id,
            FileTable {
                slots: entries,
                _storage: Some(storage),
                ..FileTable::new(&self.task.rootfs.record_locks)
            },
        );
        Ok(id)
    }

    pub(super) fn unshare_files(
        &mut self,
        range: Option<CloseRange>,
    ) -> Result<u64, DiagnosticError> {
        if !self.threads.shares_files() {
            self.files.detach();
            return Ok(0);
        }
        match self.copy_file_table(range) {
            Ok(id) => {
                self.switch_file_table(id, false)?;
                self.threads.controls.file_table = id;
                Ok(0)
            }
            Err(CopyTableError::Guest(code)) => Ok(-i64::from(code) as u64),
            Err(CopyTableError::Invalid(error)) => Err(error),
        }
    }

    pub(super) fn close_range(
        &mut self,
        first: u32,
        last: u32,
        flags: u32,
    ) -> Result<u64, DiagnosticError> {
        if first > last
            || flags & !(UNSHARE | CLOEXEC | EXCEPT | CLOEXEC_ONLY) != 0
            || flags & CLOEXEC != 0 && flags & CLOEXEC_ONLY != 0
        {
            return Ok(-22i64 as u64);
        }
        let range = CloseRange { first, last, flags };
        if flags & UNSHARE != 0 {
            if self.threads.shares_files() {
                return self.unshare_files(Some(range));
            }
            self.files.detach();
        }
        let bounds = if flags & EXCEPT == 0 {
            first..=last
        } else {
            0..=u32::MAX
        };
        if flags & CLOEXEC != 0 {
            self.files.mark(*bounds.start(), *bounds.end());
            for (&fd, slot) in self.files.slots.range_mut(bounds) {
                if range.selected(fd, slot) {
                    slot.close_on_exec = true;
                }
            }
        } else {
            let closed: Vec<_> = self
                .files
                .range(bounds)
                .filter_map(|(&fd, slot)| range.selected(fd, slot).then_some(fd))
                .collect();
            for fd in closed {
                if let Some(file) = self.files.remove(&fd).and_then(|slot| slot.file) {
                    self.release_file(file)?;
                }
            }
        }
        Ok(0)
    }

    pub(in super::super) fn switch_file_table(
        &mut self,
        next: u32,
        last_user: bool,
    ) -> Result<(), DiagnosticError> {
        if last_user {
            while let Some((_, slot)) = self.files.slots.pop_first() {
                if let Some(file) = slot.file {
                    self.put_file(file)?;
                }
            }
        }
        let mut table = self
            .parked_files
            .remove(&next)
            .or_invariant("Missing suspended descriptor table")?;
        std::mem::swap(&mut self.files, &mut table);
        if !last_user {
            self.parked_files
                .insert(self.threads.controls.file_table, table);
        }
        Ok(())
    }

    pub(in super::super) fn files_for_thread(&self, tid: u64) -> Option<&FileTable> {
        let table = self.threads.file_table(tid)?;
        if table == self.threads.controls.file_table {
            Some(&self.files)
        } else {
            self.parked_files.get(&table)
        }
    }
}

// CLONE_FILES across processes shares the Linux descriptor table, but not
// the translated kernel addresses used by each process. Reconcile changed
// slots before scheduling another process. Ordinary fork never takes this path.
use super::super::super::Process;
use crate::kernel::KernelResult;

impl<'a, 'image> SyscallContext<'a, 'image> {
    pub(in super::super) fn available_slots(&self) -> usize {
        self.task
            .available_file_slots()
            .min(self.files.peer_capacity)
    }

    fn linked_table(&self, owner: &Rc<TableOwner>) -> Option<u32> {
        if Rc::ptr_eq(&self.files.owner, owner) {
            return Some(self.threads.controls.file_table);
        }
        self.parked_files
            .iter()
            .find_map(|(&id, table)| Rc::ptr_eq(&table.owner, owner).then_some(id))
    }

    fn linked_slots(&mut self, id: u32) -> Result<&mut BTreeMap<u32, Descriptor>, DiagnosticError> {
        if id == self.threads.controls.file_table {
            return Ok(&mut self.files.slots);
        }
        Ok(&mut self
            .parked_files
            .get_mut(&id)
            .or_invariant("Shared descriptor table disappeared")?
            .slots)
    }

    pub(in super::super::super) fn share_files_with(&mut self, child: &mut Self) {
        child.files.owner = self.files.owner.clone();
        // A pidfd may have been installed after copying the initial table.
        self.files.mark(0, u32::MAX);
    }

    pub(in super::super::super) fn reserve_peer_slots(
        &mut self,
        peers: &[Option<Process<'a, 'image>>],
    ) {
        if self.files.shared() {
            self.files.peer_capacity = peers
                .iter()
                .flatten()
                .map(|p| &p.kernel)
                .filter(|p| p.linked_table(&self.files.owner).is_some())
                .map(|p| p.task.available_file_slots())
                .min()
                .unwrap_or(usize::MAX);
        } else {
            self.files.peer_capacity = usize::MAX;
        }
    }

    pub(in super::super::super) fn publish_files(
        &mut self,
        memory: &mut [u8],
        peers: &mut [Option<Process<'a, 'image>>],
    ) -> KernelResult<()> {
        let Some((low, high)) = self.files.changed.take() else {
            return Ok(());
        };
        for peer in peers.iter_mut().flatten().map(|p| &mut p.kernel) {
            let Some(id) = peer.linked_table(&self.files.owner) else {
                continue;
            };
            let table = peer.linked_slots(id)?;
            let removed: Vec<_> = table
                .range(low..=high)
                .filter_map(|(&fd, _)| (!self.files.contains_key(&fd)).then_some(fd))
                .collect();
            for fd in removed {
                if let Some(file) = peer.linked_slots(id)?.remove(&fd).and_then(|v| v.file) {
                    // The initiating close has already released POSIX locks.
                    peer.put_file(file)?;
                }
            }
            let mut changed = Vec::new();
            for (&fd, &slot) in self.files.range(low..=high) {
                let Some(file) = slot.file.filter(|file| Some(*file) != self.control_file) else {
                    continue;
                };
                let old = peer.linked_slots(id)?.get(&fd).and_then(|v| v.file);
                let identity = self.task.file(file)?.exported.get();
                if let Some(old) = old
                    && identity
                        .zip(peer.task.file(old)?.exported.get())
                        .is_some_and(|(a, b)| Rc::ptr_eq(a, b))
                {
                    peer.linked_slots(id)?
                        .get_mut(&fd)
                        .or_invariant("Missing shared fd")?
                        .close_on_exec = slot.close_on_exec;
                    continue;
                }
                changed.push((fd, slot, file, old));
            }
            for (fd, slot, file, old) in changed {
                let identity = self.task.file(file)?.exported.get();
                let alias = identity.and_then(|key| {
                    peer.task.files.iter().find_map(|(&address, handle)| {
                        handle
                            .exported
                            .get()
                            .is_some_and(|other| Rc::ptr_eq(key, other))
                            .then_some(address)
                    })
                });
                let local = match alias {
                    Some(address) => {
                        peer.retain_file(address)?;
                        address
                    }
                    None => {
                        let description = self.describe_file(memory, file)?;
                        peer.install_file_description(memory, description)?
                    }
                };
                peer.linked_slots(id)?.insert(
                    fd,
                    Descriptor {
                        file: Some(local),
                        ..slot
                    },
                );
                if let Some(old) = old {
                    peer.put_file(old)?;
                }
            }
        }
        Ok(())
    }
}
