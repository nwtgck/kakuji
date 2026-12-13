// CLONE_VM processes have independent registers, kernel workspaces and
// scheduling state. Exactly one of them owns the live user mappings and
// CPU page tables. Moving those together costs no work per resident page.
use std::cell::Cell;
use std::rc::Rc;

use super::{Process, SyscallContext};
use crate::diagnostic::{DiagnosticError, Required as _};
use crate::guest::memory::{read_u64, write_u64};
use crate::kernel::{ANON_12_FIELD_33, KernelResult};

pub(super) struct Vm {
    pub(super) id: u64,
    pub(super) holder: Cell<u64>,
}

impl<'a, 'image> SyscallContext<'a, 'image> {
    pub(super) fn shares_vm(&self) -> bool {
        Rc::strong_count(&self.vm) > 1
    }

    pub(super) fn give_vm_to(&mut self, next: &mut Self, memory: &mut [u8]) -> KernelResult<()> {
        debug_assert_eq!(self.vm.holder.get(), self.task.pid);
        debug_assert!(Rc::ptr_eq(&self.vm, &next.vm));
        let brk = read_u64(memory, self.task.mm + ANON_12_FIELD_33 as u64)?;
        write_u64(memory, next.task.mm + ANON_12_FIELD_33 as u64, brk)?;
        self.cpu.give_pages_to(next.cpu)?;
        std::mem::swap(&mut self.task.user, &mut next.task.user);
        self.task.user.dump_restricted = next.task.user.dump_restricted;
        self.vm.holder.set(next.task.pid);
        Ok(())
    }

    pub(super) fn activate_vm(
        &mut self,
        peers: &mut [Option<Process<'a, 'image>>],
        memory: &mut [u8],
    ) -> KernelResult<()> {
        let pid = self.vm.holder.get();
        if pid == self.task.pid {
            return Ok(());
        }
        let owner = peers
            .iter_mut()
            .flatten()
            .find(|p| p.kernel.task.pid == pid)
            .or_invariant("Missing owner of a guest address space")?;
        owner.kernel.give_vm_to(self, memory)
    }

    pub(super) fn leave_vm(
        &mut self,
        peers: &mut [Option<Process<'a, 'image>>],
        memory: &mut [u8],
    ) -> KernelResult<()> {
        if !self.shares_vm() {
            return Ok(());
        }
        self.clear_thread_tid(memory)?;
        let next = peers
            .iter_mut()
            .flatten()
            .find(|p| Rc::ptr_eq(&p.kernel.vm, &self.vm))
            .or_invariant("Missing survivor of a shared address space")?;
        self.give_vm_to(&mut next.kernel, memory)
    }

    // An observer of a different process can read its maps while the
    // scheduler has lent that process's pages to another member of its mm.
    pub(super) fn vm_source<'call>(
        &'call self,
        caller: &'call Self,
        peers: &'call [Option<Process<'a, 'image>>],
    ) -> Result<&'call Self, DiagnosticError> {
        let holder = self.vm.holder.get();
        if holder == self.task.pid {
            return Ok(self);
        }
        if holder == caller.task.pid {
            return Ok(caller);
        }
        peers
            .iter()
            .flatten()
            .map(|p| &p.kernel)
            .find(|p| p.task.pid == holder)
            .or_invariant("Missing guest mappings for procfs")
    }

    pub(super) fn publish_dump_policy(&self, peers: &mut [Option<Process<'a, 'image>>]) {
        if self.shares_vm() {
            for peer in peers.iter_mut().flatten() {
                if Rc::ptr_eq(&peer.kernel.vm, &self.vm) {
                    peer.kernel.task.user.dump_restricted = self.task.user.dump_restricted;
                    peer.kernel.publish_proc_links();
                }
            }
        }
    }
}
