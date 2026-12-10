use std::ops::Range;

use crate::guest::memory::{read_u64, write_u64};
use anyhow::{Context as _, bail, ensure};

use super::super::super::address_space::{AddressSpace, MAP_FIXED, PAGE, VM_ACCESS};
use super::{Symbols, SyscallContext, mmap, mprotect};

const VM_SHARED: u64 = 1 << 3;

impl SyscallContext<'_, '_> {
    pub(super) fn vm_call(
        &mut self,
        memory: &mut [u8],
        call: &str,
        args: &[u64],
    ) -> anyhow::Result<u64> {
        match (call, args) {
            ("__get_unmapped_area", &[_, address, len, _, flags, _]) => {
                let range = if flags & MAP_FIXED != 0 {
                    AddressSpace::range(address, len)
                } else {
                    self.task.user.find_free(address, len)
                };
                Ok(range
                    .map(|range| range.start)
                    .unwrap_or_else(|error| error.errno()))
            }
            ("mmap_region", &[file, address, len, flags, page_offset, _]) => {
                self.map_region(file, address, len, flags, page_offset)
            }
            ("mt_find", &[_, index, limit]) => {
                self.find_vma(memory, read_u64(memory, index)?, limit, None)
            }
            ("mas_find", &[iter, limit]) => {
                let start = read_u64(memory, iter + mmap::MA_STATE_FIELD_1 as u64)?;
                self.find_vma(memory, start, limit, Some(iter))
            }
            // The page map applies adjacent regions without a merge predecessor.
            ("mas_prev", &[_, _]) | ("can_do_mlock", []) | ("capable", &[_]) => Ok(0),
            ("memfd_check_seals_mmap", &[file, _]) => {
                self.task.file(file)?;
                Ok(0)
            }
            ("tlb_gather_mmu", &[tlb, mm]) => {
                ensure!(
                    mm == self.task.mm && self.task.stack_lock && self.tlb_gather.is_none(),
                    "Invalid guest TLB gather"
                );
                self.tlb_gather = Some(tlb);
                Ok(0)
            }
            ("tlb_finish_mmu", &[tlb]) => {
                ensure!(
                    self.tlb_gather.take() == Some(tlb),
                    "Invalid guest TLB finish"
                );
                Ok(0)
            }
            ("mprotect_fixup", &[iter, tlb, vma, _, start, end, flags]) => {
                ensure!(
                    self.task.stack_lock && self.tlb_gather == Some(tlb) && vma == self.vma_scratch,
                    "Invalid guest protection change"
                );
                let range = start..end;
                if let Err(error) = self.task.user.protect(range.clone(), flags) {
                    return Ok(error.errno());
                }
                self.cpu.protect_pages(range, flags & VM_ACCESS)?;
                write_u64(memory, iter + mmap::MA_STATE_FIELD_1 as u64, end)?;
                write_u64(memory, iter + mmap::MA_STATE_FIELD_2 as u64, end - 1)?;
                Ok(0)
            }
            _ => bail!("Unsupported Linux VM adapter {call}({args:?})"),
        }
    }

    fn map_region(
        &mut self,
        file: u64,
        address: u64,
        len: u64,
        flags: u64,
        page_offset: u64,
    ) -> anyhow::Result<u64> {
        ensure!(
            self.task.stack_lock,
            "Guest mapping requires the mmap write lock"
        );
        if flags & VM_SHARED != 0 {
            return Ok(-95i64 as u64);
        }
        let range = match AddressSpace::range(address, len) {
            Ok(range) => range,
            Err(error) => return Ok(error.errno()),
        };
        let backing = if file != 0 {
            let offset = page_offset
                .checked_mul(PAGE as u64)
                .context("Guest mmap file offset overflow")?;
            Some((self.task.file(file)?.bytes, offset))
        } else {
            None
        };
        match self
            .task
            .user
            .install_mapping(range.clone(), flags, backing)
        {
            Ok(mapped) => {
                self.cpu.invalidate_pages(range)?;
                Ok(mapped)
            }
            Err(error) => Ok(error.errno()),
        }
    }

    pub(super) fn unmap_vmas(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        range: Range<u64>,
        unlock: bool,
    ) -> anyhow::Result<u64> {
        ensure!(
            self.task.stack_lock,
            "Guest unmap requires the mmap write lock"
        );
        let size = range
            .end
            .checked_sub(range.start)
            .context("Invalid Linux unmap range")?;
        if let Err(error) = self.task.user.unmap(range.start, size) {
            return Ok(error.errno());
        }
        self.cpu.invalidate_pages(range)?;
        if unlock {
            let mm = self.task.mm;
            mmap::mmap_write_unlock(memory, symbols, self, mm)?;
        }
        Ok(0)
    }

    fn find_vma(
        &mut self,
        memory: &mut [u8],
        start: u64,
        limit: u64,
        iter: Option<u64>,
    ) -> anyhow::Result<u64> {
        ensure!(
            self.task.stack_lock,
            "Maple tree lookup without the mmap write lock"
        );
        let Some((range, flags)) = self.task.user.next_mapping(start, limit) else {
            return Ok(0);
        };
        let area = self.vma_scratch;
        write_u64(memory, area, range.start)?;
        write_u64(memory, area + mprotect::ANON_FIELD_1 as u64, range.end)?;
        write_u64(memory, area + mmap::VM_AREA_STRUCT_FIELD_3 as u64, flags)?;
        if let Some(iter) = iter {
            write_u64(memory, iter + mmap::MA_STATE_FIELD_1 as u64, range.start)?;
            write_u64(memory, iter + mmap::MA_STATE_FIELD_2 as u64, range.end - 1)?;
        }
        Ok(area)
    }
}
