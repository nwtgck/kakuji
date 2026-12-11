use std::ops::Range;

use crate::guest::memory::{read_u32, read_u64, write_u64};
use anyhow::{Context as _, bail, ensure};

use super::super::super::FileSource;
use super::super::super::address_space::{
    AddressSpace, MAP_FIXED, PAGE, VM_ACCESS, VM_MAYSHARE, VM_SHARED, WRITE,
};
use super::{Symbols, SyscallContext, entry, mmap, mprotect};

impl SyscallContext<'_, '_> {
    pub(super) fn madvise(&mut self, memory: &[u8], regs: u64) -> anyhow::Result<u64> {
        const MADV_DONTNEED: u64 = 4;
        let start = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let length = read_u64(memory, regs + 8)?;
        let advice = read_u32(memory, regs + 16)?;
        if advice != MADV_DONTNEED {
            return Ok(-22i64 as u64); // EINVAL
        }
        if length == 0 && start.is_multiple_of(PAGE as u64) {
            return Ok(0);
        }
        let Ok(range) = AddressSpace::range(start, length) else {
            return Ok(-22i64 as u64);
        };
        let mapped = self.task.user.discard(range.clone());
        self.cpu.invalidate_pages(range)?;
        Ok(if mapped { 0 } else { -12i64 as u64 })
    }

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
                // Matching protections can join fragments of one mapping.
                // The Linux iterator resumes after the resulting range.
                let (merged, _) = self
                    .task
                    .user
                    .next_mapping(start, end - 1)
                    .context("Protected range has no guest mapping")?;
                write_u64(memory, iter + mmap::MA_STATE_FIELD_1 as u64, merged.end)?;
                write_u64(memory, iter + mmap::MA_STATE_FIELD_2 as u64, merged.end - 1)?;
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
        let range = match AddressSpace::range(address, len) {
            Ok(range) => range,
            Err(error) => return Ok(error.errno()),
        };
        // /dev/zero creates a new zero-filled mapping with no file backing.
        let file = if file != 0
            && matches!(
                self.task.file(file)?.data,
                crate::image::FileData::Device(crate::image::Device::Zero)
            ) {
            0
        } else {
            file
        };
        let mapping = if file != 0 {
            let handle = self.task.file(file)?;
            let offset = page_offset
                .checked_mul(PAGE as u64)
                .context("Guest mmap file offset overflow")?;
            if handle
                .temporary
                .as_ref()
                .is_some_and(|node| !node.is_file())
                || matches!(handle.data, crate::image::FileData::Device(_))
            {
                return Ok(-19i64 as u64); // ENODEV
            }
            match handle.source() {
                FileSource::Temporary(node) if flags & VM_MAYSHARE != 0 => {
                    let mut flags = flags;
                    if node.write_sealed() {
                        if flags & WRITE != 0 {
                            return Ok(-1i64 as u64);
                        }
                        flags &= !(WRITE << 4);
                    }
                    let Some(memory) = &self.task.rootfs.shared_memory else {
                        return Ok(-95i64 as u64); // EOPNOTSUPP
                    };
                    if let Err(errno) = node.share(memory) {
                        return Ok((-i64::from(errno)) as u64);
                    }
                    self.task
                        .user
                        .install_shared_mapping(range.clone(), flags, node, offset)
                }
                FileSource::Image(_) if flags & VM_SHARED != 0 => return Ok(-95i64 as u64),
                source => {
                    self.task
                        .user
                        .install_mapping(range.clone(), flags, Some((source, offset)))
                }
            }
        } else if flags & VM_SHARED != 0 {
            let rootfs = self.task.rootfs;
            let Some(memory) = &rootfs.shared_memory else {
                return Ok(-95i64 as u64); // EOPNOTSUPP
            };
            let node = match rootfs.temporary.borrow_mut().shared_anonymous(
                memory,
                self.task.credentials.effective(),
                range.end - range.start,
            ) {
                Ok(node) => node,
                Err(errno) => return Ok((-i64::from(errno)) as u64),
            };
            self.task
                .user
                .install_shared_mapping(range.clone(), flags, node, 0)
        } else {
            self.task.user.install_mapping(range.clone(), flags, None)
        };
        match mapping {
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
