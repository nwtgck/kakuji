use std::ops::Range;

use crate::guest::memory::{read_u32, read_u64, write_u64};
use anyhow::{Context as _, bail, ensure};

use super::super::super::FileSource;
use super::super::super::address_space::{
    AddressSpace, MAP_FIXED, PAGE, USER_END, VM_ACCESS, VM_MAYSHARE, VM_SHARED, WRITE,
};
use super::{DEFAULT_MMAP_MIN_ADDR, Symbols, SyscallContext, entry, mmap, mprotect, mremap, msync};

impl SyscallContext<'_, '_> {
    // Linux walks the VMAs, validates ranges and flags, and takes a file
    // reference across each synchronous writeback. Guest mappings outlive
    // the original descriptor, so borrow the backing from the VMA itself.
    pub(super) fn msync_call(
        &mut self,
        memory: &mut [u8],
        call: &str,
        args: &[u64],
    ) -> anyhow::Result<u64> {
        let lock = self.task.mm + msync::ANON_18_FIELD_12 as u64;
        let file = self.msync_file;
        let refs = file + msync::FILE_FIELD_17 as u64;
        let vma_file = self.vma_scratch + msync::VM_AREA_STRUCT_FIELD_10 as u64;
        let pgoff = self.vma_scratch + msync::VM_AREA_STRUCT_FIELD_9 as u64;
        match (call, args) {
            ("down_read", &[address]) if address == lock && !self.task.stack_lock => {
                self.task.stack_lock = true;
            }
            ("up_read", &[address]) if address == lock && self.task.stack_lock => {
                self.task.stack_lock = false;
                write_u64(memory, vma_file, 0)?;
                write_u64(memory, pgoff, 0)?;
            }
            ("find_vma", &[mm, start]) if mm == self.task.mm => {
                let area = self.find_vma(memory, start, USER_END - 1, None)?;
                if area != 0 {
                    let base = read_u64(memory, area)?;
                    if let Some((_, offset)) = self.task.user.shared_mapping(base) {
                        write_u64(memory, vma_file, file)?;
                        write_u64(memory, pgoff, offset / PAGE as u64)?;
                        write_u64(memory, refs, 0)?;
                    } else {
                        write_u64(memory, vma_file, 0)?;
                        write_u64(memory, pgoff, 0)?;
                    }
                }
                return Ok(area);
            }
            ("vfs_fsync_range", &[handle, _, _, 1]) if handle == file => {
                // All writable shared mappings use guest tmpfs. The CPU and
                // the file already use the same pages, with no pending I/O.
                ensure!(
                    !self.task.stack_lock && read_u64(memory, refs)? == 1,
                    "Invalid guest msync reference"
                );
            }
            ("fput", &[handle]) if handle == file => {
                ensure!(
                    read_u64(memory, refs)? == 1,
                    "Unbalanced guest msync reference"
                );
                write_u64(memory, refs, 0)?;
            }
            _ => bail!("Unsupported Linux msync adapter {call}({args:?})"),
        }
        Ok(0)
    }

    // The translated mremap entry point validates the flags, aligns lengths
    // and walks each VMA in a fixed move. Keep the next address, not a tree
    // cursor that would be invalidated when we replace a mapping.
    pub(super) fn remap_next(
        &mut self,
        memory: &mut [u8],
        iter: u64,
        limit: u64,
    ) -> anyhow::Result<u64> {
        let cursor = iter + mremap::MA_STATE_FIELD_1 as u64;
        let start = read_u64(memory, cursor)?;
        let area = self.find_vma(memory, start, limit, None)?;
        if area != 0 {
            let end = read_u64(memory, area + mremap::ANON_FIELD_1 as u64)?;
            ensure!(end > start, "Guest remap iterator did not advance");
            write_u64(memory, cursor, end)?;
        }
        Ok(area)
    }

    pub(super) fn remap(&mut self, memory: &[u8], request: u64) -> anyhow::Result<u64> {
        const MAYMOVE: u64 = 1;
        const FIXED: u64 = 2;
        const DONTUNMAP: u64 = 4;
        ensure!(
            self.task.stack_lock
                && read_u64(memory, request + mremap::VMA_REMAP_STRUCT_FIELD_8 as u64)?
                    == self.vma_scratch,
            "Invalid Linux remap context"
        );
        let start = read_u64(memory, request)?;
        let old_len = read_u64(memory, request + mremap::VMA_REMAP_STRUCT_FIELD_1 as u64)?;
        let new_len = read_u64(memory, request + mremap::VMA_REMAP_STRUCT_FIELD_2 as u64)?;
        let flags = read_u64(memory, request + mremap::VMA_REMAP_STRUCT_FIELD_3 as u64)?;
        let address = read_u64(memory, request + mremap::VMA_REMAP_STRUCT_FIELD_4 as u64)?;
        let Some(end) = start.checked_add(old_len).filter(|&end| end <= USER_END) else {
            return Ok(-14i64 as u64); // EFAULT
        };
        let vm = &mut self.task.user;
        if flags & (FIXED | DONTUNMAP) == 0 {
            if new_len == old_len {
                return Ok(start);
            }
            if new_len < old_len {
                let tail = start + new_len;
                if let Err(error) = vm.unmap(tail, end - tail) {
                    return Ok(error.errno());
                }
                self.cpu.invalidate_pages(tail..end)?;
                return Ok(start);
            }
            if old_len != 0
                && let Some(new_end) = start.checked_add(new_len)
                && vm.extend_mapping(end, new_end)
            {
                return Ok(start);
            }
            if flags & MAYMOVE == 0 {
                return Ok(-12i64 as u64); // ENOMEM
            }
        }
        let target = if flags & FIXED != 0 {
            if address < DEFAULT_MMAP_MIN_ADDR {
                return Ok(-1i64 as u64); // EPERM
            }
            AddressSpace::range(address, new_len)
        } else if flags & DONTUNMAP != 0 && address >= DEFAULT_MMAP_MIN_ADDR {
            vm.find_free(address, new_len)
                .or_else(|_| vm.find_free(0, new_len))
        } else {
            vm.find_free(0, new_len)
        };
        let target = match target {
            Ok(target) => target,
            Err(error) => return Ok(error.errno()),
        };
        if !vm.has_budget() {
            self.cpu
                .snapshot_range(vm, start..start + old_len.min(new_len))?;
        }
        let source = start..end;
        if let Err(error) = vm.move_mapping(source.clone(), target.clone(), flags & DONTUNMAP != 0)
        {
            return Ok(error.errno());
        }
        let result = target.start;
        self.cpu.move_pages(vm, source, target)?;
        Ok(result)
    }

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
            ("mtree_load", &[tree, address]) => {
                ensure!(
                    tree == self.task.mm + mremap::ANON_4_FIELD_1 as u64,
                    "Unknown guest VMA tree"
                );
                self.find_vma(memory, address, address, None)
            }
            ("mas_pause", &[_]) => Ok(0), // remap_next saves a numeric cursor
            // Guest mappings are demand paged. The resident memory budget
            // is charged on first access, independently of virtual size.
            ("mlock_future_ok", &[mm, 0, _]) | ("may_expand_vm", &[mm, _, _])
                if mm == self.task.mm =>
            {
                Ok(1)
            }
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
            "Maple tree lookup without the mmap lock"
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
