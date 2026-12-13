use crate::diagnostic::Required as _;
use crate::diagnostic::{bail, ensure};
use crate::kernel::KernelResult;
use std::ops::Range;

use crate::guest::memory::{read_u32, read_u64, write_u64};

use super::super::super::FileSource;
use super::super::super::address_space::{
    AddressSpace, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MapError, PAGE, READ, SpanError,
    USER_END, VM_MAYSHARE, VM_SHARED, WRITE, page_permissions,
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
    ) -> KernelResult<u64> {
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
    ) -> KernelResult<u64> {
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

    pub(super) fn remap(&mut self, memory: &[u8], request: u64) -> KernelResult<u64> {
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
            match vm.find_free(address, new_len) {
                Ok(range) => Ok(range),
                Err(MapError::Invalid | MapError::Exists | MapError::Limit) => {
                    vm.find_free(0, new_len)
                }
            }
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

    pub(super) fn mincore(&mut self, memory: &[u8], regs: u64) -> KernelResult<u64> {
        let mut address = read_u64(memory, regs)?;
        let length = read_u64(memory, regs + 8)?;
        let mut output = read_u64(memory, regs + 16)?;
        if !address.is_multiple_of(PAGE as u64) {
            return Ok(-22i64 as u64); // EINVAL
        }
        if address > USER_END || length > USER_END - address {
            return Ok(-12i64 as u64); // ENOMEM
        }
        let mut pages = length.div_ceil(PAGE as u64);
        if output > USER_END || pages > USER_END - output {
            return Ok(-14i64 as u64); // EFAULT
        }
        // One byte per page, in bounded batches. An observation must not
        // fault in the pages being queried.
        let mut bytes = [0u8; PAGE];
        while pages != 0 {
            let count = pages.min(PAGE as u64);
            let batch = &mut bytes[..count as usize];
            for (i, byte) in batch.iter_mut().enumerate() {
                let Some(cached) = self.task.user.page_cached(address) else {
                    if i != 0 && self.store_user(output, &batch[..i])? != 0 {
                        return Ok(-14i64 as u64);
                    }
                    return Ok(-12i64 as u64);
                };
                *byte = u8::from(cached || self.cpu.page_resident(address));
                address += PAGE as u64;
            }
            if self.store_user(output, batch)? != 0 {
                return Ok(-14i64 as u64);
            }
            output += count;
            pages -= count;
        }
        Ok(0)
    }

    pub(super) fn madvise(&mut self, memory: &[u8], regs: u64) -> KernelResult<u64> {
        const MADV_NORMAL: u64 = 0;
        const MADV_WILLNEED: u64 = 3;
        const MADV_DONTNEED: u64 = 4;
        let start = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let length = read_u64(memory, regs + 8)?;
        let advice = read_u32(memory, regs + 16)?;
        if !matches!(advice, MADV_NORMAL..=MADV_WILLNEED | MADV_DONTNEED) {
            return Ok(-22i64 as u64); // EINVAL
        }
        // Linux walks the mapped part of a valid span and reports ENOMEM
        // for holes. Only bad arithmetic or alignment produces EINVAL.
        let range = match AddressSpace::page_span(start, length) {
            Ok(range) => range,
            Err(SpanError::Empty) => return Ok(0),
            Err(SpanError::Unaligned | SpanError::Overflow) => return Ok(-22i64 as u64),
        };
        if advice != MADV_DONTNEED {
            // NORMAL, RANDOM, SEQUENTIAL and WILLNEED are readahead hints.
            // The interpreter still populates pages on demand.
            return Ok(if self.task.user.covers(&range) {
                0
            } else {
                -12i64 as u64
            });
        }
        let mapped = self.task.user.discard(range.clone());
        self.cpu.invalidate_pages(range)?;
        Ok(if mapped { 0 } else { -12i64 as u64 })
    }

    // Kernel-build generates this closed set and each argument count.
    // Leave the match exhaustive so adding an adapter requires a policy here.
    pub(super) fn kernel_call(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        operation: super::generated::KernelOp,
    ) -> KernelResult<u64> {
        use super::generated::KernelOp;
        match operation {
            KernelOp::Capable([capability]) => {
                // Only CAP_SYS_RESOURCE, for the guest's own hard limit.
                Ok(u64::from(capability == 24 && self.task.credentials.root()))
            }
            KernelOp::LockMmap([lock]) => self.task.call(memory, "down_write_killable", &[lock]),
            KernelOp::UnlockMmap([lock]) => self.task.call(memory, "up_write", &[lock]),
            KernelOp::ResetVmaSeqcounts([mm]) => {
                ensure!(mm == self.task.mm, "Unknown guest address space");
                // Guest VMA lookups are serialized. No per-VMA readers
                // cache sequence numbers across a write-lock rollover.
                Ok(0)
            }
            KernelOp::TraceEnter(_) | KernelOp::TraceExit(_) => {
                bail!("Unexpected syscall tracing flag on a guest task")
            }
            KernelOp::TaskPid([task, kind, namespace]) => {
                ensure!(
                    task == self.task.current_task && namespace == 0 && kind <= 1,
                    "Unknown guest thread"
                );
                Ok(if kind == 0 {
                    self.threads.tid()
                } else {
                    self.task.pid
                })
            }
            KernelOp::GrowHeap([_, predecessor, address, len, flags]) => {
                ensure!(
                    predecessor == 0 && flags == 0,
                    "Unexpected guest brk flags or predecessor"
                );
                ensure!(
                    self.task.stack_lock,
                    "Heap mapping without the mmap write lock"
                );
                Ok(
                    match self.task.user.map(
                        address,
                        len,
                        READ | WRITE,
                        MAP_PRIVATE | MAP_FIXED_NOREPLACE,
                        None,
                    ) {
                        Ok(_) => 0,
                        Err(error) => error.errno(),
                    },
                )
            }
            KernelOp::Unmap([_, _, _, start, end, _, unlock]) => {
                self.unmap_vmas(memory, symbols, start..end, unlock != 0)
            }
            KernelOp::VmaIsShmem([area]) => {
                ensure!(area == self.vma_scratch, "Unknown guest VMA");
                let base = read_u64(memory, area)?;
                Ok(u64::from(self.task.user.shared_mapping(base).is_some()))
            }
            // Guest file mappings do not provide custom protection callbacks.
            KernelOp::ProtectCallback(_) => Ok(-95i64 as u64),
            KernelOp::MtreeLoad([tree, address]) => {
                ensure!(
                    tree == self.task.mm + mremap::ANON_4_FIELD_1 as u64,
                    "Unknown guest VMA tree"
                );
                self.find_vma(memory, address, address, None)
            }
            KernelOp::MasPause([_]) => Ok(0), // remap_next saves a numeric cursor
            KernelOp::Populate([start, len, ignore_errors]) => {
                ensure!(ignore_errors == 1, "Expected best-effort Linux population");
                match AddressSpace::range(start, len) {
                    Ok(range) => self.cpu.populate(&mut self.task.user, range)?,
                    Err(MapError::Invalid | MapError::Exists | MapError::Limit) => {}
                }
                Ok(0)
            }
            // Guest mappings are demand paged. The resident memory budget
            // is charged on first access, independently of virtual size.
            KernelOp::MlockFutureOk([mm, flags, _]) => {
                ensure!(mm == self.task.mm, "Unknown guest address space");
                Ok(u64::from(flags == 0))
            }
            KernelOp::MayExpand([mm, _, _]) => {
                ensure!(mm == self.task.mm, "Unknown guest address space");
                Ok(1)
            }
            KernelOp::FindArea([_, address, len, _, flags, _]) => {
                let range = if flags & MAP_FIXED != 0 {
                    AddressSpace::range(address, len)
                } else {
                    self.task.user.find_free(address, len)
                };
                Ok(range
                    .map(|range| range.start)
                    .unwrap_or_else(|error| error.errno()))
            }
            KernelOp::MapRegion([file, address, len, flags, page_offset, _]) => {
                self.map_region(memory, file, address, len, flags, page_offset)
            }
            KernelOp::MtFind([_, index, limit]) => {
                self.find_vma(memory, read_u64(memory, index)?, limit, None)
            }
            KernelOp::MasFind([iter, limit]) => {
                let start = read_u64(memory, iter + mmap::MA_STATE_FIELD_1 as u64)?;
                self.find_vma(memory, start, limit, Some(iter))
            }
            // The page map applies adjacent regions without a merge predecessor.
            KernelOp::MasPrev(_) | KernelOp::CanLock([]) => Ok(0),
            KernelOp::CheckSeals([file, _]) => {
                self.task.file(file)?;
                Ok(0)
            }
            KernelOp::BeginTlbGather([tlb, mm]) => {
                ensure!(
                    mm == self.task.mm && self.task.stack_lock && self.tlb_gather.is_none(),
                    "Invalid guest TLB gather"
                );
                self.tlb_gather = Some(tlb);
                Ok(0)
            }
            KernelOp::EndTlbGather([tlb]) => {
                ensure!(
                    self.tlb_gather.take() == Some(tlb),
                    "Invalid guest TLB finish"
                );
                Ok(0)
            }
            KernelOp::Protect([iter, tlb, vma, _, start, end, flags]) => {
                ensure!(
                    self.task.stack_lock && self.tlb_gather == Some(tlb) && vma == self.vma_scratch,
                    "Invalid guest protection change"
                );
                let range = start..end;
                if let Err(error) = self.task.user.protect(range.clone(), flags) {
                    return Ok(error.errno());
                }
                self.cpu.protect_pages(range, page_permissions(flags))?;
                // Matching protections can join fragments of one mapping.
                // The Linux iterator resumes after the resulting range.
                let (merged, _) = self
                    .task
                    .user
                    .next_mapping(start, end - 1)
                    .or_invariant("Protected range has no guest mapping")?;
                write_u64(memory, iter + mmap::MA_STATE_FIELD_1 as u64, merged.end)?;
                write_u64(memory, iter + mmap::MA_STATE_FIELD_2 as u64, merged.end - 1)?;
                Ok(0)
            }
        }
    }

    fn map_region(
        &mut self,
        memory: &[u8],
        file: u64,
        address: u64,
        len: u64,
        flags: u64,
        page_offset: u64,
    ) -> KernelResult<u64> {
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
            let Some(offset) = page_offset.checked_mul(PAGE as u64) else {
                return Ok(-75i64 as u64); // EOVERFLOW
            };
            if handle
                .temporary
                .as_ref()
                .is_some_and(|node| !node.is_file())
                || matches!(handle.data, crate::image::FileData::Device(_))
            {
                return Ok(-19i64 as u64); // ENODEV
            }
            let source = handle.source();
            let description = Some(self.file_state(memory, file)?);
            match source {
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
                    self.task.user.install_shared_mapping(
                        range.clone(),
                        flags,
                        node,
                        offset,
                        description,
                    )
                }
                FileSource::Image(_) if flags & VM_SHARED != 0 => return Ok(-95i64 as u64),
                source => self.task.user.install_mapping(
                    range.clone(),
                    flags,
                    Some((source, offset)),
                    description,
                ),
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
                .install_shared_mapping(range.clone(), flags, node, 0, None)
        } else {
            self.task
                .user
                .install_mapping(range.clone(), flags, None, None)
        };
        match mapping {
            Ok(mapped) => {
                if let Some(handle) = self.task.files.get(&file) {
                    self.task.user.bind_mapping(mapped, &handle.binding);
                }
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
    ) -> KernelResult<u64> {
        ensure!(
            self.task.stack_lock,
            "Guest unmap requires the mmap write lock"
        );
        let size = range
            .end
            .checked_sub(range.start)
            .or_invariant("Invalid Linux unmap range")?;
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
    ) -> KernelResult<u64> {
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
