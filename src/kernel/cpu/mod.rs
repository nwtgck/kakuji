mod aarch64;
mod decode;
mod float;
#[cfg(kakuji_kwemu)]
mod kwemu;
#[cfg(test)]
mod tests;
mod vector;

use std::collections::BTreeMap;
use std::ops::Range;
use std::rc::Rc;

use anyhow::{Context as _, bail, ensure};

use crate::guest::memory_budget::Page;
use crate::guest::shared_memory::SharedPage;
#[cfg(kakuji_kwemu)]
use crate::host::process::CpuPipes;

use super::Observer;
use super::address_space::{AddressSpace, EXECUTE, PAGE, READ, WRITE};
use super::tmpfs::TempNode;

const SLICE: u64 = 250_000;
const MAX_PAGE_READ_BATCH: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Registers {
    pub(super) x: [u64; 31],
    pub(super) sp: u64,
    pub(super) pc: u64,
    pub(super) nzcv: u32,
    pub(super) fpcr: u32,
    pub(super) fpsr: u32,
    pub(super) tpidr_el0: u64,
    pub(super) simd: [[u64; 2]; 32],
}

impl Registers {
    fn new(pc: u64, sp: u64) -> Self {
        Self {
            x: [0; 31],
            sp,
            pc,
            nzcv: 0,
            fpcr: 0,
            fpsr: 0,
            tpidr_el0: 0,
            simd: [[0; 2]; 32],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Access {
    Read,
    Write,
    Execute,
}

impl Access {
    fn permission(self) -> u64 {
        match self {
            Self::Read => READ,
            Self::Write => WRITE,
            Self::Execute => EXECUTE,
        }
    }
}

// Exceptions that could not be resolved by the guest memory manager.
#[derive(Clone, Copy)]
pub(super) enum CpuFault {
    Illegal(u32),
    Memory {
        address: u64,
        access: Access,
        mapped: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Stop {
    Budget,
    Syscall,
    Fault {
        address: u64,
        access: Access,
    },
    Illegal(u32),
    Breakpoint(u32),
    Misaligned(u64),
    #[cfg(kakuji_kwemu)]
    Interrupt,
    OutOfMemory,
}

trait Engine {
    fn reset(&mut self, registers: &Registers) -> anyhow::Result<()>;
    fn run(&mut self, budget: u64) -> anyhow::Result<CpuEvent>;
    fn save_registers(&mut self) -> anyhow::Result<Registers>;
    fn restore_registers(
        &mut self,
        registers: &Registers,
        awaiting_result: bool,
    ) -> anyhow::Result<()>;
    fn map_page(&mut self, base: u64, permissions: u64, bytes: [u8; PAGE]) -> anyhow::Result<()>;
    fn map_managed(
        &mut self,
        _base: u64,
        _permissions: u64,
        _page: Rc<Page>,
    ) -> anyhow::Result<()> {
        bail!("This CPU cannot map memory managed by the guest budget")
    }
    fn managed_page(&mut self, _base: u64) -> Option<Rc<Page>> {
        None
    }
    fn map_shared(&mut self, base: u64, permissions: u64, page: &SharedPage) -> anyhow::Result<()>;
    fn read_page(&mut self, base: u64) -> anyhow::Result<[u8; PAGE]>;
    fn read_pages(&mut self, addresses: &[u64], pages: &mut [[u8; PAGE]]) -> anyhow::Result<()> {
        for (&address, page) in addresses.iter().zip(pages) {
            *page = self.read_page(address)?;
        }
        Ok(())
    }
    fn write_page(&mut self, base: u64, offset: usize, bytes: &[u8]) -> anyhow::Result<()>;
    fn unmap(&mut self, range: Range<u64>) -> anyhow::Result<()>;
    fn protect(&mut self, range: Range<u64>, permissions: u64) -> anyhow::Result<()>;
    fn syscall_result(&mut self, value: u64) -> anyhow::Result<()>;
    fn finish(&mut self) -> anyhow::Result<()>;
}

#[derive(Debug)]
pub(super) struct CpuEvent {
    pub(super) stop: Stop,
    pub(super) instructions: u64,
    pub(super) pc: u64,
    pub(super) sp: u64,
    pub(super) registers: [u64; 31],
}

impl CpuEvent {
    pub(super) fn syscall(&self) -> u64 {
        self.registers[8]
    }
}

pub(super) struct CpuProbe {
    engine: Box<dyn Engine>,
    resident: BTreeMap<u64, ResidentPage>,
    pub(super) peak_resident_pages: usize,
    shared_pages: BTreeMap<u64, ResidentSharedPage>,
    shared_revision: u64,
    pub(super) retired: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResidentPage {
    Reproducible,
    PrivateSnapshot,
    Shared,
}

struct ResidentSharedPage {
    node: Rc<TempNode>,
    offset: u64,
    page: Rc<SharedPage>,
}

pub(super) enum UserString {
    Value(Vec<u8>),
    Fault,
    TooLong,
}

impl CpuProbe {
    pub(super) fn resident_pages(&self) -> usize {
        self.resident.len()
    }

    pub(super) fn shareable_pages(&self, vm: &AddressSpace<'_>) -> usize {
        self.resident
            .iter()
            .filter(|&(&base, &kind)| match kind {
                ResidentPage::Shared => true,
                ResidentPage::Reproducible => vm.file_backed(base),
                ResidentPage::PrivateSnapshot => false,
            })
            .count()
    }

    #[cfg(kakuji_kwemu)]
    pub(super) fn new(pipes: CpuPipes) -> Self {
        Self::with_engine(kwemu::Kwemu::new(pipes))
    }

    pub(super) fn rust_with_limit(bytes: u64) -> Self {
        Self::with_engine(aarch64::Interpreter::with_limit(bytes))
    }

    fn with_engine(engine: impl Engine + 'static) -> Self {
        Self {
            engine: Box::new(engine),
            resident: BTreeMap::new(),
            peak_resident_pages: 0,
            shared_pages: BTreeMap::new(),
            shared_revision: 0,
            retired: 0,
        }
    }

    #[cfg(test)]
    pub(super) fn start(pc: u64, sp: u64) -> anyhow::Result<Self> {
        let mut cpu = Self::with_engine(aarch64::Interpreter::new());
        cpu.boot(pc, sp)?;
        Ok(cpu)
    }

    fn reset(&mut self, registers: &Registers) -> anyhow::Result<()> {
        self.engine.reset(registers)?;
        self.resident.clear();
        self.peak_resident_pages = 0;
        self.shared_pages.clear();
        self.retired = 0;
        Ok(())
    }

    pub(super) fn boot(&mut self, pc: u64, sp: u64) -> anyhow::Result<()> {
        self.reset(&Registers::new(pc, sp))
    }

    pub(super) fn fork_cpu(&mut self, child: &mut Self, stack: u64) -> anyhow::Result<()> {
        let mut registers = self.save_registers()?;
        registers.x[0] = 0;
        if stack != 0 {
            registers.sp = stack;
        }
        child.reset(&registers)
    }

    pub(super) fn save_registers(&mut self) -> anyhow::Result<Registers> {
        self.engine.save_registers()
    }

    pub(super) fn restore_registers(
        &mut self,
        registers: &Registers,
        awaiting_result: bool,
    ) -> anyhow::Result<()> {
        self.engine.restore_registers(registers, awaiting_result)
    }

    pub(super) fn snapshot_memory(&mut self, vm: &mut AddressSpace<'_>) -> anyhow::Result<()> {
        self.snapshot_range(vm, ..)
    }

    pub(super) fn snapshot_range(
        &mut self,
        vm: &mut AddressSpace<'_>,
        range: impl std::ops::RangeBounds<u64>,
    ) -> anyhow::Result<()> {
        let mut private_pages = self
            .resident
            .range(range)
            .filter_map(|(&base, &kind)| (kind == ResidentPage::PrivateSnapshot).then_some(base));
        if vm.has_budget() {
            for base in private_pages {
                let page = self
                    .engine
                    .managed_page(base)
                    .context("Missing budgeted CPU page")?;
                vm.snapshot_managed_page(base, page);
            }
            return Ok(());
        }
        let mut addresses = [0; MAX_PAGE_READ_BATCH];
        let mut pages = [[0; PAGE]; MAX_PAGE_READ_BATCH];
        loop {
            let mut count = 0;
            for (slot, address) in addresses.iter_mut().zip(private_pages.by_ref()) {
                *slot = address;
                count += 1;
            }
            if count == 0 {
                return Ok(());
            }
            self.engine
                .read_pages(&addresses[..count], &mut pages[..count])?;
            for (&base, page) in addresses[..count].iter().zip(&pages) {
                vm.snapshot_resident_page(base, *page)?;
            }
        }
    }

    pub(super) fn resume_vfork(
        &mut self,
        parent: &AddressSpace<'_>,
        child: &AddressSpace<'_>,
    ) -> anyhow::Result<()> {
        let changed: Vec<_> = self
            .resident
            .keys()
            .copied()
            .filter(|&base| !parent.same_vfork_page(child, base))
            .collect();
        for run in changed.chunk_by(|&left, &right| right == left + PAGE as u64) {
            self.invalidate_pages(run[0]..run[run.len() - 1] + PAGE as u64)?;
        }
        Ok(())
    }

    pub(super) fn run(&mut self) -> anyhow::Result<CpuEvent> {
        let event = self.engine.run(SLICE)?;
        ensure!(
            event.instructions >= self.retired
                && (event.stop != Stop::Budget || event.instructions - self.retired == SLICE),
            "CPU returned an invalid retired instruction count"
        );
        self.retired = event.instructions;
        Ok(event)
    }

    // Only guest address and protection failures are synchronous signals.
    // A host allocation or engine error still propagates to the scheduler.
    fn resolve_page(
        &mut self,
        vm: &AddressSpace<'_>,
        address: u64,
        access: Access,
    ) -> anyhow::Result<bool> {
        let base = address & !(PAGE as u64 - 1);
        let Some(permissions) = vm.permissions(address) else {
            return Ok(false);
        };
        if permissions & access.permission() == 0 {
            return Ok(false);
        }
        ensure!(
            !self.resident.contains_key(&base),
            "Unexpected fault in resident guest page {base:#x}"
        );
        let resident = if let Some((node, offset)) = vm.shared_mapping(base) {
            let page = node
                .shared_page(offset)
                .map_err(std::io::Error::from_raw_os_error)
                .context("Resolving a shared guest page")?;
            self.engine.map_shared(base, permissions, &page)?;
            if self.shared_pages.is_empty() {
                self.shared_revision = page.revision();
            }
            self.shared_pages.insert(
                base,
                ResidentSharedPage {
                    node: node.clone(),
                    offset,
                    page,
                },
            );
            ResidentPage::Shared
        } else {
            if let Some(page) = vm.managed_page(base)? {
                self.engine.map_managed(base, permissions, page)?;
            } else {
                self.engine
                    .map_page(base, permissions, vm.materialize(base)?)?;
            }
            if permissions & WRITE != 0 || vm.private_file_can_change(base) {
                ResidentPage::PrivateSnapshot
            } else {
                ResidentPage::Reproducible
            }
        };
        self.resident.insert(base, resident);
        self.peak_resident_pages = self.peak_resident_pages.max(self.resident.len());
        Ok(true)
    }

    #[cfg(test)]
    pub(super) fn until_syscall(&mut self, vm: &AddressSpace<'_>) -> anyhow::Result<CpuEvent> {
        let event = self.run_to_event(vm, false, &mut ())?;
        ensure!(
            event.stop == Stop::Syscall,
            "Unexpected CPU stop: {:?}",
            event.stop
        );
        Ok(event)
    }

    pub(super) fn run_to_event(
        &mut self,
        vm: &AddressSpace<'_>,
        preempt: bool,
        observer: &mut impl Observer,
    ) -> anyhow::Result<CpuEvent> {
        loop {
            let event = self.run()?;
            match event.stop {
                Stop::Budget if preempt => return Ok(event),
                Stop::Budget => continue,
                Stop::Syscall => return Ok(event),
                Stop::OutOfMemory => return Err(std::io::Error::from_raw_os_error(12).into()),
                Stop::Fault { address, access } => {
                    if !observer
                        .page_fault(|| self.resolve_page(vm, address, access))
                        .with_context(|| {
                            format!("Resolving EL0 page fault at PC {:#x}", event.pc)
                        })?
                    {
                        return Ok(event);
                    }
                }
                Stop::Illegal(_) => return Ok(event),
                Stop::Breakpoint(word) => {
                    bail!(
                        "CPU stopped at PC {:#x} on instruction {word:#010x}: {:?}",
                        event.pc,
                        event.stop
                    )
                }
                stop => bail!("CPU stopped at PC {:#x}: {stop:?}", event.pc),
            }
        }
    }

    #[cfg(test)]
    pub(super) fn resident_page(&mut self, base: u64) -> anyhow::Result<[u8; PAGE]> {
        ensure!(
            self.resident.contains_key(&base),
            "Missing resident guest page {base:#x}"
        );
        self.engine.read_page(base)
    }

    pub(super) fn page_for_read(
        &mut self,
        vm: &AddressSpace<'_>,
        base: u64,
    ) -> anyhow::Result<Option<[u8; PAGE]>> {
        if !vm.permissions(base).is_some_and(|prot| prot & READ != 0) {
            return Ok(None);
        }
        if self.needs_engine_read(base) {
            return Ok(Some(self.engine.read_page(base)?));
        }
        Ok(Some(vm.materialize(base)?))
    }

    fn needs_engine_read(&self, base: u64) -> bool {
        matches!(
            self.resident.get(&base),
            Some(ResidentPage::PrivateSnapshot | ResidentPage::Shared)
        )
    }

    pub(super) fn user_read(
        &mut self,
        vm: &AddressSpace<'_>,
        mut address: u64,
        count: usize,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let mut result = Vec::with_capacity(count);
        while result.len() < count {
            let base = address & !(PAGE as u64 - 1);
            let offset = (address - base) as usize;
            let remaining = count - result.len();
            if remaining > PAGE - offset {
                let copied = self.read_resident_run(vm, base, offset, remaining, &mut result)?;
                if copied != 0 {
                    address += copied as u64;
                    continue;
                }
            }
            let Some(page) = self.page_for_read(vm, base)? else {
                return Ok(None);
            };
            let tail = &page[offset..];
            let count = remaining.min(tail.len());
            result.extend_from_slice(&tail[..count]);
            address += count as u64;
        }
        Ok(Some(result))
    }

    fn read_resident_run(
        &mut self,
        vm: &AddressSpace<'_>,
        base: u64,
        offset: usize,
        remaining: usize,
        result: &mut Vec<u8>,
    ) -> anyhow::Result<usize> {
        if !self.needs_engine_read(base) {
            return Ok(0);
        }
        let pages = remaining
            .saturating_add(offset)
            .div_ceil(PAGE)
            .min(MAX_PAGE_READ_BATCH);
        let addresses =
            std::array::from_fn::<_, MAX_PAGE_READ_BATCH, _>(|index| base + (index * PAGE) as u64);
        let readable = addresses[..pages]
            .iter()
            .take_while(|&&page| {
                self.needs_engine_read(page)
                    && vm.permissions(page).is_some_and(|prot| prot & READ != 0)
            })
            .count();
        if readable < 2 {
            return Ok(0);
        }
        let mut buffer = [[0; PAGE]; MAX_PAGE_READ_BATCH];
        self.engine
            .read_pages(&addresses[..readable], &mut buffer[..readable])?;
        let data = &buffer[..readable].as_flattened()[offset..];
        let copied = remaining.min(data.len());
        result.extend_from_slice(&data[..copied]);
        Ok(copied)
    }

    pub(super) fn user_c_string(
        &mut self,
        vm: &AddressSpace<'_>,
        address: u64,
    ) -> anyhow::Result<UserString> {
        self.user_string(vm, address, PAGE)
    }

    pub(super) fn user_string(
        &mut self,
        vm: &AddressSpace<'_>,
        address: u64,
        limit: usize,
    ) -> anyhow::Result<UserString> {
        Ok(match self.user_string_prefix(vm, address, limit)? {
            None => UserString::Fault,
            Some(bytes) if bytes.len() == limit => UserString::TooLong,
            Some(bytes) => UserString::Value(bytes),
        })
    }

    // Like strncpy_from_user, stop at the first NUL or at the byte limit.
    // The page after a short string need not be readable.
    pub(super) fn user_string_prefix(
        &mut self,
        vm: &AddressSpace<'_>,
        mut address: u64,
        limit: usize,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let mut result = Vec::new();
        while result.len() < limit {
            let base = address & !(PAGE as u64 - 1);
            let Some(page) = self.page_for_read(vm, base)? else {
                return Ok(None);
            };
            let tail = &page[(address - base) as usize..];
            let count = (limit - result.len()).min(tail.len());
            let bytes = &tail[..count];
            if let Some(end) = bytes.iter().position(|&byte| byte == 0) {
                result.extend_from_slice(&bytes[..end]);
                break;
            }
            result.extend_from_slice(bytes);
            address += count as u64;
        }
        Ok(Some(result))
    }

    pub(super) fn user_write(
        &mut self,
        vm: &mut AddressSpace<'_>,
        mut address: u64,
        mut data: &[u8],
    ) -> anyhow::Result<usize> {
        while !data.is_empty() {
            let base = address & !(PAGE as u64 - 1);
            let offset = (address - base) as usize;
            let count = (PAGE - offset).min(data.len());
            if !vm.permissions(base).is_some_and(|prot| prot & WRITE != 0) {
                break;
            }
            if self.resident.contains_key(&base) {
                self.engine.write_page(base, offset, &data[..count])?;
            } else if vm.write(address, &data[..count]) != 0 {
                break;
            }
            address += count as u64;
            data = &data[count..];
        }
        Ok(data.len())
    }

    pub(super) fn invalidate_pages(&mut self, range: Range<u64>) -> anyhow::Result<()> {
        while let Some((&start, _)) = self.resident.range(range.clone()).next() {
            let mut end = start + PAGE as u64;
            for (&next, _) in self.resident.range(end..range.end) {
                if next != end {
                    break;
                }
                end += PAGE as u64;
            }
            self.engine.unmap(start..end)?;
            for address in (start..end).step_by(PAGE) {
                self.resident.remove(&address);
                self.shared_pages.remove(&address);
            }
        }
        Ok(())
    }

    // Keep resident private pages in the CPU without copying their data or
    // allocating a second page from the guest budget. File and shared pages
    // can be faulted in again from the relocated mapping.
    pub(super) fn move_pages(
        &mut self,
        vm: &AddressSpace<'_>,
        source: Range<u64>,
        target: Range<u64>,
    ) -> anyhow::Result<()> {
        self.invalidate_pages(target.clone())?;
        if source.is_empty() {
            return Ok(());
        }
        if !vm.has_budget() {
            // This engine saved its dirty pages in the address space.
            return self.invalidate_pages(source);
        }
        let retained = (source.end - source.start).min(target.end - target.start);
        let permissions = vm
            .permissions(target.start)
            .context("Missing relocated mapping")?;
        let mut pages = Vec::new();
        for (&base, &kind) in self.resident.range(source.start..source.start + retained) {
            if kind == ResidentPage::PrivateSnapshot {
                let page = self
                    .engine
                    .managed_page(base)
                    .context("Missing relocated CPU page")?;
                pages.push((target.start + (base - source.start), page));
            }
        }
        self.invalidate_pages(source)?;
        for (base, page) in pages {
            self.engine.map_managed(base, permissions, page)?;
            self.resident.insert(base, ResidentPage::PrivateSnapshot);
        }
        Ok(())
    }

    pub(super) fn reconcile_shared_pages(&mut self) -> anyhow::Result<()> {
        let Some((_, resident)) = self.shared_pages.first_key_value() else {
            return Ok(());
        };
        let revision = resident.page.revision();
        if revision != self.shared_revision {
            let stale: Vec<_> = self
                .shared_pages
                .iter()
                .filter(|(_, resident)| {
                    !resident
                        .node
                        .has_shared_page(resident.offset, &resident.page)
                })
                .map(|(&base, _)| base)
                .collect();
            for base in stale {
                self.invalidate_pages(base..base + PAGE as u64)?;
            }
            self.shared_revision = revision;
        }
        Ok(())
    }

    pub(super) fn protect_pages(&mut self, range: Range<u64>, prot: u64) -> anyhow::Result<()> {
        if self.resident.range(range.clone()).next().is_some() {
            self.engine.protect(range.clone(), prot)?;
            if prot & WRITE != 0 {
                // Writes survive fork even if the guest later removes write access.
                for (_, page) in self.resident.range_mut(range) {
                    if *page == ResidentPage::Reproducible {
                        *page = ResidentPage::PrivateSnapshot;
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn syscall_result(&mut self, value: u64) -> anyhow::Result<()> {
        self.engine.syscall_result(value)
    }

    pub(super) fn finish(mut self) -> anyhow::Result<()> {
        self.engine.finish()
    }
}
