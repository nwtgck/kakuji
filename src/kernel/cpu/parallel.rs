// Only the scheduler owns the kernel, mappings and memory budget. A worker
// runs on bounded copies of resident pages. Only private pages can be written.
// A syscall, missing page, or unfinished exclusive operation discards the attempt.
// No worker can service a guest fault or issue a guest syscall.
use crate::diagnostic::ensure;
use crate::kernel::{KernelError, KernelResult};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::rc::Rc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::{
    AddressSpace, CpuProbe, EXECUTE, Engine, GuestMonotonic, PAGE, Registers, ResidentPage, SLICE,
    Stop, WRITE, aarch64::Interpreter,
};

const MAX_PAGES: usize = 32;
const PAGE_MASK: u64 = !(PAGE as u64 - 1);

// Addresses are hints only. Each attempt takes fresh copies and permissions.
// A miss teaches the next slice about a hot stack, data or instruction page.
#[derive(Default)]
pub(in crate::kernel) struct Window {
    hints: Vec<u64>,
    skip: u8,
}

#[derive(Serialize, Deserialize)]
struct Start {
    registers: Registers,
    clock: GuestMonotonic,
    retired: u64,
    pages: Vec<(u64, u64)>,
}

#[derive(Serialize, Deserialize)]
enum Outcome {
    Miss(u64),
    Retry,
    Ran {
        registers: Box<Registers>,
        changed: u32,
        elapsed: Duration,
    },
}

pub(in crate::kernel) struct Slice {
    start: Start,
    data: Vec<Box<[u8; PAGE]>>,
}

impl Window {
    pub(in crate::kernel) fn snapshot(
        &mut self,
        cpu: &mut CpuProbe,
        vm: &AddressSpace<'_>,
    ) -> KernelResult<Option<Slice>> {
        if self.skip > 0 {
            self.skip -= 1;
            return Ok(None);
        }
        cpu.reconcile_shared_pages()?;
        let Some((registers, clock)) = cpu.engine.slice_start() else {
            return Ok(None);
        };
        let registers = registers.clone();
        let pc = registers.pc & PAGE_MASK;
        let mut pages = Vec::new();
        let mut data = Vec::new();
        for base in std::iter::once(pc).chain(self.hints.iter().copied()) {
            if !pages.is_empty() && base == pc {
                continue;
            }
            let Some(
                kind @ (ResidentPage::Reproducible
                | ResidentPage::CleanFile
                | ResidentPage::PrivateSnapshot),
            ) = cpu.resident.get(&base)
            else {
                continue;
            };
            let Some(mut permissions) = vm.permissions(base) else {
                continue;
            };
            if permissions & WRITE != 0 {
                // Never allocate a copy-on-write page at commit. A write to
                // such a page must go through the normal memory budget.
                if *kind != ResidentPage::PrivateSnapshot
                    || cpu
                        .engine
                        .managed_page(base)
                        .is_some_and(|p| Rc::strong_count(&p) != 2)
                {
                    permissions &= !WRITE;
                }
            }
            pages.push((base, permissions));
            data.push(Box::new(cpu.engine.read_page(base)?));
        }
        if !pages
            .first()
            .is_some_and(|&(base, p)| base == pc && p & EXECUTE != 0)
        {
            return Ok(None);
        }
        Ok(Some(Slice {
            start: Start {
                registers,
                clock,
                retired: cpu.retired,
                pages,
            },
            data,
        }))
    }

    pub(in crate::kernel) fn finish(
        &mut self,
        cpu: &mut CpuProbe,
        slice: &Slice,
        result: Completion,
    ) -> KernelResult<Option<(Duration, u64)>> {
        match result.0 {
            Outcome::Miss(address)
                if !slice.start.pages.iter().any(|&(base, _)| base == address)
                    && self.hints.len() < MAX_PAGES - 1 =>
            {
                if !self.hints.contains(&address) {
                    self.hints.push(address);
                    return Ok(None);
                }
                self.back_off();
            }
            Outcome::Miss(_) | Outcome::Retry => self.back_off(),
            Outcome::Ran {
                registers,
                changed,
                elapsed,
            } => {
                for (i, (&(base, permissions), bytes)) in
                    slice.start.pages.iter().zip(&slice.data).enumerate()
                {
                    if changed & (1 << i) != 0 {
                        ensure!(permissions & WRITE != 0, "Invalid parallel page write");
                        cpu.engine.write_page(base, 0, bytes.as_slice())?;
                    }
                }
                cpu.engine.accept_slice(*registers, cpu.retired + SLICE)?;
                cpu.retired += SLICE;
                return Ok(Some((elapsed, SLICE)));
            }
        }
        Ok(None)
    }

    fn back_off(&mut self) {
        self.skip = 4;
        self.hints.clear();
    }
}

pub(in crate::kernel) struct Completion(Outcome);

#[derive(Debug, thiserror::Error)]
pub(in crate::kernel) enum SendError {
    #[error("Encoding a parallel CPU slice")]
    Encode(#[source] ciborium::ser::Error<std::io::Error>),
    #[error("Sending a parallel CPU slice")]
    Write(#[source] std::io::Error),
}

#[derive(Debug, thiserror::Error)]
pub(in crate::kernel) enum ReceiveError {
    #[error("Decoding a parallel CPU result")]
    Decode(#[source] ciborium::de::Error<std::io::Error>),
    #[error("Invalid parallel page mask")]
    PageMask,
    #[error("Receiving a modified page")]
    Page(#[source] std::io::Error),
}

impl Slice {
    pub(in crate::kernel) fn execute(&mut self) -> KernelResult<Completion> {
        let mut cpu = Interpreter::with_clock(self.start.clock);
        for (&(base, permissions), bytes) in self.start.pages.iter().zip(&self.data) {
            cpu.map_page(base, permissions, **bytes)?;
        }
        cpu.accept_slice(self.start.registers.clone(), self.start.retired)?;
        let begin = Instant::now();
        let event = cpu.run(SLICE)?;
        let elapsed = begin.elapsed();
        let outcome = match event.stop {
            Stop::Budget if cpu.slice_start().is_some() => {
                let mut changed = 0;
                for (i, (&(base, permissions), bytes)) in
                    self.start.pages.iter().zip(&mut self.data).enumerate()
                {
                    if permissions & WRITE != 0 {
                        let after = cpu.read_page(base)?;
                        if after != **bytes {
                            **bytes = after;
                            changed |= 1 << i;
                        }
                    }
                }
                Outcome::Ran {
                    registers: Box::new(cpu.save_registers()?),
                    changed,
                    elapsed,
                }
            }
            Stop::Fault { address, .. } => Outcome::Miss(address & PAGE_MASK),
            // Redeliver synchronous faults on the main CPU with the original
            // register state. A speculative slice cannot deliver signals.
            Stop::Budget
            | Stop::Syscall
            | Stop::FileAccess { .. }
            | Stop::Illegal(_)
            | Stop::Breakpoint(_)
            | Stop::Misaligned(_)
            | Stop::OutOfMemory => Outcome::Retry,
            #[cfg(kakuji_kwemu)]
            Stop::Interrupt => Outcome::Retry,
        };
        Ok(Completion(outcome))
    }

    pub(in crate::kernel) fn send(&self, stream: &mut File) -> Result<(), SendError> {
        let mut bytes = Vec::with_capacity(1024 + self.data.len() * PAGE);
        if let Err(error) = ciborium::into_writer(&self.start, &mut bytes) {
            return Err(SendError::Encode(error));
        }
        for page in &self.data {
            bytes.extend_from_slice(page.as_slice());
        }
        stream.write_all(&bytes).map_err(SendError::Write)
    }

    pub(in crate::kernel) fn receive(
        &mut self,
        stream: &mut File,
    ) -> Result<Completion, ReceiveError> {
        let mut reader = BufReader::new(stream);
        let result: Outcome = match ciborium::from_reader(&mut reader) {
            Ok(result) => result,
            Err(error) => return Err(ReceiveError::Decode(error)),
        };
        if let Outcome::Ran { changed, .. } = result {
            if u64::from(changed) >= (1 << self.data.len()) {
                return Err(ReceiveError::PageMask);
            }
            for (i, page) in self.data.iter_mut().enumerate() {
                if changed & (1 << i) != 0
                    && let Err(error) = reader.read_exact(page.as_mut_slice())
                {
                    return Err(ReceiveError::Page(error));
                }
            }
        }
        Ok(Completion(result))
    }
}

// Both ends run the same executable. CBOR carries the small typed headers.
// Fixed-size pages follow directly, in the order of the original request.
pub(crate) fn parallel_worker(stream: impl Read + Write) -> KernelResult<()> {
    let mut reader = BufReader::new(stream);
    while !reader.fill_buf().map_err(KernelError::Io)?.is_empty() {
        let start: Start = ciborium::from_reader(&mut reader)
            .map_err(|e| KernelError::Decode(e).context("Reading a parallel CPU slice"))?;
        ensure!(
            (1..=MAX_PAGES).contains(&start.pages.len()),
            "Invalid parallel page count"
        );
        let mut data = Vec::with_capacity(start.pages.len());
        for _ in &start.pages {
            let mut page = Box::new([0; PAGE]);
            reader
                .read_exact(page.as_mut_slice())
                .map_err(KernelError::Io)?;
            data.push(page);
        }
        let mut slice = Slice { start, data };
        let Completion(outcome) = slice.execute()?;
        let mut bytes = Vec::new();
        ciborium::into_writer(&outcome, &mut bytes).map_err(KernelError::Encode)?;
        if let Outcome::Ran { changed, .. } = outcome {
            for (i, page) in slice.data.iter().enumerate() {
                if changed & (1 << i) != 0 {
                    bytes.extend_from_slice(page.as_slice());
                }
            }
        }
        reader
            .get_mut()
            .write_all(&bytes)
            .map_err(KernelError::Io)?;
    }
    Ok(())
}
