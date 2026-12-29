//! The single HVF vCPU is stopped during device I/O. Never borrow a Rust
//! slice into live guest memory. Use Applevisor's checked copies even for
//! boot data and let the VM own the backing for each mapped region.
use super::super::aarch64::RAM;
use super::{REGION, Stop, complete_regions};
use std::ops::Range;

// Keep the sparse mapping and balloon logic testable on non-Apple hosts.
pub(super) trait Mapping: Sized {
    type Vm;
    fn create(vm: &Self::Vm, address: u64, size: usize) -> Result<Self, Stop>;
    fn read(&self, address: u64, data: &mut [u8]) -> Result<(), Stop>;
    fn write(&mut self, address: u64, data: &[u8]) -> Result<(), Stop>;
    fn unmap(&mut self) -> Result<(), Stop>;
}

#[cfg(host_hvf)]
impl Mapping for applevisor::memory::Memory {
    type Vm = applevisor::vm::VirtualMachineInstance<applevisor::vm::GicEnabled>;

    fn create(vm: &Self::Vm, address: u64, size: usize) -> Result<Self, Stop> {
        // memory_create rounds up. Don't expose a page past the RAM limit.
        if !size.is_multiple_of(applevisor::memory::PAGE_SIZE) {
            return Err(Stop::Mapping(std::io::Error::other(
                "HVF requires guest RAM in multiples of 16 KiB",
            )));
        }
        let failure = |operation| {
            move |error| {
                Stop::HvfMapping(Box::new(crate::machine::HvfMappingError {
                    operation,
                    address,
                    error,
                }))
            }
        };
        let mut mapping = vm.memory_create(size).map_err(failure("allocate"))?;
        mapping
            .map(address, applevisor::memory::MemPerms::RWX)
            .map_err(failure("map"))?;
        Ok(mapping)
    }

    fn read(&self, address: u64, data: &mut [u8]) -> Result<(), Stop> {
        self.read(address, data)
            .map_err(|e| Stop::Mapping(std::io::Error::other(e)))
    }

    fn write(&mut self, address: u64, data: &[u8]) -> Result<(), Stop> {
        self.write(address, data)
            .map_err(|e| Stop::Mapping(std::io::Error::other(e)))
    }

    fn unmap(&mut self) -> Result<(), Stop> {
        self.unmap()
            .map_err(|e| Stop::Mapping(std::io::Error::other(format!("HVF unmap: {e}"))))
    }
}

pub(super) struct Sparse<M: Mapping> {
    len: usize,
    // Drop the mappings before releasing our VM handle.
    slots: Box<[Option<Box<M>>]>,
    vm: M::Vm,
}

impl<M: Mapping> Sparse<M> {
    pub(super) fn new(vm: M::Vm, len: usize) -> Self {
        let slots = std::iter::repeat_with(|| None)
            .take(len.div_ceil(REGION))
            .collect();
        Self { len, slots, vm }
    }

    fn map(&mut self, offset: usize) -> Result<&mut M, Stop> {
        let index = offset / REGION;
        let slot = &mut self.slots[index];
        if let Some(region) = slot {
            return Ok(region);
        }
        let start = index * REGION;
        let size = REGION.min(self.len - start);
        let region = M::create(&self.vm, RAM + start as u64, size)?;
        Ok(slot.insert(Box::new(region)))
    }

    // Retry only if we populated a missing region. Retrying any other trap
    // would leave the vCPU executing the same faulting instruction forever.
    pub(super) fn fault(&mut self, address: u64) -> Result<bool, Stop> {
        let Some(offset) = address
            .checked_sub(RAM)
            .and_then(|n| usize::try_from(n).ok())
        else {
            return Ok(false);
        };
        if offset >= self.len || self.slots[offset / REGION].is_some() {
            return Ok(false);
        }
        self.map(offset)?;
        Ok(true)
    }

    pub(super) fn read(&self, mut offset: usize, mut data: &mut [u8]) -> Result<(), Stop> {
        if offset > self.len || data.len() > self.len - offset {
            return Err(Stop::Physical(offset as u64));
        }
        while !data.is_empty() {
            let count = (REGION - offset % REGION).min(data.len());
            let (part, rest) = data.split_at_mut(count);
            match &self.slots[offset / REGION] {
                Some(region) => region.read(RAM + offset as u64, part)?,
                None => part.fill(0),
            }
            offset += count;
            data = rest;
        }
        Ok(())
    }

    pub(super) fn write(&mut self, mut offset: usize, mut data: &[u8]) -> Result<(), Stop> {
        if offset > self.len || data.len() > self.len - offset {
            return Err(Stop::Physical(offset as u64));
        }
        while !data.is_empty() {
            let count = (REGION - offset % REGION).min(data.len());
            self.map(offset)?
                .write(RAM + offset as u64, &data[..count])?;
            offset += count;
            data = &data[count..];
        }
        Ok(())
    }

    pub(super) fn release(&mut self, range: Range<usize>) -> Result<(), Stop> {
        for slot in &mut self.slots[complete_regions(range, self.len)] {
            if let Some(region) = slot {
                // Applevisor forgets the GPA even on unmap failure. Keep
                // the backing alive and fail before resuming the vCPU.
                region.unmap()?;
                *slot = None;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod test;
