//! Keep raw register and descriptor values out of address translation interfaces.
#[cfg(kernel_translation)]
use super::PAGE_MASK;
use super::RAM;

#[derive(Clone, Copy)]
pub(in super::super) struct GuestVirtualAddress(u64);

impl core::fmt::Debug for GuestVirtualAddress {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.as_raw().fmt(f)
    }
}

impl GuestVirtualAddress {
    pub(super) const fn from_raw(address: u64) -> Self {
        Self(address)
    }

    pub(super) fn as_raw(self) -> u64 {
        let Self(address) = self;
        address
    }
}

// Stage 1 produces an IPA when stage 2 is enabled. In particular AT S1E1R
// requests this output even though reading the tables requires both stages.
#[derive(Clone, Copy)]
pub(in super::super) struct Stage1Address(u64);

impl core::fmt::Debug for Stage1Address {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.as_raw().fmt(f)
    }
}

impl Stage1Address {
    pub(super) const fn from_raw(address: u64) -> Self {
        Self(address)
    }

    pub(super) fn as_raw(self) -> u64 {
        let Self(address) = self;
        address
    }

    pub(super) fn without_stage2(self) -> GuestPhysicalAddress {
        GuestPhysicalAddress(self.as_raw())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct GuestPhysicalAddress(u64);

impl GuestPhysicalAddress {
    pub(super) const fn from_raw(address: u64) -> Self {
        Self(address)
    }

    pub(super) fn as_raw(self) -> u64 {
        let Self(address) = self;
        address
    }

    #[cfg(kernel_translation)]
    pub(super) fn frame(self) -> Self {
        Self(self.as_raw() & !PAGE_MASK)
    }

    pub(super) fn ram_offset(self) -> usize {
        self.as_raw().wrapping_sub(RAM) as usize
    }
}
