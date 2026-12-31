//! Network numbers shared by the launcher and guest init. Each protocol
//! decides whether an unspecified number is valid in a particular field.

/// Linux ifindex in the guest's network namespace.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub(crate) struct GuestInterfaceIndex(u32);

impl GuestInterfaceIndex {
    // Zero means e.g. a lookup by name or a route with no output interface.
    pub(crate) const UNSPECIFIED: Self = Self(0);
    pub(crate) const LOOPBACK: Self = Self(1);

    pub(crate) fn from_raw(value: u32) -> Self {
        Self(value)
    }

    pub(crate) fn as_raw(self) -> u32 {
        let Self(raw) = self;
        raw
    }
}

/// A link's subnet number, also embedded in the Ethernet address.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub(crate) struct LinkSlot(u8);

impl LinkSlot {
    // Link setup uses zero before assignment or when there is no upstream.
    pub(crate) const UNASSIGNED: Self = Self(0);
    pub(crate) const MAX: Self = Self(254);

    pub(crate) fn from_raw(value: u8) -> Self {
        Self(value)
    }

    pub(crate) fn as_raw(self) -> u8 {
        let Self(raw) = self;
        raw
    }

    pub(crate) fn fits(self, count: u8) -> bool {
        (self != Self::UNASSIGNED || count != 0)
            && self.as_raw().saturating_add(count) <= Self::MAX.as_raw()
    }

    // Both endpoints check the entire range before enumerating it.
    pub(crate) fn downstream(self, offset: u8) -> Self {
        Self(self.as_raw() + offset)
    }
}
