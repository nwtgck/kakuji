use rustix::time::{ClockId, clock_gettime};
use std::time::Duration;

// The scheduler and parallel workers are processes on the same host.
// Keep the origin private and expose only time elapsed in this guest.
#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub(super) struct GuestMonotonic(u64);

impl GuestMonotonic {
    pub(super) const HZ: u64 = 1_000_000_000;

    fn now() -> u64 {
        let time = clock_gettime(ClockId::Monotonic);
        time.tv_sec as u64 * Self::HZ + time.tv_nsec as u64
    }

    pub(super) fn ticks(self) -> u64 {
        Self::now().saturating_sub(self.0)
    }

    pub(super) fn elapsed(self) -> Duration {
        Duration::from_nanos(self.ticks())
    }
}

impl Default for GuestMonotonic {
    fn default() -> Self {
        Self(Self::now())
    }
}
