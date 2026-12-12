//! Guest timer arithmetic shared by ITIMER_REAL, timerfd and POSIX timers.
use std::time::{Duration, Instant};

use crate::guest::memory::read_u64;

#[derive(Clone, Copy, Default)]
pub(super) struct IntervalTimer {
    pub(super) deadline: Option<Instant>,
    pub(super) interval: Duration,
}

impl IntervalTimer {
    pub(super) fn arm(
        now: Instant,
        origin: Duration,
        value: Duration,
        interval: Duration,
    ) -> (Self, u64) {
        let mut timer = Self {
            interval,
            deadline: None,
        };
        let ticks = if value.is_zero() {
            0
        } else if let Some(overdue) = origin.checked_sub(value) {
            timer.advance(now, overdue)
        } else {
            timer.deadline = now.checked_add(value - origin);
            0
        };
        (timer, ticks)
    }

    pub(super) fn itimerspec(self, now: Instant) -> [u8; 32] {
        let remaining = self.deadline.map_or(Duration::ZERO, |deadline| {
            deadline.saturating_duration_since(now)
        });
        let mut bytes = [0; 32];
        for (field, value) in bytes.chunks_exact_mut(16).zip([self.interval, remaining]) {
            field[..8].copy_from_slice(&value.as_secs().to_le_bytes());
            field[8..].copy_from_slice(&u64::from(value.subsec_nanos()).to_le_bytes());
        }
        bytes
    }

    pub(super) fn expire(&mut self, now: Instant) -> u64 {
        let Some(deadline) = self.deadline.filter(|&deadline| deadline <= now) else {
            return 0;
        };
        self.advance(now, now.duration_since(deadline))
    }

    // Count all elapsed periods without iterating or drifting. An absolute
    // realtime deadline can predate the host's monotonic clock epoch.
    fn advance(&mut self, now: Instant, overdue: Duration) -> u64 {
        let (remaining, ticks) = next_period(self.interval, overdue);
        self.deadline = remaining.and_then(|value| now.checked_add(value));
        ticks
    }
}

pub(super) fn next_period(period: Duration, overdue: Duration) -> (Option<Duration>, u64) {
    if period.is_zero() {
        return (None, 1);
    }
    let elapsed = overdue.as_nanos();
    let interval = period.as_nanos();
    let remainder = elapsed % interval;
    let remainder = Duration::new(
        (remainder / 1_000_000_000) as u64,
        (remainder % 1_000_000_000) as u32,
    );
    let ticks = (elapsed / interval + 1).min(u64::MAX as u128) as u64;
    (Some(period - remainder), ticks)
}

fn timespec(bytes: &[u8], offset: u64) -> anyhow::Result<Option<Duration>> {
    let seconds = read_u64(bytes, offset)?;
    let nanos = read_u64(bytes, offset + 8)?;
    Ok(((seconds as i64) >= 0 && nanos < 1_000_000_000)
        .then(|| Duration::new(seconds, nanos as u32).min(Duration::from_nanos(i64::MAX as u64))))
}

pub(super) fn read_itimerspec(bytes: &[u8]) -> anyhow::Result<Option<(Duration, Duration)>> {
    Ok(timespec(bytes, 0)?.zip(timespec(bytes, 16)?))
}
