//! Guest timer arithmetic shared by ITIMER_REAL, timerfd and POSIX timers.
use std::time::{Duration, Instant};

// Linux restarts ITIMER_REAL only when a process-directed SIGALRM is
// dequeued. Keep the original deadline for phase alignment, but never wake
// the scheduler for each period while the signal is blocked.
#[derive(Clone, Copy, Default)]
pub(super) struct RealTimer {
    timer: IntervalTimer,
    pending: bool,
}

impl RealTimer {
    pub(super) fn set(&mut self, now: Instant, value: Duration, interval: Duration) {
        self.pending = false;
        self.timer = if value.is_zero() {
            IntervalTimer::default()
        } else {
            IntervalTimer::arm(now, Duration::ZERO, value, interval).0
        };
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        if self.pending {
            None
        } else {
            self.timer.deadline
        }
    }

    pub(super) fn interval(&self) -> Duration {
        self.timer.interval
    }

    pub(super) fn expire(&mut self, now: Instant) -> bool {
        if self.deadline().is_some_and(|deadline| deadline <= now) {
            self.pending = true;
            return true;
        }
        false
    }

    pub(super) fn on_dequeue(&mut self) {
        if self.pending {
            self.timer.expire(Instant::now());
            self.pending = false;
        }
    }
}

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

fn timespec(seconds: &[u8; 8], nanos: &[u8; 8]) -> Option<Duration> {
    let seconds = u64::from_le_bytes(*seconds);
    let nanos = u64::from_le_bytes(*nanos);
    ((seconds as i64) >= 0 && nanos < 1_000_000_000)
        .then(|| Duration::new(seconds, nanos as u32).min(Duration::from_nanos(i64::MAX as u64)))
}

pub(super) fn read_itimerspec(bytes: &[u8]) -> Option<(Duration, Duration)> {
    let ([interval_sec, interval_ns, value_sec, value_ns], []) = bytes.as_chunks::<8>() else {
        return None;
    };
    timespec(interval_sec, interval_ns).zip(timespec(value_sec, value_ns))
}

#[test]
fn a_timer_spec_requires_two_complete_valid_timespecs() {
    let mut bytes = [0; 32];
    bytes[0] = 3;
    bytes[24] = 7;
    let valid = Some((Duration::from_secs(3), Duration::from_nanos(7)));
    assert_eq!(read_itimerspec(&bytes), valid);
    assert_eq!(read_itimerspec(&bytes[..31]), None);
    bytes[16..24].copy_from_slice(&(-1i64).to_le_bytes());
    assert_eq!(read_itimerspec(&bytes), None);
    bytes[16..24].fill(0);
    bytes[8..16].copy_from_slice(&1_000_000_000u64.to_le_bytes());
    assert_eq!(read_itimerspec(&bytes), None);
    bytes[8..16].fill(0);
    assert_eq!(read_itimerspec(&bytes), valid);
}
