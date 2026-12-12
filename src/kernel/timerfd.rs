//! Guest timer file descriptions. Like Linux fs/timerfd.c, a periodic timer
//! stops producing wakeups after expiry until read or gettime advances it.
use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::clock_syscalls::{CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_REALTIME, TIMER_ABSTIME};
use super::generated::numbers::{SYS_TIMERFD_CREATE, SYS_TIMERFD_SETTIME};
use super::socket_syscalls::errno;
use super::{EventFile, IntervalTimer, O_CLOEXEC, O_NONBLOCK, SyscallContext, read_u32, read_u64};

const TFD_TIMER_CANCEL_ON_SET: u64 = 2;
const CLOCK_REALTIME_ALARM: u64 = 8;
const CLOCK_BOOTTIME_ALARM: u64 = 9;

pub(super) struct TimerFd {
    clock: u64,
    state: Cell<State>,
    pub(super) nonblocking: Cell<bool>,
}

#[derive(Clone, Copy, Default)]
struct State {
    timer: IntervalTimer,
    ticks: u64,
    // Poll can observe an expiry without consuming the counter. Keep its
    // edge visible to every epoll instance, including across dup and fork.
    revision: u64,
    notified: bool,
}

impl State {
    fn set(&mut self, now: Instant, origin: Duration, value: Duration, interval: Duration) {
        self.timer = IntervalTimer {
            interval,
            deadline: None,
        };
        self.ticks = 0;
        self.notified = false;
        if value.is_zero() {
            return;
        }
        if let Some(overdue) = origin.checked_sub(value) {
            self.ticks = self.timer.advance(now, overdue);
            self.notified = true;
            self.revision = self.revision.wrapping_add(1);
        } else {
            self.timer.deadline = now.checked_add(value - origin);
        }
    }

    fn ready(&mut self, now: Instant) -> bool {
        if !self.notified && self.timer.deadline.is_some_and(|deadline| deadline <= now) {
            self.revision = self.revision.wrapping_add(1);
            self.notified = true;
        }
        self.notified || self.ticks != 0
    }

    fn advance(&mut self, now: Instant) {
        let ticks = self.timer.expire(now);
        if ticks != 0 && !self.notified {
            self.revision = self.revision.wrapping_add(1);
        }
        self.ticks = self.ticks.saturating_add(ticks);
        self.notified = false;
    }

    fn value(&mut self, now: Instant) -> [u8; 32] {
        self.advance(now);
        let remaining = self.timer.deadline.map_or(Duration::ZERO, |deadline| {
            deadline.saturating_duration_since(now)
        });
        let mut bytes = [0; 32];
        for (field, value) in bytes
            .chunks_exact_mut(16)
            .zip([self.timer.interval, remaining])
        {
            field[..8].copy_from_slice(&value.as_secs().to_le_bytes());
            field[8..].copy_from_slice(&u64::from(value.subsec_nanos()).to_le_bytes());
        }
        bytes
    }
}

impl TimerFd {
    pub(super) fn deadline(&self) -> Option<Instant> {
        let state = self.state.get();
        state.timer.deadline.filter(|_| !state.notified)
    }

    pub(super) fn ready(&self) -> bool {
        let mut state = self.state.get();
        let ready = state.ready(Instant::now());
        self.state.set(state);
        ready
    }

    pub(super) fn revision(&self) -> u64 {
        self.state.get().revision
    }
}

fn timespec(bytes: &[u8], offset: u64) -> anyhow::Result<Option<Duration>> {
    let seconds = read_u64(bytes, offset)?;
    let nanos = read_u64(bytes, offset + 8)?;
    Ok(((seconds as i64) >= 0 && nanos < 1_000_000_000)
        .then(|| Duration::new(seconds, nanos as u32).min(Duration::from_nanos(i64::MAX as u64))))
}

impl SyscallContext<'_, '_> {
    pub(super) fn timerfd_call(
        &mut self,
        memory: &mut [u8],
        call: u64,
        regs: u64,
    ) -> anyhow::Result<u64> {
        let first = read_u32(memory, regs)?;
        let second = read_u64(memory, regs + 8)?;
        if call == SYS_TIMERFD_CREATE {
            let flags = second as u32;
            if flags & !(O_NONBLOCK | O_CLOEXEC as u32) != 0 {
                return Ok(errno(22));
            }
            match first {
                CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME => {}
                CLOCK_REALTIME_ALARM | CLOCK_BOOTTIME_ALARM => return Ok(errno(1)),
                _ => return Ok(errno(22)),
            }
            let timer = TimerFd {
                clock: first,
                state: Cell::default(),
                nonblocking: Cell::new(flags & O_NONBLOCK != 0),
            };
            return self.install_event_file(memory, flags, EventFile::Timer(Rc::new(timer)));
        }

        let set = if call == SYS_TIMERFD_SETTIME {
            let flags = u64::from(second as u32);
            let input = read_u64(memory, regs + 16)?;
            let Some(bytes) = self.cpu.user_read(&self.task.user, input, 32)? else {
                return Ok(errno(14));
            };
            let (Some(interval), Some(value)) = (timespec(&bytes, 0)?, timespec(&bytes, 16)?)
            else {
                return Ok(errno(22));
            };
            // A guest cannot change the wall clock. No guest clock_settime
            // can currently trigger cancellation of an absolute timer.
            if flags & !(TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET) != 0 {
                return Ok(errno(22));
            }
            Some((flags, interval, value))
        } else {
            None
        };
        let Some(file) = self.descriptor_file(first as u32) else {
            return Ok(errno(9));
        };
        let Some(EventFile::Timer(timer)) = self.event_files.get(&file) else {
            return Ok(errno(22));
        };
        let now = Instant::now();
        let mut state = timer.state.get();
        let old = state.value(now);
        let output = if let Some((flags, interval, value)) = set {
            let origin = if flags & TIMER_ABSTIME != 0 {
                let Some(origin) = self.clocks.time(timer.clock)? else {
                    return Ok(errno(22));
                };
                origin
            } else {
                Duration::ZERO
            };
            state.set(Instant::now(), origin, value, interval);
            read_u64(memory, regs + 24)?
        } else {
            second
        };
        timer.state.set(state);
        if set.is_some() && output == 0 {
            return Ok(0);
        }
        Ok(if self.store_user(output, &old)? == 0 {
            0
        } else {
            errno(14)
        })
    }

    pub(super) fn read_timerfd(
        &mut self,
        timer: &TimerFd,
        address: u64,
        count: u64,
    ) -> anyhow::Result<u64> {
        if count < 8 {
            return Ok(errno(22));
        }
        let mut state = timer.state.get();
        state.advance(Instant::now());
        let ticks = std::mem::take(&mut state.ticks);
        timer.state.set(state);
        if ticks == 0 {
            self.waiting = !timer.nonblocking.get();
            self.poll_wait.watch_timer(timer.deadline());
            return Ok(errno(11));
        }
        Ok(if self.store_user(address, &ticks.to_le_bytes())? == 0 {
            8
        } else {
            errno(14)
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn overdue_periods_are_counted_once_without_losing_phase() {
        let now = Instant::now();
        let mut state = State::default();
        let ms = Duration::from_millis;
        state.set(now, ms(100), ms(10), ms(7));
        assert_eq!(state.ticks, 13);
        let edge = state.revision;
        assert!(state.ready(now + ms(1)));
        assert_eq!(state.revision, edge);
        assert_eq!(state.timer.deadline, Some(now + ms(1)));
        state.advance(now + ms(1));
        assert_eq!(state.ticks, 14);
        assert_eq!(state.timer.deadline, Some(now + ms(8)));
        state.advance(now + ms(1));
        assert_eq!(state.ticks, 14);
        state.set(now, ms(100), Duration::ZERO, ms(1));
        assert!(!state.ready(now + ms(100)));
        assert_eq!(state.timer.interval, ms(1));
    }

    #[test]
    fn polling_a_periodic_timer_does_not_create_an_edge_per_tick() {
        let now = Instant::now();
        let ms = Duration::from_millis;
        let mut state = State::default();
        state.set(now, Duration::ZERO, ms(10), ms(5));
        assert!(!state.ready(now + ms(9)));
        assert!(state.ready(now + ms(10)));
        let edge = state.revision;
        assert!(state.ready(now + ms(28)));
        assert_eq!(state.revision, edge);
        state.value(now + ms(28));
        assert_eq!(state.ticks, 4);
        assert_eq!(state.timer.deadline, Some(now + ms(30)));
        assert!(state.ready(now + ms(30)));
        assert_ne!(state.revision, edge);
    }
}
