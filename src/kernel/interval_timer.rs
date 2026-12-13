use crate::guest::memory::KernelMemoryError;
use crate::kernel::KernelResult;
use std::time::{Duration, Instant};

use crate::kernel::job_control::{SIGALRM, SignalInfo, SignalOrigin};
use crate::kernel::timer::next_period;

use super::clock_syscalls::TICK;
use super::{SyscallContext, read_u32, read_u64, socket_syscalls::errno};

const ITIMER_REAL: u64 = 0;
const ITIMER_VIRTUAL: u64 = 1;
const ITIMER_PROF: u64 = 2;
const SIGVTALRM: u8 = 26;
const SIGPROF: u8 = 27;

// CPU timers count down only while this guest process executes. They must
// never contribute a wall-clock deadline to the scheduler's I/O wait.
#[derive(Clone, Copy, Default)]
pub(in super::super) struct CpuTimers {
    virtual_time: CpuTimer,
    profiling: CpuTimer,
}

#[derive(Clone, Copy, Default)]
struct CpuTimer {
    remaining: Duration,
    interval: Duration,
}

impl CpuTimer {
    fn charge(&mut self, elapsed: Duration) -> bool {
        if self.remaining.is_zero() {
            return false;
        }
        if elapsed < self.remaining {
            self.remaining -= elapsed;
            return false;
        }
        let overdue = elapsed - self.remaining;
        // Linux checks CPU timers on scheduler ticks. Keep a sub-tick
        // request visible through getitimer without spinning on every retry.
        self.remaining = if self.interval.is_zero() {
            Duration::ZERO
        } else {
            next_period(self.interval.max(TICK), overdue)
                .0
                .unwrap_or_default()
        };
        true
    }
}

impl CpuTimers {
    pub(in super::super) fn active(&self) -> bool {
        !self.virtual_time.remaining.is_zero() || !self.profiling.remaining.is_zero()
    }

    pub(in super::super) fn start_syscall(
        &self,
    ) -> Result<Option<Duration>, std::num::TryFromIntError> {
        if self.profiling.remaining.is_zero() {
            return Ok(None);
        }
        thread_cpu_time().map(Some)
    }
}

// Measure only the synchronous part of a guest syscall. Host I/O, scheduling
// delays and the guest's own sleeps must not consume ITIMER_PROF.
fn thread_cpu_time() -> Result<Duration, std::num::TryFromIntError> {
    use rustix::time::{ClockId, clock_gettime};
    clock_gettime(ClockId::ThreadCPUTime).try_into()
}

fn itimerval(interval: Duration, remaining: Duration) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (index, duration) in [interval, remaining].into_iter().enumerate() {
        let offset = index * 16;
        let micros = duration.subsec_nanos().div_ceil(1000);
        let seconds = duration.as_secs() + u64::from(micros == 1_000_000);
        bytes[offset..offset + 8].copy_from_slice(&seconds.to_le_bytes());
        bytes[offset + 8..offset + 16]
            .copy_from_slice(&u64::from(micros % 1_000_000).to_le_bytes());
    }
    bytes
}

fn timeval(data: &[u8], offset: u64) -> Result<Option<Duration>, KernelMemoryError> {
    let seconds = read_u64(data, offset)?;
    let micros = read_u64(data, offset + 8)?;
    Ok(((seconds as i64) >= 0 && micros < 1_000_000).then(|| {
        Duration::new(seconds, (micros * 1000) as u32).min(Duration::from_nanos(i64::MAX as u64))
    }))
}

impl SyscallContext<'_, '_> {
    pub(in super::super) fn timer_deadline(&self) -> Option<Instant> {
        let alarm = self.alarm.deadline();
        if !self.has_posix_timers {
            return alarm;
        }
        let posix = self.task.rootfs.jobs.borrow().timer_deadline(self.task.pid);
        alarm.into_iter().chain(posix).min()
    }

    pub(in super::super) fn expire_timers(&mut self) {
        if self.alarm.deadline().is_none() && !self.has_posix_timers {
            return;
        }
        let now = Instant::now();
        if self.has_posix_timers {
            self.task
                .rootfs
                .jobs
                .borrow_mut()
                .expire_timers(self.task.pid, now);
        }
        if self.alarm.expire(now) {
            self.queue_interval_signal(SIGALRM);
        }
    }

    fn queue_interval_signal(&self, number: u8) {
        self.task.rootfs.jobs.borrow_mut().queue_process_signal(
            self.task.pid,
            SignalInfo {
                number,
                code: 128, // SI_KERNEL
                origin: SignalOrigin::Sender { pid: 0, uid: 0 },
            },
        );
    }

    pub(in super::super) fn charge_user_timers(&mut self, elapsed: Duration) -> bool {
        let virtual_expired = self.cpu_timers.virtual_time.charge(elapsed);
        let prof_expired = self.cpu_timers.profiling.charge(elapsed);
        if virtual_expired {
            self.queue_interval_signal(SIGVTALRM);
        }
        if prof_expired {
            self.queue_interval_signal(SIGPROF);
        }
        virtual_expired || prof_expired
    }

    pub(in super::super) fn account_syscall(
        &mut self,
        dispatch: Duration,
        profiling_start: Option<Duration>,
    ) -> Result<bool, std::num::TryFromIntError> {
        // As for user time, count only the running slice, excluding waits
        // between retries. Use the more expensive thread clock for SIGPROF
        // so host scheduling delays cannot trigger a guest profiling signal.
        let elapsed = match profiling_start {
            Some(start) => thread_cpu_time()?.saturating_sub(start),
            None => dispatch,
        };
        self.threads.system_time += elapsed;
        self.threads.process_system_time += elapsed;
        let system = &self.task.rootfs.system_time;
        system.set(system.get() + elapsed);
        let expired = profiling_start.is_some() && self.cpu_timers.profiling.charge(elapsed);
        if expired {
            self.queue_interval_signal(SIGPROF);
        }
        Ok(expired)
    }

    pub(super) fn interval_timer(
        &mut self,
        memory: &[u8],
        regs: u64,
        set: bool,
    ) -> KernelResult<u64> {
        let which = read_u32(memory, regs)?;
        let address = read_u64(memory, regs + 8)?;
        let new = if !set {
            None
        } else if address == 0 {
            Some((Duration::ZERO, Duration::ZERO))
        } else {
            let Some(bytes) = self.cpu.user_read(&self.task.user, address, 32)? else {
                return Ok(errno(14));
            };
            let (Some(interval), Some(value)) = (timeval(&bytes, 0)?, timeval(&bytes, 16)?) else {
                return Ok(errno(22));
            };
            Some((interval, value))
        };
        let old = match which {
            ITIMER_REAL => {
                let now = Instant::now();
                let remaining = self.alarm.deadline().map_or(Duration::ZERO, |deadline| {
                    deadline.saturating_duration_since(now)
                });
                let old = itimerval(self.alarm.interval(), remaining);
                if let Some((interval, value)) = new {
                    self.alarm.set(now, value, interval);
                }
                old
            }
            ITIMER_VIRTUAL | ITIMER_PROF => {
                let timer = if which == ITIMER_VIRTUAL {
                    &mut self.cpu_timers.virtual_time
                } else {
                    &mut self.cpu_timers.profiling
                };
                let old = itimerval(timer.interval, timer.remaining);
                if let Some((interval, value)) = new {
                    // Linux's set_cpu_itimer adds one tick to the initial
                    // expiration. Even when disarmed it retains the interval.
                    timer.interval = interval;
                    timer.remaining = if value.is_zero() { value } else { value + TICK };
                }
                old
            }
            _ => return Ok(errno(22)),
        };
        let output = if set {
            let output = read_u64(memory, regs + 16)?;
            if output == 0 {
                return Ok(0);
            }
            output
        } else {
            address
        };
        Ok(if self.store_user(output, &old)? == 0 {
            0
        } else {
            errno(14)
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn cpu_expiration_preserves_period_and_coalesces_missed_ticks() {
        let ms = Duration::from_millis;
        let mut timer = CpuTimer {
            remaining: ms(10),
            interval: ms(7),
        };
        assert!(!timer.charge(ms(9)));
        assert_eq!(timer.remaining, ms(1));
        assert!(timer.charge(ms(17)));
        assert_eq!(timer.remaining, ms(5));
        assert!(timer.charge(ms(5)));
        assert_eq!(timer.remaining, ms(7));
        timer.interval = Duration::ZERO;
        assert!(timer.charge(ms(10)));
        assert!(!timer.charge(ms(100)));
    }

    #[test]
    fn a_subtick_cpu_period_does_not_fire_on_every_syscall_retry() {
        let us = Duration::from_micros(1);
        let mut timer = CpuTimer {
            remaining: TICK + us,
            interval: us,
        };
        assert!(timer.charge(TICK + us));
        assert_eq!(timer.interval, us);
        assert!(!timer.charge(us));
        assert!(timer.charge(TICK - us));
    }
}
