//! AArch64 POSIX timer ABI. Timers belong to the thread group and are
//! discarded on exec, unlike the process's ITIMER_REAL alarm.
use crate::kernel::KernelResult;
use std::time::{Duration, Instant};

use crate::kernel::job_control::{Notification, SIGALRM};
use crate::kernel::timer::{IntervalTimer, read_itimerspec};

use super::clock_syscalls::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_REALTIME, CLOCK_TAI, TIMER_ABSTIME,
};
use super::generated::numbers::{
    SYS_TIMER_CREATE, SYS_TIMER_DELETE, SYS_TIMER_GETOVERRUN, SYS_TIMER_SETTIME,
};
use super::socket_syscalls::errno;
use super::{SyscallContext, read_u32, read_u64};

const SIGEV_SIGNAL: u64 = 0;
const SIGEV_NONE: u64 = 1;
const SIGEV_THREAD: u64 = 2;
const SIGEV_THREAD_ID: u64 = 4;

impl SyscallContext<'_, '_> {
    fn create_posix_timer(&mut self, clock: u64, event: u64, output: u64) -> KernelResult<u64> {
        match clock {
            CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME | CLOCK_TAI => {}
            8 | 9 => return Ok(errno(1)), // Alarm clocks require CAP_WAKE_ALARM.
            2..=6 => return Ok(errno(95)), // CPU timers, raw and coarse clocks
            _ => return Ok(errno(22)),
        }
        let notify = if event == 0 {
            Some(Notification {
                tid: 0,
                number: SIGALRM,
                value: None,
            })
        } else {
            let Some(bytes) = self.cpu.user_read(&self.task.user, event, 64)? else {
                return Ok(errno(14));
            };
            let mode = read_u32(&bytes, 12)?;
            match mode {
                SIGEV_NONE => None,
                SIGEV_SIGNAL | SIGEV_THREAD | SIGEV_THREAD_ID => {
                    let number = read_u32(&bytes, 8)?;
                    if !(1..=64).contains(&number) {
                        return Ok(errno(22));
                    }
                    let tid = if mode == SIGEV_THREAD_ID {
                        let tid = read_u32(&bytes, 16)?;
                        if !self.threads.ids().any(|id| id == tid) {
                            return Ok(errno(22));
                        }
                        tid
                    } else {
                        0
                    };
                    Some(Notification {
                        tid,
                        number: number as u8,
                        value: Some(read_u64(&bytes, 0)?),
                    })
                }
                _ => return Ok(errno(22)),
            }
        };
        let pid = self.task.pid;
        let jobs = &self.task.rootfs.jobs;
        let id = match jobs.borrow_mut().create_timer(pid, clock, notify) {
            Ok(id) => id,
            Err(error) => return Ok(errno(error)),
        };
        if self.store_user(output, &id.to_le_bytes())? != 0 {
            jobs.borrow_mut().delete_timer(pid, id);
            return Ok(errno(14));
        }
        self.has_posix_timers = true;
        Ok(0)
    }

    pub(super) fn posix_timer_call(
        &mut self,
        memory: &[u8],
        call: u64,
        regs: u64,
    ) -> KernelResult<u64> {
        let first = read_u32(memory, regs)?;
        let second = read_u64(memory, regs + 8)?;
        if call == SYS_TIMER_CREATE {
            return self.create_posix_timer(first, second, read_u64(memory, regs + 16)?);
        }
        let pid = self.task.pid;
        let id = first as u32;
        let jobs = &self.task.rootfs.jobs;
        if call == SYS_TIMER_DELETE {
            let Some(remaining) = jobs.borrow_mut().delete_timer(pid, id) else {
                return Ok(errno(22));
            };
            self.has_posix_timers = remaining;
            return Ok(0);
        }

        let new = if call == SYS_TIMER_SETTIME {
            let input = read_u64(memory, regs + 16)?;
            if input == 0 {
                return Ok(errno(22));
            }
            let Some(bytes) = self.cpu.user_read(&self.task.user, input, 32)? else {
                return Ok(errno(14));
            };
            let Some(spec) = read_itimerspec(&bytes) else {
                return Ok(errno(22));
            };
            Some(spec)
        } else {
            None
        };
        let (clock, old) = {
            let jobs = jobs.borrow();
            let Some(timer) = jobs.timer(pid, id) else {
                return Ok(errno(22));
            };
            if call == SYS_TIMER_GETOVERRUN {
                return Ok(u64::from(timer.overrun));
            }
            (timer.clock, timer.value(Instant::now()))
        };
        let output = if let Some((interval, value)) = new {
            let origin = if second & TIMER_ABSTIME != 0 {
                match self.clocks.time(clock) {
                    Ok(origin) => origin,
                    Err(error) => return Ok(error.errno()),
                }
            } else {
                Duration::ZERO
            };
            let interval = if value.is_zero() {
                Duration::ZERO
            } else {
                interval
            };
            let (schedule, ticks) = IntervalTimer::arm(Instant::now(), origin, value, interval);
            jobs.borrow_mut().set_timer(pid, id, schedule, ticks);
            let output = read_u64(memory, regs + 24)?;
            if output == 0 {
                return Ok(0);
            }
            output
        } else {
            second
        };
        Ok(if self.store_user(output, &old)? == 0 {
            0
        } else {
            errno(14)
        })
    }
}
