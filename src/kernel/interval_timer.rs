use std::time::{Duration, Instant};

use crate::kernel::job_control::{SIGALRM, SignalInfo};

use super::{SyscallContext, read_u32, read_u64, socket_syscalls::errno};

#[derive(Clone, Copy, Default)]
pub(in super::super) struct IntervalTimer {
    pub(in super::super) deadline: Option<Instant>,
    interval: Duration,
}

impl IntervalTimer {
    fn value(self, now: Instant) -> [u8; 32] {
        let remaining = self.deadline.map_or(Duration::ZERO, |deadline| {
            deadline.saturating_duration_since(now)
        });
        let mut bytes = [0; 32];
        for (index, duration) in [self.interval, remaining].into_iter().enumerate() {
            let offset = index * 16;
            let micros = duration.subsec_nanos().div_ceil(1000);
            let seconds = duration.as_secs() + u64::from(micros == 1_000_000);
            bytes[offset..offset + 8].copy_from_slice(&seconds.to_le_bytes());
            bytes[offset + 8..offset + 16]
                .copy_from_slice(&u64::from(micros % 1_000_000).to_le_bytes());
        }
        bytes
    }

    fn expire(&mut self, now: Instant) -> bool {
        let Some(deadline) = self.deadline.filter(|&deadline| deadline <= now) else {
            return false;
        };
        self.deadline = if self.interval.is_zero() {
            None
        } else {
            let elapsed = now.duration_since(deadline).as_nanos() % self.interval.as_nanos();
            let elapsed = Duration::new(
                (elapsed / 1_000_000_000) as u64,
                (elapsed % 1_000_000_000) as u32,
            );
            now.checked_add(self.interval - elapsed)
        };
        true
    }
}

fn timeval(data: &[u8], offset: u64) -> anyhow::Result<Option<Duration>> {
    let seconds = read_u64(data, offset)?;
    let micros = read_u64(data, offset + 8)?;
    Ok(((seconds as i64) >= 0 && micros < 1_000_000)
        .then(|| Duration::new(seconds, (micros * 1000) as u32)))
}

impl SyscallContext<'_, '_> {
    pub(in super::super) fn expire_alarm(&mut self) {
        if self.alarm.expire(Instant::now()) {
            self.task.rootfs.jobs.borrow_mut().queue_process_signal(
                self.task.pid,
                SignalInfo {
                    number: SIGALRM,
                    code: 128, // SI_KERNEL
                    sender_pid: 0,
                    sender_uid: 0,
                    status: 0,
                },
            );
        }
    }

    pub(super) fn interval_timer(
        &mut self,
        memory: &[u8],
        regs: u64,
        set: bool,
    ) -> anyhow::Result<u64> {
        let which = read_u32(memory, regs)?;
        match which {
            0 => {}                        // ITIMER_REAL
            1 | 2 => return Ok(errno(38)), // ITIMER_VIRTUAL and ITIMER_PROF
            _ => return Ok(errno(22)),
        }
        let now = Instant::now();
        let address = read_u64(memory, regs + 8)?;
        let old = self.alarm.value(now);
        let output = if set {
            let next = if address == 0 {
                IntervalTimer::default()
            } else {
                let Some(bytes) = self.cpu.user_read(&self.task.user, address, 32)? else {
                    return Ok(errno(14));
                };
                let (Some(interval), Some(value)) = (timeval(&bytes, 0)?, timeval(&bytes, 16)?)
                else {
                    return Ok(errno(22));
                };
                if value.is_zero() {
                    IntervalTimer::default()
                } else if let Some(deadline) = now.checked_add(value) {
                    IntervalTimer {
                        interval,
                        deadline: Some(deadline),
                    }
                } else {
                    return Ok(errno(22));
                }
            };
            self.alarm = next;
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
