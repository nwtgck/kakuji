use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::guest::memory::{fill_guest_bytes, read_u32, read_u64, write_u64};
use anyhow::{Context as _, ensure};

use super::generated::POSIX_CLOCKS;
use super::{ElfLoader, Symbols, SyscallContext, clock, entry, time};

pub(super) const CLOCK_REALTIME: u64 = 0;
pub(super) const CLOCK_MONOTONIC: u64 = 1;
pub(super) const CLOCK_BOOTTIME: u64 = 7;
pub(super) const CLOCK_TAI: u64 = 11;
// The guest ARM64 kernel configuration uses CONFIG_HZ=250. Linux uses
// one tick for both coarse clock resolution and the initial CPU itimer slack.
pub(super) const TICK: Duration = Duration::from_millis(4);
pub(super) const TIMER_ABSTIME: u64 = 1;

fn tai_time() -> anyhow::Result<Duration> {
    #[cfg(target_os = "linux")]
    if let Ok(now) = rustix::time::clock_gettime_dynamic(rustix::time::DynamicClockId::Tai) {
        return Ok(Duration::new(
            now.tv_sec.try_into()?,
            now.tv_nsec.try_into()?,
        ));
    }
    // Linux starts with a zero TAI offset until timekeeping is configured.
    // On hosts without a TAI clock the guest keeps that initial offset.
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?)
}

#[derive(Clone, Copy)]
pub(in super::super) struct GuestClocks {
    start: Instant,
    pub(super) boot_seconds: u64,
}

impl GuestClocks {
    pub(in super::super) fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    pub(super) fn time(&self, clock: u64) -> anyhow::Result<Option<Duration>> {
        Ok(match clock {
            CLOCK_REALTIME => Some(SystemTime::now().duration_since(UNIX_EPOCH)?),
            CLOCK_TAI => Some(tai_time()?),
            CLOCK_MONOTONIC | CLOCK_BOOTTIME => Some(self.elapsed()),
            _ => None,
        })
    }

    pub(super) fn new(
        task: &mut ElfLoader<'_>,
        memory: &mut [u8],
        symbols: &mut Symbols,
    ) -> anyhow::Result<Self> {
        ensure!(
            time::TIMESPEC64_SIZE == clock::TIMESPEC64_SIZE
                && time::TIMESPEC64_FIELD_1 == clock::TIMESPEC64_FIELD_1,
            "Mismatched guest timespec layouts"
        );
        let table = task.arena.allocate(POSIX_CLOCKS.len() * 8)?;
        symbols.0.insert("clock::posix_clocks", table);
        for (id, entry) in POSIX_CLOCKS.iter().enumerate() {
            if entry.is_some() {
                let clock = task.arena.allocate(clock::K_CLOCK_SIZE)?;
                let target = id as u64 + 1;
                write_u64(memory, clock + clock::K_CLOCK_FIELD_0 as u64, target)?;
                write_u64(memory, clock + clock::K_CLOCK_FIELD_2 as u64, target)?;
                write_u64(memory, table + id as u64 * 8, clock)?;
            }
        }
        for name in ["clock_posix_dynamic", "clock_posix_cpu"] {
            symbols
                .0
                .insert(name, task.arena.allocate(clock::K_CLOCK_SIZE)?);
        }
        let timezone = task.arena.allocate(time::TIMEZONE_SIZE)?;
        fill_guest_bytes(memory, timezone, time::TIMEZONE_SIZE as u64, 0)?;
        symbols.0.insert("sys_tz", timezone);
        Ok(Self {
            start: Instant::now(),
            boot_seconds: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        })
    }
}

pub(super) fn write_timespec(
    memory: &mut [u8],
    timespec: u64,
    time: Duration,
) -> anyhow::Result<()> {
    write_u64(
        memory,
        timespec + clock::TIMESPEC64_FIELD_0 as u64,
        time.as_secs(),
    )?;
    write_u64(
        memory,
        timespec + clock::TIMESPEC64_FIELD_1 as u64,
        u64::from(time.subsec_nanos()),
    )?;
    Ok(())
}

impl SyscallContext<'_, '_> {
    pub(super) fn sleep_call(
        &mut self,
        memory: &[u8],
        regs: u64,
        with_clock: bool,
    ) -> anyhow::Result<u64> {
        let now = Instant::now();
        if self.poll_wait.deadline.is_none() {
            let first = regs + entry::PT_REGS_FIELD_1 as u64;
            let (clock, flags, request) = if with_clock {
                (
                    read_u32(memory, first)?,
                    read_u32(memory, regs + 8)?,
                    read_u64(memory, regs + 16)?,
                )
            } else {
                (CLOCK_MONOTONIC, 0, read_u64(memory, first)?)
            };
            let absolute = match (clock, flags) {
                (_, TIMER_ABSTIME) => match self.clocks.time(clock)? {
                    Some(time) => time,
                    None => return Ok(-22i64 as u64),
                },
                (CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME | CLOCK_TAI, 0) => {
                    Duration::ZERO
                }
                _ => return Ok(-22i64 as u64),
            };
            let Some(bytes) = self.cpu.user_read(&self.task.user, request, 16)? else {
                return Ok(-14i64 as u64);
            };
            let seconds = read_u64(&bytes, 0)? as i64;
            let nanos = read_u64(&bytes, 8)?;
            if seconds < 0 || nanos >= 1_000_000_000 {
                return Ok(-22i64 as u64);
            }
            let remaining = Duration::new(seconds as u64, nanos as u32)
                .saturating_sub(absolute)
                .min(Duration::from_nanos(i64::MAX as u64));
            self.poll_wait.deadline = now.checked_add(remaining);
        }
        self.waiting = self
            .poll_wait
            .deadline
            .is_some_and(|deadline| now < deadline);
        Ok(0)
    }

    pub(super) fn read_realtime(&self, memory: &mut [u8], timespec: u64) -> anyhow::Result<()> {
        write_timespec(
            memory,
            timespec,
            SystemTime::now().duration_since(UNIX_EPOCH)?,
        )
    }

    pub(super) fn clock_value(
        &self,
        memory: &mut [u8],
        target: u64,
        id: u64,
        timespec: u64,
        resolution: bool,
    ) -> anyhow::Result<u64> {
        if target == 0 {
            return Ok(-22i64 as u64);
        }
        ensure!(
            target == id + 1,
            "Wrong POSIX clock callback for guest clock {id}"
        );
        let name = POSIX_CLOCKS
            .get(usize::try_from(id)?)
            .copied()
            .flatten()
            .context("Missing guest POSIX clock")?;
        let time = match name {
            "clock_realtime" | "clock_realtime_coarse" => {
                SystemTime::now().duration_since(UNIX_EPOCH)?
            }
            "clock_monotonic"
            | "clock_monotonic_raw"
            | "clock_monotonic_coarse"
            | "clock_boottime" => self.clocks.elapsed(),
            "clock_tai" => tai_time()?,
            "clock_process" => self.threads.process_cpu_time,
            "clock_thread" => self.threads.cpu_time,
            _ => return Ok(-22i64 as u64),
        };
        let time = if resolution {
            match name {
                "clock_realtime_coarse" | "clock_monotonic_coarse" => TICK,
                _ => Duration::from_nanos(1),
            }
        } else {
            time
        };
        write_timespec(memory, timespec, time)?;
        Ok(0)
    }
}
