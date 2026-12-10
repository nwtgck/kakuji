use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::guest::memory::{fill_guest_bytes, write_u64};
use anyhow::{Context as _, ensure};

use super::generated::POSIX_CLOCKS;
use super::{ElfLoader, Symbols, SyscallContext, clock, time};

#[derive(Clone, Copy)]
pub(in super::super) struct GuestClocks(Instant);

impl GuestClocks {
    pub(super) fn elapsed(&self) -> Duration {
        self.0.elapsed()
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
        Ok(Self(Instant::now()))
    }
}

fn write_timespec(memory: &mut [u8], timespec: u64, time: Duration) -> anyhow::Result<()> {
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
            "clock_process" => self.threads.process_cpu_time,
            "clock_thread" => self.threads.cpu_time,
            _ => return Ok(-22i64 as u64),
        };
        let time = if resolution {
            Duration::from_nanos(1)
        } else {
            time
        };
        write_timespec(memory, timespec, time)?;
        Ok(0)
    }
}
