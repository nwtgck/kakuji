//! Charge the launcher and all of its workers to the user who started a guest.

#![cfg(target_os = "linux")]

pub mod images;

use anyhow::{Context as _, ensure};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read as _, Write as _};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

// Cargo runs test binaries in sequence. Do not overlap the two measurements
// inside this binary either, even with multiple libtest threads.
static MEASUREMENT: Mutex<()> = Mutex::new(());

struct Guest(Child);

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(tty: &str, command: &[&str]) -> anyhow::Result<Guest> {
    // Fix the advertised capacity so the host's own RAM does not set the budget.
    Ok(Guest(
        Command::new(env!("CARGO_BIN_EXE_kakuji"))
            .args(["run", tty, "--memory", "4G"])
            .arg(images::registry::python()?)
            .args(command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    ))
}

impl Guest {
    fn send(&mut self, input: &[u8]) -> anyhow::Result<()> {
        self.0
            .stdin
            .as_mut()
            .context("Missing guest input")?
            .write_all(input)?;
        Ok(())
    }

    fn expect(&mut self, marker: &[u8]) -> anyhow::Result<()> {
        let output = self.0.stdout.as_mut().context("Missing guest output")?;
        let deadline = Instant::now() + Duration::from_secs(45);
        let mut text = Vec::new();
        let mut buf = [0; 1024];
        while !text.windows(marker.len()).any(|w| w == marker) {
            let timeout = Timespec::try_from(deadline.saturating_duration_since(Instant::now()))?;
            let mut fds = [PollFd::new(&*output, PollFlags::IN)];
            ensure!(
                poll(&mut fds, Some(&timeout))? > 0,
                "Guest output timed out"
            );
            let count = output.read(&mut buf)?;
            ensure!(
                count > 0 && text.len() < 65536,
                "Missing guest output marker"
            );
            text.extend_from_slice(&buf[..count]);
        }
        Ok(())
    }

    fn finish(&mut self) -> anyhow::Result<()> {
        self.0.stdin.take();
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = self.0.try_wait()? {
                ensure!(status.success(), "Guest failed to exit: {status}");
                return Ok(());
            }
            ensure!(Instant::now() < deadline, "Guest exit timed out");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn start_shell() -> anyhow::Result<Guest> {
    let mut guest = start("--tty", &["bash"])?;
    guest.expect(b"# ")?;
    Ok(guest)
}

fn processes(guests: &[Guest]) -> anyhow::Result<BTreeSet<u32>> {
    let mut pids = BTreeSet::new();
    for guest in guests {
        let before = pids.len();
        let mut pending = vec![guest.0.id()];
        while let Some(pid) = pending.pop() {
            if !pids.insert(pid) {
                continue;
            }
            // A child may have been launched by a thread other than the leader.
            for task in fs::read_dir(format!("/proc/{pid}/task"))? {
                let children = fs::read_to_string(task?.path().join("children"))?;
                for child in children.split_whitespace() {
                    pending.push(child.parse()?);
                }
            }
        }
        ensure!(
            pids.len() >= before + 2,
            "Missing worker for PID {}",
            guest.0.id()
        );
    }
    Ok(pids)
}

fn charge_kib(rollup: &str) -> anyhow::Result<u64> {
    // PSS apportions shared pages. Swapping must not hide a regression.
    let mut total = 0;
    for field in ["Pss:", "SwapPss:"] {
        let value = rollup
            .lines()
            .find_map(|s| s.strip_prefix(field))
            .and_then(|s| s.trim().strip_suffix(" kB"))
            .with_context(|| format!("Missing {field} in smaps_rollup"))?;
        total += value.parse::<u64>()?;
    }
    ensure!(total > 0, "Empty guest process");
    Ok(total)
}

#[test]
fn charge_includes_swap_without_double_counting_shared_pages() -> anyhow::Result<()> {
    let stats = "Rss: 80 kB\nPss:  60 kB\nPss_Anon: 50 kB\nSwap: 20 kB\nSwapPss: 10 kB\n";
    assert_eq!(charge_kib(stats)?, 70);
    assert!(charge_kib("Rss: 80 kB\nSwapPss: 0 kB").is_err());
    assert!(charge_kib("Pss: 60 kB").is_err());
    assert!(charge_kib("Pss: 0 kB\nSwapPss: 0 kB").is_err());
    Ok(())
}

fn footprint_kib(guests: &[Guest]) -> anyhow::Result<u64> {
    let pids = processes(guests)?;
    let mut total = 0;
    for pid in &pids {
        let path = format!("/proc/{pid}/smaps_rollup");
        let text = fs::read_to_string(&path).with_context(|| path.clone())?;
        total += charge_kib(&text).context(path)?;
    }
    ensure!(
        pids == processes(guests)?,
        "Guest process tree changed during sampling"
    );
    eprintln!(
        "{} guests, {} processes, {total} KiB",
        guests.len(),
        pids.len()
    );
    Ok(total)
}

#[test]
#[cfg_attr(debug_assertions, ignore = "requires a release build")]
fn idle_shells_stay_within_host_memory_budget() -> anyhow::Result<()> {
    let _measurement = MEASUREMENT.lock().expect("Memory measurement panicked");
    // Allow Linux to report free pages before measuring an idle terminal.
    let mut guests = vec![start_shell()?];
    std::thread::sleep(Duration::from_secs(2));
    let one = footprint_kib(&guests)?;
    for _ in 1..4 {
        guests.push(start_shell()?);
    }
    std::thread::sleep(Duration::from_secs(2));
    let four = footprint_kib(&guests)?;
    for guest in &mut guests {
        guest.send(b"exit\r")?;
        guest.finish()?;
    }
    // Reference release measurements: 124 MiB for one, 443 MiB for four.
    // Check both so a shared cost and a per-worker cost cannot mask each other.
    ensure!(
        one <= 136 * 1024,
        "One guest used {one} KiB (limit 136 MiB)"
    );
    ensure!(
        four <= 480 * 1024,
        "Four guests used {four} KiB (limit 480 MiB)"
    );
    Ok(())
}

#[test]
#[cfg_attr(debug_assertions, ignore = "requires a release build")]
fn unmapping_pages_returns_memory_while_the_guest_is_alive() -> anyhow::Result<()> {
    let _measurement = MEASUREMENT.lock().expect("Memory measurement panicked");
    let script = r#"
import mmap
size = 64 * 1024 * 1024
step = mmap.PAGESIZE
pattern = b'x' * (size // step)
print('ready')
input()
with mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as buf:
    buf[::step] = pattern
    assert buf[::step] == pattern
    print('written')
    input()
print('unmapped')
input()
with mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as buf:
    assert buf[::step] == bytes(len(pattern))
"#;
    let mut guest = start("--no-tty", &["python3", "-uc", script])?;
    guest.expect(b"ready\n")?;
    std::thread::sleep(Duration::from_secs(2));
    let before = footprint_kib(std::slice::from_ref(&guest))?;
    guest.send(b"\n")?;
    guest.expect(b"written\n")?;
    let high = footprint_kib(std::slice::from_ref(&guest))?;
    guest.send(b"\n")?;
    guest.expect(b"unmapped\n")?;
    // Free-page reports are asynchronous and may leave partial regions resident.
    std::thread::sleep(Duration::from_secs(2));
    let after = footprint_kib(std::slice::from_ref(&guest))?;
    guest.send(b"\n")?;
    guest.finish()?;
    ensure!(
        after <= before + 8 * 1024,
        "Guest retained over 8 MiB after unmapping 64 MiB (KiB: {before} -> {high} -> {after})"
    );
    Ok(())
}
