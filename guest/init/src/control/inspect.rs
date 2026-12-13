//! Read a bounded snapshot from Linux procfs only on explicit request.
use super::protocol::{MAX_COMM, MAX_PROCESSES, invalid};
use rustix::fs::{Dir, Mode, OFlags, ResolveFlags, openat2};
use rustix::io::Errno;
use std::fs::File;
use std::io::{self, Read as _};
use std::time::{Duration, Instant};

fn read(proc: &File, path: &str, bytes: &mut Vec<u8>) -> io::Result<()> {
    let fd = openat2(
        proc,
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
    )?;
    bytes.clear();
    File::from(fd).take(4097).read_to_end(bytes)?;
    if bytes.len() > 4096 {
        return Err(invalid());
    }
    Ok(())
}

fn kib(lines: &str, key: &str) -> io::Result<u64> {
    let mut fields = lines
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .ok_or_else(invalid)?
        .split_ascii_whitespace();
    let value = fields
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(invalid)?;
    if fields.next() != Some("kB") {
        return Err(invalid());
    }
    value.checked_mul(1024).ok_or_else(invalid)
}

pub(super) fn snapshot(proc: &File) -> io::Result<Vec<u8>> {
    let start = Instant::now();
    let mut bytes = Vec::new();
    read(proc, "meminfo", &mut bytes)?;
    let mem = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let total = kib(mem, "MemTotal:")?;
    let used = total
        .checked_sub(kib(mem, "MemAvailable:")?)
        .ok_or_else(invalid)?;
    let mut result = Vec::new();
    result.extend_from_slice(&total.to_le_bytes());
    result.extend_from_slice(&used.to_le_bytes());
    let mut count = 0;
    for entry in Dir::read_from(proc)? {
        if start.elapsed() > Duration::from_millis(500) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        count += 1;
        if count > MAX_PROCESSES {
            return Err(invalid());
        }
        if let Err(e) = read(proc, &format!("{pid}/stat"), &mut bytes) {
            // An ordinary concurrent exit can remove a process mid-snapshot.
            if e.kind() == io::ErrorKind::NotFound
                || e.raw_os_error() == Some(Errno::SRCH.raw_os_error())
            {
                continue;
            }
            return Err(e);
        }
        // comm may contain whitespace, newlines and closing parentheses.
        let start = bytes.iter().position(|&b| b == b'(').ok_or_else(invalid)? + 1;
        let end = bytes.iter().rposition(|&b| b == b')').ok_or_else(invalid)?;
        let comm = bytes
            .get(start..end)
            .filter(|s| s.len() <= MAX_COMM)
            .ok_or_else(invalid)?;
        let state = *bytes.get(end + 2).ok_or_else(invalid)?;
        result.extend_from_slice(&pid.to_le_bytes());
        result.push(state);
        result.push(comm.len() as u8);
        result.extend_from_slice(comm);
    }
    Ok(result)
}
