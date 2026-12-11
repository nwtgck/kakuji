const GIB: u64 = 1024 * 1024 * 1024;
const PAGE_SIZE: u64 = crate::guest::shared_memory::PAGE_SIZE as u64;
pub(crate) const FALLBACK_GUEST_MEMORY: u64 = GIB;

pub(super) fn default_guest_memory() -> u64 {
    guest_limit(host_memory())
}

fn guest_limit(host_bytes: Option<u64>) -> u64 {
    // Leave room for the host and for other guests. The limit reserves no pages.
    let bytes = host_bytes.map_or(FALLBACK_GUEST_MEMORY, |bytes| (bytes / 4).min(4 * GIB));
    (bytes / PAGE_SIZE).max(1) * PAGE_SIZE
}

#[cfg(target_os = "linux")]
fn host_memory() -> Option<u64> {
    let installed = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|info| {
            let kib = info
                .lines()
                .find_map(|line| line.strip_prefix("MemTotal:"))?
                .split_ascii_whitespace()
                .next()?
                .parse::<u64>()
                .ok()?;
            kib.checked_mul(1024)
        });
    installed.into_iter().chain(cgroup_memory_limit()).min()
}

#[cfg(target_os = "linux")]
fn cgroup_memory_limit() -> Option<u64> {
    use std::path::{Component, Path};

    let root = Path::new("/sys/fs/cgroup");
    let limit = |path: &Path| {
        std::fs::read_to_string(root.join(path).join("memory.max"))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()
    };
    let scope = std::fs::read_to_string("/proc/self/cgroup").ok();
    let relative = scope
        .as_deref()
        .and_then(|scope| scope.lines().find_map(|line| line.strip_prefix("0::/")))
        .map(Path::new)
        .filter(|path| {
            path.components()
                .all(|part| matches!(part, Component::Normal(_)))
        })
        .unwrap_or_else(|| Path::new(""));
    // A cgroup can inherit a stricter maximum from any visible ancestor.
    relative.ancestors().filter_map(limit).min()
}

#[cfg(target_os = "macos")]
fn host_memory() -> Option<u64> {
    // Query the host before starting the worker, whose filesystem is isolated.
    let output = std::process::Command::new("/usr/sbin/sysctl")
        .args(["-n", "hw.memsize"])
        .env_clear()
        .output()
        .ok()?;
    output.status.success().then_some(())?;
    std::str::from_utf8(&output.stdout)
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn host_memory() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_uses_a_quarter_of_host_memory_up_to_four_gib() {
        assert_eq!(guest_limit(Some(2 * GIB)), GIB / 2);
        assert_eq!(guest_limit(Some(8 * GIB)), 2 * GIB);
        assert_eq!(guest_limit(Some(64 * GIB)), 4 * GIB);
        assert_eq!(guest_limit(Some(2 * GIB + 1)), GIB / 2);
        assert_eq!(guest_limit(None), GIB);
    }
}
