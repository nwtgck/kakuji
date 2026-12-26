//! Hypervisor.framework checks shared by the launcher and the worker.
//! The worker creates the VM and owns its guest RAM.
use super::{HostResult, ensure};

const PAGE: u64 = 16 * 1024;
#[cfg(host_hvf)]
const _: () = assert!(PAGE == applevisor::memory::PAGE_SIZE as u64);

// macOS 15 (Darwin 24) introduced the virtual GIC. Check the kernel
// release in-process so a sandboxed worker never has to launch sw_vers.
pub(super) fn check_version(release: &[u8]) -> HostResult<()> {
    let release = std::str::from_utf8(release).unwrap_or_default();
    let Some(major) = release
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
    else {
        crate::diagnostic::bail!("Cannot determine the Darwin version for --host-hvf");
    };
    ensure!(major >= 24, "--host-hvf requires macOS 15 or later");
    Ok(())
}

pub(super) fn memory(requested: Option<u64>, default: impl FnOnce() -> u64) -> HostResult<u64> {
    if let Some(bytes) = requested {
        validate_memory(bytes)?;
        return Ok(bytes);
    }
    let bytes = default();
    Ok(bytes - bytes % PAGE)
}

// Applevisor rounds mappings up to a full host page. Never map memory
// past the guest limit, including for a partial final balloon region.
pub(super) fn validate_memory(bytes: u64) -> HostResult<()> {
    ensure!(
        bytes.is_multiple_of(PAGE),
        "--host-hvf requires --memory to be a multiple of 16 KiB"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_requires_a_virtual_gic() {
        for release in ["24.0.0", "24.6.0", "25.1.0"] {
            assert!(check_version(release.as_bytes()).is_ok(), "{release}");
        }
        for release in ["", "unknown", "23.9.9", "10.16"] {
            assert!(check_version(release.as_bytes()).is_err(), "{release}");
        }
    }

    #[test]
    fn only_automatic_memory_rounds_down_to_a_host_page() -> anyhow::Result<()> {
        let base = 64 * 1024 * 1024;
        assert_eq!(memory(Some(base), || unreachable!())?, base);
        assert_eq!(memory(None, || base)?, base);
        for remainder in [4096, 8192, 12288] {
            assert!(memory(Some(base + remainder), || unreachable!()).is_err());
            assert_eq!(memory(None, || base + remainder)?, base);
        }
        assert_eq!(memory(Some(base + PAGE), || unreachable!())?, base + PAGE);
        Ok(())
    }
}
