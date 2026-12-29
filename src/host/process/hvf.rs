//! Hypervisor.framework checks shared by the launcher and the worker.
//! The worker creates the VM and owns its guest RAM.
use super::{CpuMode, HVF_PAGE, HostResult, HvfHostPolicy, ensure, hvf_memory_aligned};

#[cfg(host_hvf)]
const _: () = assert!(HVF_PAGE == applevisor::memory::PAGE_SIZE as u64);

// macOS 15 (Darwin 24) introduced the virtual GIC. Check the kernel
// release in-process so a sandboxed worker never has to launch sw_vers.
pub(super) fn mode_on_darwin(preference: HvfHostPolicy, release: &[u8]) -> HostResult<CpuMode> {
    let release = std::str::from_utf8(release).unwrap_or_default();
    let major = release
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok());
    match (major, preference) {
        (Some(24..), _) => Ok(CpuMode::HostHvf(preference)),
        (_, HvfHostPolicy::IfAvailable) => Ok(CpuMode::Software),
        (None, HvfHostPolicy::Required) => {
            crate::diagnostic::bail!("Cannot determine the Darwin version for --host-hvf")
        }
        (Some(_), HvfHostPolicy::Required) => {
            crate::diagnostic::bail!("--host-hvf requires macOS 15 or later")
        }
    }
}

pub(super) fn memory(requested: Option<u64>, default: impl FnOnce() -> u64) -> HostResult<u64> {
    if let Some(bytes) = requested {
        validate_memory(bytes)?;
        return Ok(bytes);
    }
    let bytes = default();
    Ok(bytes - bytes % HVF_PAGE)
}

// Applevisor rounds mappings up to a full host page. Never map memory
// past the guest limit, including for a partial final balloon region.
pub(super) fn validate_memory(bytes: u64) -> HostResult<()> {
    ensure!(
        hvf_memory_aligned(bytes),
        "--host-hvf requires --memory to be a multiple of 16 KiB"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_requires_a_virtual_gic() -> anyhow::Result<()> {
        use HvfHostPolicy::{IfAvailable, Required};
        for release in ["24.0.0", "24.6.0", "25.1.0"] {
            for preference in [IfAvailable, Required] {
                assert_eq!(
                    mode_on_darwin(preference, release.as_bytes())?,
                    CpuMode::HostHvf(preference)
                );
            }
        }
        for release in ["", "unknown", "23.9.9", "10.16"] {
            assert_eq!(
                mode_on_darwin(IfAvailable, release.as_bytes())?,
                CpuMode::Software
            );
            assert!(
                mode_on_darwin(Required, release.as_bytes()).is_err(),
                "{release}"
            );
        }
        Ok(())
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
        assert_eq!(
            memory(Some(base + HVF_PAGE), || unreachable!())?,
            base + HVF_PAGE
        );
        Ok(())
    }
}
