use crate::host::disk::DiskFs;
use crate::host::volume::UpperFs;
use clap::Args;
use std::num::NonZeroUsize;

impl clap::ValueEnum for UpperFs {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            Self::Disk(DiskFs::Ext4),
            Self::Disk(DiskFs::Btrfs),
            Self::Tmpfs,
        ]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Disk(fs) => fs.name().into(),
            Self::Tmpfs => "tmpfs".into(),
        })
    }
}

#[derive(Args)]
pub(in crate::cli) struct CpuArgs {
    /// Limit guest RAM (64 MiB to 64 GiB in bytes, K, M, or G).
    #[arg(long = "memory", value_name = "SIZE", value_parser = parse_memory)]
    pub(in crate::cli) guest_memory_bytes: Option<u64>,
    // One execution thread satisfies any positive ceiling. It does not
    // change the guest topology or require a worker pool.
    /// Max host CPUs executing guest instructions at once. The runtime currently uses one.
    #[arg(long = "host-cpus", value_name = "COUNT", default_value = "1")]
    pub(in crate::cli) max_host_cpu_count: NonZeroUsize,
    /// Provide the guest's own /dev/kvm through software virtualization.
    #[arg(long = "kvm")]
    pub(in crate::cli) provide_guest_kvm: bool,
    // The launcher takes a path and the worker takes a flag. Both give
    // --profile the same clap ID for the conflicts below.
    /// Run the guest using the host's /dev/kvm (Linux arm64 hosts only).
    #[arg(long = "host-kvm", conflicts_with_all = ["provide_guest_kvm", "profile"])]
    pub(in crate::cli) use_host_kvm: bool,
    /// Require Hypervisor.framework on Apple silicon (macOS 15 or later). Requires a 16 KiB multiple for --memory.
    #[arg(long = "host-hvf", conflicts_with_all = ["disable_host_hvf", "use_host_kvm", "provide_guest_kvm", "profile"])]
    pub(in crate::cli) use_host_hvf: bool,
    /// Disable Hypervisor.framework. By default, Kakuji uses it when available on Apple silicon.
    #[arg(long = "no-host-hvf")]
    pub(in crate::cli) disable_host_hvf: bool,
    /// Skip devices that slow startup (currently /dev/tty1 through /dev/tty63 and virtual Wi-Fi radios).
    /// PTYs still work. The list may change in minor or patch releases.
    #[arg(long = "minimal-devices")]
    pub(in crate::cli) use_minimal_devices: bool,
}

fn parse_size(size: &str) -> Option<u64> {
    let (number, multiplier) = match size.as_bytes().last() {
        Some(b'k' | b'K') => (&size[..size.len() - 1], 1 << 10),
        Some(b'm' | b'M') => (&size[..size.len() - 1], 1 << 20),
        Some(b'g' | b'G') => (&size[..size.len() - 1], 1 << 30),
        Some(b't' | b'T') => (&size[..size.len() - 1], 1 << 40),
        _ => (size, 1),
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(multiplier))
        .filter(|bytes| bytes.is_multiple_of(4096))
}

pub(in crate::cli) fn parse_memory(size: &str) -> Result<u64, &'static str> {
    parse_size(size)
        .filter(|bytes| crate::host::memory::GUEST_MEMORY_RANGE.contains(bytes))
        .ok_or(
            "Specify a 4 KiB multiple from 64 MiB to 64 GiB in bytes or with a K, M, or G suffix",
        )
}

pub(in crate::cli) fn parse_disk(size: &str) -> Result<u64, &'static str> {
    parse_size(size)
        .filter(|bytes| crate::host::disk::DISK_RANGE.contains(bytes))
        .ok_or(
            "Specify a 4 KiB multiple from 64 MiB to 1 TiB in bytes or with a K, M, G, or T suffix",
        )
}
