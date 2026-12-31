use super::aarch64::{ENTRY, RAM, initrd_offset};
use super::{LINUX_IMAGE, MachineError};
use crate::host::volume::{DiskMode, UpperFs};
use std::io::Write as _;

#[derive(Default)]
pub(super) struct HostServices {
    pub gui: bool,
    pub control: Option<&'static [u8]>,
    pub ports: Vec<u8>,
    pub network_config: Vec<u8>,
    pub shares: Vec<u8>,
    pub stdin: Option<[u8; 9]>,
}

// Keep the Wayland server out of /init so a headless boot never copies it into guest RAM.
#[cfg(unix)]
static DISPLAY_SERVER: &[u8] = crate::artifacts::bytes!("kakuji-display");

// Kakuji's guest programs and their input live in the initramfs. The image's
// files, including any /init or /kakuji-display, are on the separate root disk.
pub(super) fn initramfs(
    launch: &[u8],
    disks: &crate::host::volume::Disks,
    services: HostServices,
) -> Result<Vec<u8>, MachineError> {
    let HostServices {
        gui,
        control,
        ports,
        network_config,
        shares,
        stdin,
    } = &services;
    let init = crate::artifacts::bytes!("guest-init");
    let upper = match disks.upper {
        UpperFs::Disk(fs) => fs.name(),
        UpperFs::Tmpfs => "tmpfs",
    };
    let tmpfs_size = disks.tmpfs_size.map(u64::to_le_bytes);
    let entries = [
        ("dev", 0o40755, 0, 0, &[][..]),
        ("dev/console", 0o20600, 5, 1, &[][..]),
        ("init", 0o100755, 0, 0, init.as_slice()),
        ("launch", 0o100400, 0, 0, launch),
        ("disk-fs", 0o100400, 0, 0, upper.as_bytes()),
        (
            "tmpfs-size",
            0o100400,
            0,
            0,
            tmpfs_size.as_ref().map_or(&[][..], |v| &v[..]),
        ),
        (
            "lower-fs",
            0o100400,
            0,
            0,
            disks.raw.map_or("erofs", |fs| fs.name()).as_bytes(),
        ),
        ("persistent", 0o100400, 0, 0, &[][..]),
        ("in-place", 0o100400, 0, 0, &[][..]),
        ("build-layer", 0o100400, 0, 0, &[][..]),
        #[cfg(unix)]
        ("kakuji-display", 0o100755, 0, 0, DISPLAY_SERVER),
        ("control", 0o100400, 0, 0, control.unwrap_or_default()),
        ("shares", 0o100400, 0, 0, shares),
        ("ports", 0o100400, 0, 0, ports),
        ("network-links", 0o100400, 0, 0, network_config),
        (
            "stdin",
            0o100400,
            0,
            0,
            stdin.as_ref().map_or(&[][..], |v| &v[..]),
        ),
        ("TRAILER!!!", 0, 0, 0, &[][..]),
    ]
    .into_iter()
    .filter(|(name, ..)| tmpfs_size.is_some() || *name != "tmpfs-size")
    .filter(|(name, ..)| disks.mode == DiskMode::Persistent || *name != "persistent")
    .filter(|(name, ..)| disks.mode == DiskMode::InPlace || *name != "in-place")
    .filter(|(name, ..)| disks.mode == DiskMode::Build || *name != "build-layer")
    .filter(|(name, ..)| *gui || *name != "kakuji-display")
    .filter(|(name, ..)| control.is_some() || *name != "control")
    .filter(|(name, ..)| !shares.is_empty() || *name != "shares")
    .filter(|(name, ..)| stdin.is_some() || *name != "stdin")
    .filter(|(name, ..)| !network_config.is_empty() || *name != "network-links")
    .filter(|(name, ..)| !ports.is_empty() || *name != "ports");
    // Each newc header and NUL-terminated name is padded together. The
    // payload is padded separately. Account for exactly the selected files.
    let size = entries
        .clone()
        .map(|(name, .., data)| {
            (110 + name.len() + 1).next_multiple_of(4) + data.len().next_multiple_of(4)
        })
        .sum::<usize>();
    if size > 24 * 1024 * 1024 {
        return Err(MachineError::Boot("initramfs too large"));
    }
    let mut bytes = Vec::with_capacity(size);
    for (i, (name, mode, major, minor, data)) in entries.enumerate() {
        bytes.extend(b"070701");
        for number in [
            i + 1,
            mode,
            0,
            0,
            1,
            0,
            data.len(),
            0,
            0,
            major,
            minor,
            name.len() + 1,
            0,
        ] {
            write!(&mut bytes, "{number:08x}").expect("writing to a Vec");
        }
        bytes.extend(name.as_bytes());
        bytes.push(0);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes.extend(data);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
    }
    debug_assert_eq!(bytes.len(), size);
    Ok(bytes)
}

#[cfg(all(test, unix))]
#[test]
fn only_gui_boots_include_the_executable_arm64_display_server() {
    let disks = crate::host::volume::Disks {
        upper: UpperFs::Tmpfs,
        tmpfs_size: None,
        raw: None,
        mode: DiskMode::Temporary,
    };
    for gui in [false, true] {
        let services = HostServices {
            gui,
            ..HostServices::default()
        };
        let archive = initramfs(&[], &disks, services).unwrap();
        let mut bytes = archive.as_slice();
        let mut found = false;
        while !bytes.is_empty() {
            assert!(bytes.starts_with(b"070701"));
            let field = |at: usize| {
                usize::from_str_radix(std::str::from_utf8(&bytes[at..at + 8]).unwrap(), 16).unwrap()
            };
            let size = field(54);
            let end_name = 110 + field(94);
            let start = end_name.next_multiple_of(4);
            if &bytes[110..end_name] == b"kakuji-display\0" {
                assert!(!found);
                found = true;
                assert_eq!(field(14), 0o100755);
                let program = &bytes[start..start + size];
                assert_eq!(&program[..6], b"\x7fELF\x02\x01");
                assert_eq!(&program[18..20], &183u16.to_le_bytes()); // EM_AARCH64
                assert!(program == DISPLAY_SERVER);
            }
            bytes = &bytes[(start + size).next_multiple_of(4)..];
        }
        assert_eq!(found, gui);
    }
}

#[derive(Clone, Copy)]
pub(super) enum Board {
    El1,
    El2,
    #[cfg(host_kvm)]
    Kvm {
        v3: bool,
    },
    #[cfg(any(host_hvf, test))]
    Hvf {
        distributor_size: u64,
        redistributor_size: u64,
    },
}

pub(super) fn board(
    kind: Board,
    memory: u64,
    initrd: usize,
    minimal_devices: bool,
) -> Result<Vec<u8>, MachineError> {
    let (template, hardware): (&[u8], bool) = match kind {
        Board::El1 => (crate::artifacts::bytes!("board.dtb"), false),
        Board::El2 => (crate::artifacts::bytes!("board-el2.dtb"), false),
        #[cfg(host_kvm)]
        Board::Kvm { v3: false } => (crate::artifacts::bytes!("board-kvm-v2.dtb"), true),
        #[cfg(host_kvm)]
        Board::Kvm { v3: true } => (crate::artifacts::bytes!("board-kvm-v3.dtb"), true),
        #[cfg(any(host_hvf, test))]
        Board::Hvf { .. } => (crate::artifacts::bytes!("board-kvm-v3.dtb"), true),
    };
    let mut dtb = template.to_vec();
    #[cfg(any(host_hvf, test))]
    if let Board::Hvf {
        distributor_size,
        redistributor_size,
    } = kind
    {
        configure_hvf_gic(&mut dtb, distributor_size, redistributor_size)?;
    }
    if hardware {
        // Linux processes early parameters in order. Set the log level before
        // earlycon replays the boot log, avoiding several VM exits per byte.
        // Errors still reach the UART and dmesg retains the complete log.
        patch(
            &mut dtb,
            *b"earlycon=pl011,0x09000000 console=ttyAMA0,115200 loglevel=7",
            *b"loglevel=4 earlycon=pl011,0x09000000 console=ttyAMA0,115200",
        )?;
    }
    if minimal_devices {
        patch(
            &mut dtb,
            *b"vt.dynamic_devices=0 mac80211_hwsim.radios=2",
            *b"vt.dynamic_devices=1 mac80211_hwsim.radios=0",
        )?;
    }
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|_| MachineError::Boot("missing entropy"))?;
    // The arm64 Image header includes memory reserved for BSS beyond the file.
    let Some(size) = LINUX_IMAGE.get(16..24).and_then(|s| s.first_chunk()) else {
        return Err(MachineError::Boot("missing arm64 Image header"));
    };
    let start = RAM + initrd_offset(memory);
    let occupied = u64::from_le_bytes(*size).max(LINUX_IMAGE.len() as u64);
    if occupied > start - ENTRY || initrd as u64 > memory.saturating_sub(start - RAM) {
        return Err(MachineError::Boot("boot images do not fit in guest RAM"));
    }
    // Patch addresses before RAM size, which can equal the original start.
    patch(&mut dtb, 0x4600_0000u64.to_be_bytes(), start.to_be_bytes())?;
    patch(
        &mut dtb,
        0x46ab_cdefu64.to_be_bytes(),
        (start + initrd as u64).to_be_bytes(),
    )?;
    patch(&mut dtb, 0x08ab_cdefu64.to_be_bytes(), memory.to_be_bytes())?;
    patch(&mut dtb, std::array::from_fn(|i| i as u8), seed)?;
    Ok(dtb)
}

// Reserve separate address ranges above the last virtio transport. HVF
// reserves redistributors for *all* supported vCPUs, even with just one
// vCPU. KVM's 128 KiB slot immediately below its distributor is too small.
#[cfg(any(host_hvf, test))]
pub(super) const HVF_GICD: u64 = 0x1000_0000;
#[cfg(any(host_hvf, test))]
pub(super) const HVF_GICR: u64 = 0x2000_0000;

#[cfg(any(host_hvf, test))]
fn configure_hvf_gic(
    board: &mut [u8],
    distributor_size: u64,
    redistributor_size: u64,
) -> Result<(), MachineError> {
    if !(0x10000..=HVF_GICR - HVF_GICD).contains(&distributor_size)
        || !(0x20000..=RAM - HVF_GICR).contains(&redistributor_size)
    {
        return Err(MachineError::Boot(
            "invalid HVF interrupt controller layout",
        ));
    }
    patch(
        board,
        *b"interrupt-controller@3fff0000",
        *b"interrupt-controller@10000000",
    )?;
    let reg = |words: [u64; 4]| -> [u8; 32] {
        let mut bytes = [0; 32];
        for (slot, value) in bytes.chunks_exact_mut(8).zip(words) {
            slot.copy_from_slice(&value.to_be_bytes());
        }
        bytes
    };
    patch(
        board,
        reg([0x3fff_0000, 0x10000, 0x3ffd_0000, 0x20000]),
        reg([HVF_GICD, distributor_size, HVF_GICR, redistributor_size]),
    )
}

// Remove just this node's disabled status using FDT_NOP words. The board
// is an embedded template. Stop at the first non-property so a missing
// status can never cause a neighbouring device to be enabled.
pub(super) fn enable_virtio(dtb: &mut [u8], address: u64) -> Result<(), MachineError> {
    let name = format!("virtio@{address:x}\0");
    let mut nodes = dtb.windows(name.len()).enumerate().filter_map(|(i, n)| {
        (i >= 4 && i % 4 == 0 && n == name.as_bytes() && dtb[i - 4..i] == 1u32.to_be_bytes())
            .then_some(i)
    });
    let (Some(i), None) = (nodes.next(), nodes.next()) else {
        return Err(MachineError::Boot("missing or duplicate virtio node"));
    };
    let mut pos = i + name.len().next_multiple_of(4);
    while let Some(header) = dtb.get(pos..pos + 12) {
        if header[..4] != 3u32.to_be_bytes() {
            break;
        }
        let len = u32::from_be_bytes(header[4..8].try_into().expect("length")) as usize;
        if len > dtb.len() - pos - 12 {
            break;
        }
        let end = pos + 12 + len.next_multiple_of(4);
        if dtb[pos + 12..pos + 12 + len] == *b"disabled\0" && end <= dtb.len() {
            for word in dtb[pos..end].chunks_exact_mut(4) {
                word.copy_from_slice(&4u32.to_be_bytes());
            }
            return Ok(());
        }
        pos = end;
    }
    Err(MachineError::Boot("invalid disabled virtio device"))
}

// Patch only unique placeholders in the fixed, build-time device tree.
fn patch<const N: usize>(
    dtb: &mut [u8],
    before: [u8; N],
    after: [u8; N],
) -> Result<(), MachineError> {
    let mut hits = dtb
        .windows(N)
        .enumerate()
        .filter_map(|(i, p)| (p == before).then_some(i));
    match (hits.next(), hits.next()) {
        (Some(i), None) => {
            dtb[i..i + N].copy_from_slice(&after);
            Ok(())
        }
        _ => Err(MachineError::Boot("invalid board template")),
    }
}

#[cfg(test)]
mod hvf_tests {
    use super::*;

    fn hvf_board(distributor_size: u64, redistributor_size: u64) -> Result<Vec<u8>, MachineError> {
        board(
            Board::Hvf {
                distributor_size,
                redistributor_size,
            },
            128 << 20,
            4096,
            false,
        )
    }

    #[test]
    fn hvf_reserves_the_whole_redistributor_region_below_ram() {
        let board = hvf_board(0x10000, 32 << 20).unwrap();
        let contains = |bytes: &[u8]| board.windows(bytes.len()).any(|s| s == bytes);
        assert!(contains(b"arm,gic-v3"));
        assert!(contains(b"interrupt-controller@10000000"));
        assert!(!contains(b"interrupt-controller@3fff0000"));
        let reg = [HVF_GICD, 0x10000, HVF_GICR, 32 << 20].map(u64::to_be_bytes);
        assert!(contains(reg.as_flattened()));
        let timer = [1u32, 14, 0x104, 1, 11, 0x104].map(u32::to_be_bytes);
        assert!(contains(timer.as_flattened()));
        // SPI cells are relative to INTID 32. The hardware receives the
        // full device interrupt ID, including the 32 private interrupts.
        for irq in 48..=63u32 {
            let spi = [0, irq - 32, 4].map(u32::to_be_bytes);
            assert!(contains(spi.as_flattened()));
        }
        assert!(contains(b"loglevel=4 earlycon=pl011,"));
    }

    #[test]
    fn only_requested_virtio_nodes_are_enabled() {
        for kind in [
            Board::El1,
            Board::El2,
            #[cfg(host_kvm)]
            Board::Kvm { v3: false },
            #[cfg(host_kvm)]
            Board::Kvm { v3: true },
            Board::Hvf {
                distributor_size: 0x10000,
                redistributor_size: 32 << 20,
            },
        ] {
            let mut dtb = board(kind, 128 << 20, 4096, false).unwrap();
            let disabled = |dt: &[u8]| dt.windows(8).filter(|p| *p == b"disabled").count();
            assert_eq!(disabled(&dtb), 1 + crate::machine::LINK_SLOTS);
            assert!(enable_virtio(&mut dtb, 0x0a00_4000).is_err());
            assert!(enable_virtio(&mut dtb, 0x0a01_0000).is_err());
            for slot in (5..16).rev() {
                let address = 0x0a00_0000 + slot * 0x1000;
                enable_virtio(&mut dtb, address).unwrap();
                assert!(enable_virtio(&mut dtb, address).is_err());
                assert_eq!(disabled(&dtb), slot as usize - 5);
            }
        }
    }

    #[test]
    fn hvf_rejects_overlapping_or_empty_gic_regions() {
        for (d, r) in [
            (0, 0x20000),
            (0x10000, 0),
            (HVF_GICR, 0x20000),
            (0x10000, RAM),
        ] {
            assert!(matches!(hvf_board(d, r), Err(MachineError::Boot(_))));
        }
    }
}
