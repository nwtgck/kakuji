use super::aarch64::{ENTRY, RAM, initrd_offset};
use super::{LINUX_IMAGE, MachineError};
use crate::host::volume::{DiskMode, UpperFs};
use std::io::Write as _;

#[derive(Default)]
pub(super) struct HostServices {
    pub gui: bool,
    pub control: Option<&'static [u8]>,
    pub ports: Vec<u8>,
    pub shares: Vec<u8>,
    pub stdin: Option<[u8; 9]>,
}

// Only the init program and its input live in the initramfs. The image's
// files, including a possible /init, are on the separate root disk.
pub(super) fn initramfs(
    launch: &[u8],
    disks: &crate::host::volume::Disks,
    services: HostServices,
) -> Result<Vec<u8>, MachineError> {
    let HostServices {
        gui,
        control,
        ports,
        shares,
        stdin,
    } = &services;
    let init = crate::artifacts::bytes!("guest-init");
    if init.len() + launch.len() + ports.len() + shares.len() > 24 * 1024 * 1024 {
        return Err(MachineError::Boot("initramfs too large"));
    }
    let upper = match disks.upper {
        UpperFs::Disk(fs) => fs.name(),
        UpperFs::Tmpfs => "tmpfs",
    };
    let tmpfs_size = disks.tmpfs_size.map(u64::to_le_bytes);
    let mut bytes = Vec::with_capacity(init.len() + launch.len() + ports.len() + 1024);
    for (i, (name, mode, major, minor, data)) in [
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
        ("gui", 0o100400, 0, 0, &[][..]),
        ("control", 0o100400, 0, 0, control.unwrap_or_default()),
        ("shares", 0o100400, 0, 0, shares),
        ("ports", 0o100400, 0, 0, ports),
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
    .filter(|(name, ..)| *gui || *name != "gui")
    .filter(|(name, ..)| control.is_some() || *name != "control")
    .filter(|(name, ..)| !shares.is_empty() || *name != "shares")
    .filter(|(name, ..)| stdin.is_some() || *name != "stdin")
    .filter(|(name, ..)| !ports.is_empty() || *name != "ports")
    .enumerate()
    {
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
    Ok(bytes)
}

#[derive(Clone, Copy)]
pub(super) enum Board {
    El1,
    El2,
    #[cfg(host_kvm)]
    Kvm {
        v3: bool,
    },
}

pub(super) fn board(
    kind: Board,
    memory: u64,
    initrd: usize,
    minimal_devices: bool,
) -> Result<Vec<u8>, MachineError> {
    let template: &[u8] = match kind {
        Board::El1 => crate::artifacts::bytes!("board.dtb"),
        Board::El2 => crate::artifacts::bytes!("board-el2.dtb"),
        #[cfg(host_kvm)]
        Board::Kvm { v3: false } => crate::artifacts::bytes!("board-kvm-v2.dtb"),
        #[cfg(host_kvm)]
        Board::Kvm { v3: true } => crate::artifacts::bytes!("board-kvm-v3.dtb"),
    };
    let mut dtb = template.to_vec();
    #[cfg(host_kvm)]
    if matches!(kind, Board::Kvm { .. }) {
        // Linux processes early parameters in order. Set the log level before
        // earlycon replays the boot log, avoiding several KVM exits per byte.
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
