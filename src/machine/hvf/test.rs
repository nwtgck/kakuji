use super::*;

const ABORT: u64 = 0x24 << 26 | 1 << 25;
const ISV: u64 = 1 << 24;
const VIRTIO: u64 = 0x0a00_1000;

#[test]
fn signing_hint_matches_the_local_build_without_printing_host_paths() {
    for profile in ["release", "debug"] {
        let binary = format!("target/aarch64-apple-darwin/{profile}/kakuji");
        let path = std::path::Path::new("/Users/Local User/kakuji").join(&binary);
        let hint = signing_hint(Some(&path));
        let command = format!(
            "codesign --force --sign - --entitlements assets/macos/hypervisor.entitlements {binary}"
        );
        assert!(hint.lines().any(|line| line == command));
        assert!(!hint.contains("/Users/"));
    }
    let fallback = signing_hint(None);
    assert!(fallback.contains("/path/to/kakuji"));
    assert_eq!(signing_hint(Some("/custom/path/$app".as_ref())), fallback);
}

#[test]
fn classify_exits_before_decoding_access_size() {
    assert_eq!(trap(0x0200_0000 | (1 << 26)), Trap::WaitForInterrupt);
    assert_eq!(trap(0x0200_0001 | (1 << 26)), Trap::WaitForEvent);
    assert_eq!(trap(0x5a00_0000), Trap::Hypercall);
    assert_eq!(trap(0x8200_0006), Trap::InstructionAbort);
    // A table walk may require a RAM mapping even when ISV is clear.
    assert_eq!(trap(ABORT | 0x86), Trap::DataAbort);
    assert_eq!(trap(0x5600_0000), Trap::Unknown);
}

#[test]
fn linux_clears_both_debug_locks_and_resumes_at_isb() {
    // clear_os_lock(): mov x8, xzr / msr osdlr_el1, x8 / msr oslar_el1, x8 / isb.
    let mut pc = 0xffff_8000_8001_bae4;
    let mut x = [u64::MAX; 31];
    x[8] = 0;
    for esr in [0x6228_0506, 0x6228_0500] {
        let Trap::DebugLockWrite(source) = trap(esr) else {
            panic!("Unexpected trap for ESR {esr:#x}");
        };
        pc = debug_lock_resume_pc(pc, 0x3c5, x[source]).unwrap();
    }
    assert_eq!(pc, 0xffff_8000_8001_baec);
}

#[test]
fn debug_lock_handling_is_limited_to_el1_clear_operations() {
    assert_eq!(trap(0x6228_0406), Trap::DebugLockWrite(0));
    assert_eq!(trap(0x6228_07e0), Trap::DebugLockWrite(31));
    for esr in [
        0x6228_0507, // MRS OSDLR_EL1
        0x6228_0501, // MRS OSLAR_EL1
        0x6228_0502, // different CRm
        0x622a_0500, // different op2
        0x6028_0506, // wrong instruction length
        0x6238_0506, // different op0
    ] {
        assert_eq!(trap(esr), Trap::Unknown);
    }
    assert_eq!(debug_lock_resume_pc(0, 4, 0), Some(4));
    assert_eq!(debug_lock_resume_pc(0, 0x3c5, 1), None);
    for mode in [0, 8, 9, 0x14, 0x15] {
        assert_eq!(debug_lock_resume_pc(0, mode, 0), None);
    }
}

#[test]
fn psci_responses_match_the_single_cpu_board() {
    assert_eq!(psci(0x8400_0000), Psci::Reply(2));
    assert_eq!(psci(0x8400_0006), Psci::Reply(2));
    assert_eq!(psci(0x8400_0008), Psci::PowerOff);
    assert_eq!(psci(0x8400_0009), Psci::Reset);
    assert_eq!(psci(0xc400_0003), Psci::Reply(u64::MAX));
}

#[test]
fn malformed_accesses_do_not_reach_device_registers() {
    assert!(Transfer::decode(ABORT, VIRTIO, 0).is_none());
    for flags in [1 << 7, 1 << 8, 1 << 10, 3 << 22] {
        assert!(Transfer::decode(ABORT | ISV | flags, VIRTIO, 0).is_none());
    }
    let word = ABORT | ISV | 2 << 22;
    for addr in [
        VIRTIO + 1,
        VIRTIO - 2,
        0x0900_1000,
        0x0a00_6000,
        0x1000_0000,
        0x4000_0000,
    ] {
        assert!(Transfer::decode(word, addr, 0).is_none());
    }
    assert!(Transfer::decode(word, 0x0a00_6000, 1).is_some());
    assert!(Transfer::decode(word, 0x0a00_7000, 1).is_none());
    assert!(Transfer::decode(word, 0x0a00_fffc, 10).is_some());
    assert!(Transfer::decode(word, 0x0a01_0000, 10).is_none());
    for addr in [0x0900_0000, 0x0900_0ffc, 0x0a00_0000, 0x0a00_5ffc] {
        assert!(Transfer::decode(word, addr, 0).is_some());
    }
}

#[test]
fn stores_truncate_and_register_31_is_not_a_general_register() {
    for (size, expect) in [(0, 0x67), (1, 0x4567), (2, 0x01234567)] {
        let access =
            Transfer::decode(ABORT | ISV | size << 22 | 31 << 16 | 1 << 6, VIRTIO, 0).unwrap();
        assert!(access.write);
        assert_eq!(access.register, 31);
        assert_eq!(access.store(0x89abcdef01234567), expect);
    }
}

#[test]
fn loads_extend_signed_values_to_the_requested_register_width() {
    for (size, value, expected) in [
        (0, 0x8888_8880, 0xffff_ffff_ffff_ff80),
        (1, 0x1111_8001, 0xffff_ffff_ffff_8001),
        (2, 0x8fff_0002, 0xffff_ffff_8fff_0002),
    ] {
        let signed = ABORT | ISV | size << 22 | 1 << 21 | 29 << 16;
        let w = Transfer::decode(signed, VIRTIO, 0).unwrap();
        assert!(!w.write);
        assert_eq!(w.register, 29);
        assert_eq!(w.load(value), expected & 0xffff_ffff);
        let x = Transfer::decode(signed | 1 << 15, VIRTIO, 0).unwrap();
        assert_eq!(x.load(value), expected);
    }
    assert_eq!(
        Transfer::decode(ABORT | ISV, VIRTIO, 0)
            .unwrap()
            .load(0x1234_56ff),
        0xff
    );
}

#[test]
fn idle_wait_respects_interrupts_and_timer_masking() {
    assert!(idle_wait(0, 1 << 17).is_zero());
    assert!(idle_wait(5, 0).is_zero());
    assert!(!idle_wait(1, 0).is_zero());
    assert!(idle_wait(1, 0) < idle_wait(0, 0));
    assert_eq!(idle_wait(7, 0), idle_wait(0, 0));
}

#[cfg(unix)]
#[test]
fn relay_wakes_running_cpu_and_preserves_input_during_mmio_until_linux_posts_buffers() {
    use std::sync::mpsc::{TryRecvError, sync_channel};
    for running in [false, true] {
        let wake = wake::Wake::default();
        if running {
            assert!(wake.begin_run(|| unreachable!()).unwrap());
        }
        // Stop the helper after exactly one readable event. This exercises
        // both sides of the handoff without relying on timing.
        let (stop, waiting) = sync_channel(1);
        let mut stop = Some(stop);
        let input = move || {
            drop(stop.take().unwrap());
            Ok(true)
        };
        let mut interrupts = 0;
        wake.watch(Some(input), waiting, || {
            interrupts += 1;
            Ok(())
        })
        .unwrap();
        wake.end_run();
        assert_eq!(interrupts, u32::from(running));

        let (resume, waiting) = sync_channel(1);
        wake.rearm(&resume, || Ok(false)).unwrap();
        assert_eq!(waiting.try_recv(), Err(TryRecvError::Empty));
        assert!(wake.begin_run(|| Ok(false)).unwrap());
        wake.end_run();
        assert!(!wake.begin_run(|| Ok(true)).unwrap());
        wake.rearm(&resume, || Ok(true)).unwrap();
        assert_eq!(waiting.try_recv(), Ok(()));
        assert!(wake.begin_run(|| unreachable!()).unwrap());
        wake.end_run();
    }
}

#[cfg(unix)]
#[test]
fn hvf_watcher_observes_ethernet_without_console_relay_or_guest_dma() -> std::io::Result<()> {
    use crate::machine::net;
    use std::fs::File;
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    let (worker, mut peer) = UnixStream::pair()?;
    worker.set_nonblocking(true)?;
    let fds = [Some(File::from(OwnedFd::from(worker.try_clone()?)))];
    let links = net::devices(vec![crate::host::link::GuestNic {
        mac: [2; 6],
        mtu: 1500,
        channel: File::from(OwnedFd::from(worker)),
    }])
    .unwrap();
    let wake = wake::Wake::default();
    wake.update(false, &links);
    let mut wait = wake.input(None, &fds).unwrap();
    assert!(!wait()?);
    peer.write_all(&[0, 0])?;
    assert!(wait()?);
    // Only the CPU owner can consume a carrier record.
    assert!(wait()?);
    wake.update(false, &[]);
    assert!(!wait()?);
    Ok(())
}
