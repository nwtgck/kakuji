mod arithmetic;
mod bbm;

use super::*;

#[cfg(all(unix, not(kakuji_probe)))]
#[test]
fn hvf_fallback_only_handles_unavailability_during_setup() {
    use crate::host::policy::HvfHostPolicy::{IfAvailable, Required};
    use crate::machine::{MachineError, select_hvf};
    use hvf::SetupError;

    let unavailable = || Err(SetupError::Unavailable(MachineError::Boot("unavailable")));
    let software = || Ok("software");
    assert_eq!(
        select_hvf(None, || unreachable!(), software).unwrap(),
        "software"
    );
    assert_eq!(
        select_hvf(Some(IfAvailable), unavailable, software).unwrap(),
        "software"
    );
    assert!(matches!(
        select_hvf(Some(Required), unavailable, || unreachable!()),
        Err(MachineError::Boot("unavailable"))
    ));
    for preference in [IfAvailable, Required] {
        let cpu = select_hvf(Some(preference), || Ok("hvf"), || unreachable!()).unwrap();
        assert_eq!(cpu, "hvf");
        let bad_board = || Err(SetupError::Failed(MachineError::Boot("bad board")));
        assert!(matches!(
            select_hvf::<()>(Some(preference), bad_board, || unreachable!()),
            Err(MachineError::Boot("bad board"))
        ));
    }
}

fn cpu() -> Interpreter {
    Interpreter::new(&[], &[], &[])
}

fn install(cpu: &mut Interpreter, pc: u64, word: u32) {
    cpu.store(pc, &word.to_le_bytes()).unwrap();
}

#[test]
fn ram_and_pending_interrupts_belong_to_each_guest() {
    let mut a = cpu();
    let mut b = cpu();
    a.store(RAM + 4095, &[1, 2, 3, 4]).unwrap();
    assert_eq!(a.load_bytes::<4>(RAM + 4095).unwrap(), [1, 2, 3, 4]);
    assert_eq!(b.load_bytes::<4>(RAM + 4095).unwrap(), [0; 4]);
    for machine in [&mut a, &mut b] {
        machine.gic.access(0x08000000, 4, Some(1), 0).unwrap();
        machine.gic.access(0x08010000, 4, Some(1), 0).unwrap();
    }
    a.gic.access(0x08000f00, 4, Some(0x02000005), 0).unwrap();
    assert_eq!(a.gic.pending(0), Some(5));
    assert_eq!(b.gic.pending(0), None);
    assert_eq!(a.gic.access(0x0801000c, 4, None, 0).unwrap(), 5);
    a.gic.access(0x08010010, 4, Some(5), 0).unwrap();
    assert_eq!(a.gic.pending(0), None);
    drop(a);
    assert_eq!(b.load_bytes::<4>(RAM + 4095).unwrap(), [0; 4]);
}

#[test]
fn exception_entry_banks_the_stack_and_returns_to_el0() {
    let mut c = cpu();
    c.sys.user = true;
    c.sys.sp_el1 = 0x5000;
    c.regs.sp = 0x1000;
    c.sys.vbar = 0x8000;
    c.sys.daif = 0;
    c.regs.nzcv = C | N;
    c.exception(0x1234, Some(0x56000000));
    assert!(!c.sys.user);
    assert_eq!(
        (c.regs.pc, c.regs.sp, c.sys.sp_el0),
        (0x8400, 0x5000, 0x1000)
    );
    c.regs.nzcv = 0;
    assert_eq!(c.privileged(0xd69f03e0, 0x8800).unwrap(), 0x1234);
    assert!(c.sys.user);
    assert_eq!((c.regs.sp, c.sys.daif, c.regs.nzcv), (0x1000, 0, C | N));
}

pub(super) fn mapped_cpu() -> Interpreter {
    let mut c = cpu();
    // A four-level mapping of page zero to RAM + 0x4000.
    for level in 0..3 {
        c.store(
            RAM + level * 4096,
            &(RAM + (level + 1) * 4096 + 3).to_le_bytes(),
        )
        .unwrap();
    }
    c.sys.sctlr = 1;
    c.sys.ttbr[0] = RAM;
    c.sys.tcr = 16;
    c.sys.user = true;
    c
}

pub(super) fn set_leaf(c: &mut Interpreter, bits: u64) -> u64 {
    let pte = (RAM + 0x4000) | bits | 3;
    c.bytes.window_mut(0).unwrap()[0x3000..0x3008].copy_from_slice(&pte.to_le_bytes());
    c.privileged(0xd508871f, 0).unwrap(); // TLBI VMALLE1
    pte
}

#[test]
fn instruction_fetch_needs_no_explicit_cache_maintenance() {
    let mut c = mapped_cpu();
    set_leaf(&mut c, PTE_AF | 1 << 6 | 1 << 7);
    let alias = RAM + 0x4000 | PTE_AF | 1 << 6 | 1 << 54 | 3;
    c.bytes.window_mut(0).unwrap()[0x3008..0x3010].copy_from_slice(&alias.to_le_bytes());
    install(&mut c, 4096, 0xd53b0020); // mrs x0, ctr_el0
    c.regs.pc = 0;
    c.execute::<false>().unwrap();
    assert_eq!(c.regs.x[0] >> 28 & 3, 3);
    install(&mut c, 4096, 0xd2800040); // mov x0, #2
    c.regs.pc = 0;
    c.execute::<false>().unwrap();
    assert_eq!(c.regs.x[0], 2);
    assert!(matches!(
        c.fetch(4096),
        Err(Stop::Fault(4096, Access::Execute, 15))
    ));
    assert!(matches!(
        c.store(0, &[0]),
        Err(Stop::Fault(0, Access::Write, 15))
    ));
}

#[test]
fn page_permissions_and_faults_distinguish_user_and_kernel() {
    let mut c = mapped_cpu();
    set_leaf(&mut c, 1 << 10);
    assert!(matches!(
        c.page(GuestVirtualAddress::from_raw(0), Access::Read),
        Err(Stop::Fault(0, Access::Read, 15))
    ));
    set_leaf(&mut c, (1 << 6) | (1 << 7) | (1 << 10) | (1 << 53));
    assert_eq!(
        c.page(GuestVirtualAddress::from_raw(0x123), Access::Execute)
            .unwrap()
            .as_raw(),
        RAM + 0x4123
    );
    assert!(matches!(
        c.page(GuestVirtualAddress::from_raw(0), Access::Write),
        Err(Stop::Fault(0, Access::Write, 15))
    ));
    set_leaf(&mut c, (1 << 6) | (1 << 10) | (1 << 54));
    assert!(matches!(
        c.page(GuestVirtualAddress::from_raw(0), Access::Execute),
        Err(Stop::Fault(0, Access::Execute, 15))
    ));
    assert!(matches!(
        c.store(4095, &[1, 2]),
        Err(Stop::Fault(4096, Access::Write, 7))
    ));
    assert_eq!(c.bytes.window(0).unwrap()[0x4fff], 0);
    set_leaf(&mut c, 1 << 6);
    assert!(matches!(
        c.page(GuestVirtualAddress::from_raw(0), Access::Read),
        Err(Stop::Fault(0, Access::Read, 11))
    ));
}

#[cfg(kernel_translation)]
#[test]
fn translation_hits_keep_permissions_separate_across_levels_and_generation_wrap() {
    let mut c = mapped_cpu();
    let accesses = [Access::Read, Access::Write, Access::Execute];
    set_leaf(&mut c, PTE_AF | (1 << 6));
    for access in accesses {
        assert_eq!(
            c.page(GuestVirtualAddress::from_raw(0xffc), access)
                .unwrap()
                .as_raw(),
            RAM + 0x4ffc
        );
    }

    // A revoked permission must stay revoked when the old tag is reused.
    // Faulting walks cannot populate the entry and hide a stale hit.
    set_leaf(&mut c, PTE_AF | PTE_UXN);
    for _ in 0..=PAGE_MASK {
        for access in accesses {
            assert!(matches!(
                c.page(GuestVirtualAddress::from_raw(0), access),
                Err(Stop::Fault(0, kind, 15)) if kind == access
            ));
        }
        c.cache.clear_pages();
    }
    c.sys.user = false;
    for access in accesses {
        assert_eq!(
            c.page(GuestVirtualAddress::from_raw(0), access)
                .unwrap()
                .as_raw(),
            RAM + 0x4000
        );
    }
    c.sys.user = true;
    for access in accesses {
        assert!(matches!(
            c.page(GuestVirtualAddress::from_raw(0), access),
            Err(Stop::Fault(0, kind, 15)) if kind == access
        ));
    }
}

#[test]
fn instruction_features_advertise_sha1_sha256_and_sha512() {
    let mut c = cpu();
    c.privileged(0xd538_0600, 0).unwrap(); // mrs x0, ID_AA64ISAR0_EL1
    assert_eq!((c.regs.x[0] >> 8) & 0xff, 0x21);
}

#[test]
fn hardware_access_flags_require_enablement_and_preserve_write_protection() {
    let mut c = mapped_cpu();
    let leaf = RAM + 0x3000;
    let read_only = set_leaf(&mut c, (1 << 6) | (1 << 7));
    c.sys.user = false;
    c.privileged(0xd5380720, 0).unwrap(); // MRS X0, ID_AA64MMFR1_EL1
    assert_eq!(c.regs.x[0] & 15, 1);
    c.sys.user = true;
    assert!(matches!(
        c.page(GuestVirtualAddress::from_raw(0), Access::Read),
        Err(Stop::Fault(0, Access::Read, 11))
    ));
    assert_eq!(
        c.table_word(GuestPhysicalAddress::from_raw(leaf)).unwrap(),
        read_only
    );

    c.sys.tcr |= TCR_HA;
    assert!(matches!(
        c.store(0, &[42]),
        Err(Stop::Fault(0, Access::Write, 15))
    ));
    assert_eq!(
        c.table_word(GuestPhysicalAddress::from_raw(leaf)).unwrap(),
        read_only
    );
    assert_eq!(
        c.page(GuestVirtualAddress::from_raw(0), Access::Read)
            .unwrap()
            .as_raw(),
        RAM + 0x4000
    );
    assert_eq!(
        c.table_word(GuestPhysicalAddress::from_raw(leaf)).unwrap(),
        read_only | PTE_AF
    );
    assert!(matches!(
        c.store(0, &[42]),
        Err(Stop::Fault(0, Access::Write, 15))
    ));
    assert_eq!(c.bytes.window(0).unwrap()[0x4000], 0);

    let writable = set_leaf(&mut c, 1 << 6);
    c.store(0, &[42]).unwrap();
    assert_eq!(c.bytes.window(0).unwrap()[0x4000], 42);
    assert_eq!(
        c.table_word(GuestPhysicalAddress::from_raw(leaf)).unwrap(),
        writable | PTE_AF
    );
    assert!(matches!(
        c.page(GuestVirtualAddress::from_raw(4096), Access::Read),
        Err(Stop::Fault(4096, Access::Read, 7))
    ));
    assert_eq!(
        c.table_word(GuestPhysicalAddress::from_raw(leaf + 8))
            .unwrap(),
        0
    );
}

#[test]
fn only_permitted_guest_fetches_mark_the_instruction_page() {
    let mut c = mapped_cpu();
    c.sys.tcr |= TCR_HA;
    c.regs.pc = 0;
    let leaf = RAM + 0x3000;
    let denied = set_leaf(&mut c, (1 << 6) | (1 << 54));
    assert!(matches!(
        c.fetch(0),
        Err(Stop::Fault(0, Access::Execute, 15))
    ));
    assert_eq!(
        c.table_word(GuestPhysicalAddress::from_raw(leaf)).unwrap(),
        denied
    );
    let kernel = set_leaf(&mut c, 0);
    assert!(matches!(
        c.page(GuestVirtualAddress::from_raw(0), Access::Read),
        Err(Stop::Fault(0, Access::Read, 15))
    ));
    assert_eq!(
        c.table_word(GuestPhysicalAddress::from_raw(leaf)).unwrap(),
        kernel
    );

    let executable = set_leaf(&mut c, 1 << 6);
    c.bytes.window_mut(0).unwrap()[0x4000..0x4004].copy_from_slice(&0xd503201fu32.to_le_bytes());
    c.reservation = Some((0, 4));
    assert_eq!(c.observed_instruction(), 0xd503201f);
    assert!(matches!(c.fetch(1), Err(Stop::MisalignedPc(1))));
    assert_eq!(
        c.table_word(GuestPhysicalAddress::from_raw(leaf)).unwrap(),
        executable
    );
    assert_eq!(c.reservation, Some((0, 4)));
    assert_eq!(
        c.fetch(0).unwrap(),
        (0xd503201f, GuestPhysicalAddress::from_raw(RAM + 0x4000))
    );
    assert_eq!(
        c.table_word(GuestPhysicalAddress::from_raw(leaf)).unwrap(),
        executable | PTE_AF
    );
}

#[cfg(not(kakuji_probe))]
#[test]
fn access_flag_update_invalidates_code_aliasing_the_table() {
    let mut c = mapped_cpu();
    c.sys.tcr |= TCR_HA;
    set_leaf(&mut c, 1 << 6);
    c.executing_frame = RAM + 0x3000;
    assert_eq!(c.inspect::<1>(0, Access::Read), Some([0]));
    assert_eq!(c.executing_frame, RAM + 0x3000);
    assert_eq!(c.load_scalar(0, 1).unwrap(), 0);
    assert_eq!(c.executing_frame, batch::INVALID);
}

#[test]
fn access_flag_update_targets_the_block_descriptor_only() {
    let mut c = mapped_cpu();
    c.sys.tcr |= TCR_HA;
    let descriptor = (RAM + 0x20_0000) | (1 << 6) | 1;
    c.bytes.window_mut(0).unwrap()[0x2000..0x2008].copy_from_slice(&descriptor.to_le_bytes());
    assert_eq!(
        c.page(GuestVirtualAddress::from_raw(0x12_3456), Access::Read)
            .unwrap()
            .as_raw(),
        RAM + 0x32_3456
    );
    assert_eq!(
        c.table_word(GuestPhysicalAddress::from_raw(RAM + 0x2000))
            .unwrap(),
        descriptor | PTE_AF
    );
    assert_eq!(
        c.table_word(GuestPhysicalAddress::from_raw(RAM + 0x1000))
            .unwrap(),
        RAM + 0x2003
    );
    assert_eq!(
        c.table_word(GuestPhysicalAddress::from_raw(RAM + 0x3000))
            .unwrap(),
        0
    );
}

#[test]
fn changing_translation_tables_never_reuses_a_previous_mapping() {
    let mut c = cpu();
    for base in [RAM, RAM + 0x10000] {
        for level in 0..3 {
            c.store(
                base + level * 4096,
                &(base + (level + 1) * 4096 + 3).to_le_bytes(),
            )
            .unwrap();
        }
        let leaf = (base + 0x4000) | (1 << 10) | 3;
        c.store(base + 0x3000, &leaf.to_le_bytes()).unwrap();
    }
    c.sys.tcr = 16;
    c.sys.sctlr = 1;
    for base in [RAM, RAM + 0x10000, RAM] {
        c.regs.x[0] = base;
        c.privileged(0xd5182000, 0).unwrap(); // MSR TTBR0_EL1, X0
        assert_eq!(
            c.page(GuestVirtualAddress::from_raw(0x123), Access::Read)
                .unwrap()
                .as_raw(),
            base + 0x4123
        );
        c.sys.user = true;
        assert!(matches!(
            c.page(GuestVirtualAddress::from_raw(0x123), Access::Read),
            Err(Stop::Fault(0x123, Access::Read, 15))
        ));
        c.sys.user = false;
    }
}

#[test]
fn interrupts_resume_the_interrupted_instruction() {
    let mut c = cpu();
    c.sys.vbar = RAM;
    c.sys.daif = 0;
    install(&mut c, RAM + 0x280, 0xd69f03e0);
    install(&mut c, ENTRY, 0xd503201f);
    c.gic.access(0x08000000, 4, Some(1), 0).unwrap();
    c.gic.access(0x08010000, 4, Some(1), 0).unwrap();
    c.gic.access(0x08000f00, 4, Some(0x02000005), 0).unwrap();
    c.execute::<true>().unwrap();
    assert_eq!(c.regs.pc, ENTRY);
    assert_eq!(c.sys.elr, ENTRY);
}

#[cfg(not(kakuji_probe))]
#[test]
fn host_counter_and_idle_deadlines_use_the_advertised_frequency() {
    use std::time::Duration;

    assert_eq!(idle_timeout(0), Duration::ZERO);
    assert_eq!(idle_timeout(1), Duration::from_nanos(7));
    assert_eq!(idle_timeout(u64::MAX), Duration::from_millis(250));
    assert_eq!(elapsed_counter(Duration::from_nanos(99)), 0);
    assert_eq!(elapsed_counter(Duration::from_nanos(100)), 1);
    assert_eq!(elapsed_counter(Duration::new(12, 900)), CLOCK * 12 + 9);
}

#[cfg(not(kakuji_probe))]
fn test_console() -> super::super::console::Console {
    #[cfg(unix)]
    return super::super::console::Console::new(
        std::fs::File::open("/dev/null").unwrap(),
        false,
        [false; 2],
        false,
        [None, None, None],
    );
    #[cfg(windows)]
    super::super::console::Console::empty()
}

#[cfg(not(kakuji_probe))]
#[test]
fn waiting_for_io_retires_wfi_without_skipping_the_timer() {
    let mut c = cpu();
    c.console = Some(test_console());
    c.gic.timers[0].ctrl = 1;
    c.gic.timers[0].compare = 5000;
    c.gic.timers[1].ctrl = 1;
    c.gic.timers[1].compare = 2000;
    install(&mut c, ENTRY, WFI);
    c.execute::<false>().unwrap();
    assert_eq!(c.regs.pc, ENTRY + 4);
    assert_eq!(c.ticks, 1);
    assert_eq!(c.wake_at.take(), Some(2000 * 16));

    c.gic.timers[1].ctrl = 3;
    install(&mut c, ENTRY + 4, WFI);
    c.execute::<false>().unwrap();
    assert_eq!(c.wake_at.take(), Some(5000 * 16));
}

#[cfg(kernel_translation)]
#[test]
fn changed_instructions_never_use_the_original_site() {
    let mut c = cpu();
    let pc = ENTRY + 4;
    c.regs.pc = pc;
    for (word, expected) in [(0xd2800020, 1), (0xd2800040, 2), (0xd2800020, 1)] {
        install(&mut c, pc, word);
        c.regs.pc = pc;
        c.execute::<true>().unwrap();
        assert_eq!(c.regs.x[0], expected);
    }
    assert_eq!(c.counts, [0, 0, 0, 3]);
}

#[test]
#[cfg(all(target_os = "linux", kakuji_probe))]
#[ignore = "requires the generated initramfs and an otherwise idle test process"]
fn retained_guest_memory() {
    fn sample(count: usize) {
        let status = std::fs::read_to_string("/proc/self/smaps_rollup").unwrap();
        let kb = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .parse::<usize>()
                .unwrap()
        };
        eprintln!(
            "resident guests={count} rss_kb={} anon_kb={}",
            kb("Rss:"),
            kb("Anonymous:")
        );
    }
    let image = std::fs::read("linux.bin").unwrap();
    let dtb = std::fs::read("board.dtb").unwrap();
    let initrd = std::fs::read("initrd").unwrap();
    let mut guests = Vec::new();
    sample(0);
    for n in 1..=4 {
        let mut vm = Interpreter::new(&image, &dtb, &initrd);
        assert!(matches!(vm.run(50_000_000), Stop::PowerOff));
        guests.push(vm);
        sample(n);
    }
    while let Some(vm) = guests.pop() {
        drop(vm);
        sample(guests.len());
    }
}

#[cfg(not(kakuji_probe))]
#[test]
fn initrd_fits_both_boot_layouts() {
    use super::super::{MachineError, boot};
    let board = |memory, initrd| boot::board(boot::Board::El1, memory, initrd, false);

    // Look up each property before patching. RAM size can equal the initrd address.
    let template = crate::artifacts::bytes!("board.dtb");
    let field = |marker: &[u8]| {
        let pos = template
            .windows(marker.len())
            .position(|b| b == marker)
            .unwrap();
        pos..pos + marker.len()
    };
    for (memory, offset) in [
        (64 << 20, 32),
        (127 << 20, 32),
        (128 << 20, 96),
        (0x4600_0000, 96),
    ] {
        let start = RAM + (offset << 20);
        let dtb = board(memory, 4096).unwrap();
        assert_eq!(
            &dtb[field(&0x08ab_cdefu64.to_be_bytes())],
            &memory.to_be_bytes()
        );
        assert_eq!(
            &dtb[field(&0x4600_0000u64.to_be_bytes())],
            &start.to_be_bytes()
        );
        assert_eq!(
            &dtb[field(&0x46ab_cdefu64.to_be_bytes())],
            &(start + 4096).to_be_bytes()
        );
    }
    assert!(board(64 << 20, 32 << 20).is_ok());
    assert!(matches!(
        board(64 << 20, (32 << 20) + 1),
        Err(MachineError::Boot("boot images do not fit in guest RAM"))
    ));
}

#[cfg(not(kakuji_probe))]
#[test]
fn minimal_devices_toggles_only_the_requested_boot_parameters_on_each_board() {
    use super::super::boot::{Board, board};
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
        for (minimal, expected) in [
            (false, b"vt.dynamic_devices=0 mac80211_hwsim.radios=2"),
            (true, b"vt.dynamic_devices=1 mac80211_hwsim.radios=0"),
        ] {
            let dtb = board(kind, 128 << 20, 4096, minimal).unwrap();
            assert!(dtb.windows(expected.len()).any(|p| p == expected));
        }
    }
}

#[cfg(all(host_kvm, not(kakuji_probe)))]
#[test]
fn host_kvm_reduces_boot_logging_before_registering_the_early_console() {
    use super::super::boot;
    let has = |board: &[u8], option: &[u8]| board.windows(option.len()).any(|s| s == option);
    for v3 in [false, true] {
        let board = boot::board(boot::Board::Kvm { v3 }, 128 << 20, 4096, false).unwrap();
        assert!(has(&board, b"loglevel=4 earlycon=pl011,"));
        assert!(!has(&board, b"loglevel=7"));
    }
    for kind in [boot::Board::El1, boot::Board::El2] {
        assert!(has(
            &boot::board(kind, 128 << 20, 4096, false).unwrap(),
            b"loglevel=7"
        ));
    }
}

#[cfg(not(kakuji_probe))]
#[test]
fn linux_batches_match_single_steps_until_first_user_instruction() {
    let disks = crate::host::volume::Disks {
        upper: crate::host::volume::UpperFs::Disk(crate::host::disk::DiskFs::Ext4),
        tmpfs_size: None,
        raw: None,
        mode: crate::host::volume::DiskMode::Temporary,
    };
    let initrd = super::super::boot::initramfs(&[], &disks, Default::default()).unwrap();
    let dtb = super::super::boot::board(
        super::super::boot::Board::El1,
        128 << 20,
        initrd.len(),
        false,
    )
    .unwrap();
    // Compare the production image mapping with an eager copy, including
    // the code Linux patches before entering user mode.
    let image = super::super::LINUX_IMAGE;
    let mut slow = Interpreter::new(image, &dtb, &initrd);
    let mut fast = Interpreter::with_ram(image, &dtb, &initrd, 128 << 20).unwrap();
    for cpu in [&mut slow, &mut fast] {
        cpu.attach(super::super::block::Block::from_image(
            crate::image::disk::test_disk(),
        ));
        cpu.console = Some(test_console());
    }
    let mut code = batch::Code::new();
    // Vary the first few dispatch boundaries and then check regularly until
    // Linux enters /init. The final batch must stop at the change of EL.
    for n in [1, 511, 512, 513, 32768]
        .into_iter()
        .chain([1_000_000; 100])
    {
        let mut remaining = n;
        while remaining != 0 && !fast.sys.user {
            let count = fast.advance(&mut code, remaining).unwrap();
            assert!((1..=remaining).contains(&count));
            remaining -= count;
        }
        for _ in 0..n - remaining {
            assert!(!slow.sys.user);
            slow.execute::<false>().unwrap();
        }
        assert_eq!(fast.ticks, slow.ticks);
        assert_eq!(fast.regs, slow.regs);
        assert_eq!(fast.sys, slow.sys);
        assert_eq!(fast.reservation, slow.reservation);
        assert_eq!(fast.boot_log, slow.boot_log);
        assert_eq!(fast.gic, slow.gic);
        if fast.sys.user {
            break;
        }
    }
    assert!(fast.sys.user, "Linux did not enter user mode");
    #[cfg(not(no_page_cache))]
    assert!(code.loop_steps > 0, "boot never exercised translated loops");
    assert_eq!(fast.bytes.len(), slow.bytes.len());
    for offset in (0..fast.bytes.len()).step_by(super::super::ram::REGION) {
        assert!(fast.bytes.window(offset) == slow.bytes.window(offset));
    }
}

#[cfg(not(kakuji_probe))]
#[test]
fn kernel_unmask_rechecks_pending_interrupt_before_the_next_word() {
    let mut c = cpu();
    c.sys.vbar = RAM;
    c.gic.access(0x08000000, 4, Some(1), 0).unwrap();
    c.gic.access(0x08010000, 4, Some(1), 0).unwrap();
    c.gic.access(0x08000f00, 4, Some(0x02000005), 0).unwrap();
    install(&mut c, RAM + 0x280, 0xd503201f);
    install(&mut c, ENTRY, 0xd50342ff); // msr daifclr, #2
    install(&mut c, ENTRY + 4, 0x91000400); // add x0, x0, #1
    let mut code = batch::Code::new();
    assert_eq!(c.advance(&mut code, 64).unwrap(), 1);
    assert_eq!(c.regs.pc, ENTRY + 4);
    assert_eq!(c.advance(&mut code, 64).unwrap(), 1);
    assert_eq!(
        (c.sys.elr, c.regs.pc, c.regs.x[0]),
        (ENTRY + 4, RAM + 0x284, RAM)
    );
}

#[cfg(not(kakuji_probe))]
#[test]
fn cached_kernel_instruction_can_be_patched_and_restored() {
    let image = super::super::LINUX_IMAGE;
    let nop = 0xd503_201fu32;
    let pc = image
        .chunks_exact(4)
        .enumerate()
        .find_map(|(i, bytes)| {
            let pc = ENTRY + (4 * i) as u64;
            (bytes == nop.to_le_bytes()
                && matches!(
                    translated::site(nop, GuestPhysicalAddress::from_raw(pc)),
                    translated::Site::Original(Op::Hint)
                ))
            .then_some(pc)
        })
        .expect("linked Linux NOP");
    let mut cpu = Interpreter::new(image, &[], &[]);
    let mut code = batch::Code::new();
    cpu.regs.x[0] = 0;
    for (word, expected) in [(nop, 0), (0x9100_0400, 1), (nop, 1)] {
        cpu.regs.pc = pc;
        if word != nop || expected != 0 {
            install(&mut cpu, pc, word);
        }
        assert_eq!(cpu.advance(&mut code, 1).unwrap(), 1);
        assert_eq!((cpu.regs.pc, cpu.regs.x[0]), (pc + 4, expected));
    }
}

#[cfg(not(kakuji_probe))]
#[test]
fn patched_kernel_words_share_a_batch_and_observe_code_stores() {
    let image = super::super::LINUX_IMAGE;
    let mut cpu = Interpreter::new(image, &[], &[]);
    let pc = image
        .chunks_exact(16)
        .enumerate()
        .find_map(|(i, bytes)| {
            let pc = ENTRY + (i * 16) as u64;
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .enumerate()
                .all(|(j, word)| {
                    matches!(
                        translated::site(
                            u32::from_le_bytes(*word),
                            GuestPhysicalAddress::from_raw(pc + 4 * j as u64)
                        ),
                        translated::Site::Original(_)
                    )
                })
                .then_some(pc)
        })
        .expect("four linked instructions");
    let mut code = batch::Code::new();
    install(&mut cpu, pc, 0xd503201f); // nop
    install(&mut cpu, pc + 4, 0x14000002); // b .+8
    install(&mut cpu, pc + 8, 0xd503207f); // wfi, not taken
    install(&mut cpu, pc + 12, 0x91000442); // add x2, x2, #1
    cpu.regs.pc = pc;
    assert_eq!(cpu.advance(&mut code, 3).unwrap(), 3);
    assert_eq!((cpu.regs.pc, cpu.regs.x[2]), (pc + 16, 1));

    // A store can replace the very next instruction after the line was bound.
    install(&mut cpu, pc, 0xb9000401); // str w1, [x0, #4]
    cpu.regs.pc = pc;
    cpu.regs.x[0] = pc;
    cpu.regs.x[1] = 0xd28000e2; // mov x2, #7
    assert_eq!(cpu.advance(&mut code, 3).unwrap(), 1);
    assert_eq!(cpu.regs.pc, pc + 4);
    assert_eq!(cpu.advance(&mut code, 1).unwrap(), 1);
    assert_eq!((cpu.regs.pc, cpu.regs.x[2]), (pc + 8, 7));
}

#[cfg(not(kakuji_probe))]
#[test]
fn a_bound_system_word_retires_at_the_end_of_the_batch() {
    let image = super::super::LINUX_IMAGE;
    let find = |word: u32| {
        image
            .chunks_exact(4)
            .enumerate()
            .find_map(|(i, bytes)| {
                let pc = ENTRY + (4 * i) as u64;
                (pc & batch::LINE_MASK != 0
                    && bytes == word.to_le_bytes()
                    && matches!(
                        translated::site(word, GuestPhysicalAddress::from_raw(pc)),
                        translated::Site::Original(Op::Illegal(_))
                    ))
                .then_some(pc)
            })
            .expect("linked Linux system instruction")
    };
    let mut cpu = Interpreter::new(image, &[], &[]);
    let mut code = batch::Code::new();
    let unmask = find(0xd50343ff); // msr daifclr, #3
    cpu.regs.pc = unmask - 4;
    cpu.sys.vbar = RAM;
    cpu.gic.access(0x08000000, 4, Some(1), 0).unwrap();
    cpu.gic.access(0x08010000, 4, Some(1), 0).unwrap();
    cpu.gic.access(0x08000f00, 4, Some(0x02000005), 0).unwrap();
    install(&mut cpu, RAM + 0x280, 0xd503201f);
    install(&mut cpu, unmask - 4, 0x91000442); // add x2, x2, #1
    assert_eq!(cpu.advance(&mut code, 64).unwrap(), 2);
    assert_eq!((cpu.regs.pc, cpu.regs.x[2]), (unmask + 4, 1));
    assert_eq!(cpu.advance(&mut code, 64).unwrap(), 1);
    assert_eq!((cpu.sys.elr, cpu.regs.pc), (unmask + 4, RAM + 0x284));

    let eret = find(0xd69f03e0);
    cpu.regs.pc = eret - 4;
    cpu.sys.spsr = 2; // unsupported target state
    install(&mut cpu, eret - 4, 0x91000442);
    assert!(matches!(
        cpu.advance(&mut code, 3),
        Err(Stop::Register(0xd69f03e0))
    ));
    assert_eq!((cpu.regs.pc, cpu.regs.x[2]), (eret, 2));
    cpu.sys.spsr = 0;
    cpu.sys.elr = 0x200;
    assert_eq!(cpu.advance(&mut code, 64).unwrap(), 1);
    assert!(cpu.sys.user);
    assert_eq!(cpu.regs.pc, 0x200);
}

#[cfg(all(unix, not(kakuji_probe)))]
#[test]
fn display_without_a_playback_channel_needs_no_sound_device_or_timer() -> std::io::Result<()> {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let (display, _viewer) = UnixStream::pair()?;
    let mut guest = cpu();
    guest.console = Some(super::super::console::Console::new(
        tempfile::tempfile()?,
        false,
        [false; 2],
        false,
        [Some(OwnedFd::from(display).into()), None, None],
    ));
    assert_eq!(
        guest
            .device(GuestPhysicalAddress::from_raw(0x0a00_1104), 4, None)
            .unwrap(),
        5
    );
    assert_eq!(
        guest
            .device(GuestPhysicalAddress::from_raw(0x0a00_5008), 4, None)
            .unwrap(),
        0
    );
    let idle = Duration::from_secs(1);
    assert_eq!(guest.playback_timeout(idle), idle);
    Ok(())
}

#[cfg(all(unix, not(kakuji_probe)))]
#[test]
fn unverified_boot_cannot_reach_virtio_devices() -> anyhow::Result<()> {
    use crate::image::Stream;
    use std::io::{Seek as _, Write as _};

    for address in [
        0x0a00_0000,
        0x0a00_1000,
        0x0a00_2000,
        0x0a00_3000,
        0x0a00_4000,
        0x0a00_5000,
        0x0a00_6000,
    ] {
        let mut channel = tempfile::tempfile()?;
        let config = br#"{"Cmd":["sh"]}"#;
        channel.write_all(&(config.len() as u32).to_le_bytes())?;
        channel.write_all(config)?;
        // A complete launch configuration followed by a missing root tree.
        channel.rewind()?;
        let mut guest = cpu();
        if address == 0x0a00_6000 {
            assert!(matches!(
                guest.device(GuestPhysicalAddress::from_raw(address), 4, None),
                Err(Stop::Device(_))
            ));
            let (worker, _peer) = std::os::unix::net::UnixStream::pair()?;
            let worker = std::os::fd::OwnedFd::from(worker);
            guest.links = crate::machine::net::devices(vec![crate::host::link::GuestNic {
                mac: [2; 6],
                mtu: 1500,
                channel: worker.into(),
            }])?;
            assert_eq!(
                guest
                    .device(GuestPhysicalAddress::from_raw(address + 8), 4, None)
                    .unwrap(),
                1
            );
            assert!(matches!(
                guest.device(GuestPhysicalAddress::from_raw(address + 4096), 4, None),
                Err(Stop::Device(_))
            ));
        }
        guest.pending = Some((Stream::start(channel, tempfile::tempfile()?, None)?.1, None));
        assert!(matches!(
            guest.device(GuestPhysicalAddress::from_raw(address), 4, None),
            Err(Stop::Loading(_))
        ));
        assert!(guest.disk.is_none());
    }
    Ok(())
}
