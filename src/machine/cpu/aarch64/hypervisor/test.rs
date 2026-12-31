use super::*;

const VECTORS: u64 = RAM + 0x6000;
const FRAME: u64 = RAM + 0x8000;
const READ: u64 = 1 << 6;
const WRITE: u64 = 1 << 7;

fn cpu() -> Interpreter {
    let mut cpu = Interpreter::new(&[], &[], &[]);
    cpu.enable_el2();
    cpu.regs.sp = 0x200;
    cpu.sys.sp_el1 = 0x100;
    let hyp = cpu.hyp.as_deref_mut().unwrap();
    hyp.sys.vbar = VECTORS;
    hyp.sys.spsr = 0x3c5;
    hyp.hcr = 1 | 1 << 4;
    hyp.vttbr = (7 << 48) | RAM;
    // 40-bit IPA with two concatenated 4 KiB first-level tables.
    hyp.vtcr = 24 | (1 << 6);
    cpu.store(RAM, &(RAM + 0x2003).to_le_bytes()).unwrap();
    cpu.store(RAM + 0x2000, &(RAM + 0x3003).to_le_bytes())
        .unwrap();
    cpu.store(RAM + 0x3000, &(FRAME | READ | PTE_AF | 3).to_le_bytes())
        .unwrap();
    cpu
}

fn enter(cpu: &mut Interpreter) {
    cpu.regs.pc = cpu.privileged(0xd69f_03e0, ENTRY).unwrap();
    assert!(cpu.stage2);
    assert!(!cpu.hyp.as_ref().unwrap().active);
}

#[test]
fn el2_is_optional_and_does_not_change_the_normal_board() {
    let mut cpu = Interpreter::new(&[], &[], &[]);
    cpu.privileged(0xd538_4240, ENTRY).unwrap();
    assert_eq!(cpu.regs.x[0], 4);
    assert!(matches!(
        cpu.privileged(0xd53c_1100, ENTRY),
        Err(Stop::Register(_))
    ));
    assert!(matches!(
        cpu.device(GuestPhysicalAddress::from_raw(0x0802_0004), 4, None),
        Err(Stop::Device(_))
    ));
    cpu.regs.x[0] = 0x8400_0008;
    assert!(matches!(
        cpu.privileged(0xd400_0002, ENTRY),
        Err(Stop::PowerOff)
    ));
}

#[test]
fn hvc_banks_the_stack_and_never_calls_outer_psci() {
    let mut cpu = cpu();
    cpu.privileged(0xd538_4240, ENTRY).unwrap();
    assert_eq!(cpu.regs.x[0], 8);
    cpu.store(FRAME, &0xd400_0002u32.to_le_bytes()).unwrap();
    cpu.regs.x[0] = 0x8400_0008;
    enter(&mut cpu);
    assert_eq!(cpu.regs.sp, 0x100);
    cpu.regs.sp = 0x120;
    cpu.execute::<false>().unwrap();
    assert_eq!((cpu.regs.pc, cpu.regs.sp), (VECTORS + 0x400, 0x200));
    let hyp = cpu.hyp.as_ref().unwrap();
    assert!(hyp.active);
    assert_eq!(hyp.sys.spsr, 0x3c5);
    assert_eq!(hyp.sys.elr, 4);
    assert_eq!(hyp.sys.esr, 0x5a00_0000);
    enter(&mut cpu);
    assert_eq!((cpu.regs.pc, cpu.regs.sp), (4, 0x120));
}

#[test]
fn nested_translation_never_reuses_outer_mappings_or_upgrades_permissions() {
    let mut cpu = cpu();
    assert_eq!(
        cpu.page(GuestVirtualAddress::from_raw(0), Access::Read)
            .unwrap()
            .as_raw(),
        0
    );
    cpu.store(RAM + 0x1000, &(RAM + 0x2003).to_le_bytes())
        .unwrap();
    cpu.store(
        RAM + 0x3008,
        &(FRAME | READ | WRITE | PTE_AF | PTE_UXN | 3).to_le_bytes(),
    )
    .unwrap();
    enter(&mut cpu);
    assert_eq!(
        cpu.page(GuestVirtualAddress::from_raw(0), Access::Read)
            .unwrap()
            .as_raw(),
        FRAME
    );
    assert_eq!(
        cpu.page(GuestVirtualAddress::from_raw(1 << 39), Access::Read)
            .unwrap()
            .as_raw(),
        FRAME
    );
    assert_eq!(
        cpu.page(GuestVirtualAddress::from_raw(0), Access::Execute)
            .unwrap()
            .as_raw(),
        FRAME
    );
    assert!(
        matches!(cpu.page(GuestVirtualAddress::from_raw(0), Access::Write), Err(Stop::Stage2(f)) if f.status == 15)
    );
    assert_eq!(
        cpu.page(GuestVirtualAddress::from_raw(4096), Access::Write)
            .unwrap()
            .as_raw(),
        FRAME
    );
    assert!(
        matches!(cpu.page(GuestVirtualAddress::from_raw(4096), Access::Execute), Err(Stop::Stage2(f)) if f.status == 15)
    );
    assert!(
        matches!(cpu.page(GuestVirtualAddress::from_raw(1 << 40), Access::Read), Err(Stop::Stage2(f)) if f.status == 0)
    );
    cpu.el2_entry(0, Some(0));
    assert_eq!(
        cpu.page(GuestVirtualAddress::from_raw(0), Access::Read)
            .unwrap()
            .as_raw(),
        0
    );
}

#[test]
fn at_s1e1r_returns_the_intermediate_page_but_loads_use_both_stages() {
    let mut cpu = cpu();
    // The inner tables at IPA 0x1000 and 0x2000 map VA 0x3080 to IPA 0x4080.
    // Stage 2 maps the two tables and the data page to distinct RAM frames.
    for (ipa, pa) in [
        (0x1000, FRAME + 0x1000),
        (0x2000, FRAME + 0x2000),
        (0x4000, FRAME),
    ] {
        cpu.store(
            RAM + 0x3000 + (ipa >> 12) * 8,
            &(pa | READ | PTE_AF | 3).to_le_bytes(),
        )
        .unwrap();
    }
    cpu.store(FRAME + 0x1000, &0x2003u64.to_le_bytes()).unwrap();
    cpu.store(FRAME + 0x2018, &(0x4000 | PTE_AF | 3).to_le_bytes())
        .unwrap();
    cpu.store(FRAME + 0x80, &[0x42]).unwrap();
    cpu.sys.sctlr = 1;
    cpu.sys.tcr = 34;
    cpu.sys.ttbr[0] = 0x1000;

    cpu.at_s1e1r(0x3080);
    assert_eq!(cpu.hyp.as_ref().unwrap().par, 0x4000);
    enter(&mut cpu);
    assert_eq!(cpu.load_bytes::<1>(0x3080).unwrap(), [0x42]);
}

#[test]
fn stage_one_table_reads_also_require_stage_two_access() {
    let mut cpu = cpu();
    cpu.sys.sctlr = 1;
    cpu.sys.tcr = 16;
    cpu.sys.ttbr[0] = 0x1000;
    enter(&mut cpu);
    let Err(Stop::Stage2(fault)) = cpu.page(GuestVirtualAddress::from_raw(0x3080), Access::Read)
    else {
        panic!("unmapped inner table")
    };
    assert_eq!(
        (fault.ipa.as_raw(), fault.address.as_raw(), fault.table),
        (0x1000, 0x3080, true)
    );
    cpu.take_stage2_fault(&fault);
    let hyp = cpu.hyp.as_ref().unwrap();
    assert_eq!(hyp.sys.esr, 0x9200_0087);
    assert_eq!((hyp.sys.far, hyp.hpfar), (0x3080, 0x10));
}

#[test]
fn mmio_reports_ipa_pc_register_width_and_direction_to_linux() {
    let mut cpu = cpu();
    cpu.store(FRAME, &0xb900_0024u32.to_le_bytes()).unwrap(); // STR W4, [X1]
    cpu.regs.x[1] = 0x1000_1024;
    enter(&mut cpu);
    cpu.execute::<false>().unwrap();
    let hyp = cpu.hyp.as_ref().unwrap();
    assert!(hyp.active);
    assert_eq!(hyp.sys.elr, 0);
    assert_eq!(hyp.sys.far, 0x1000_1024);
    assert_eq!(hyp.hpfar, 0x10_0010);
    assert_eq!(hyp.sys.esr, 0x9384_0046);
}

#[test]
fn el1_access_to_the_outer_control_register_is_undefined_inside_the_vm() {
    let mut cpu = cpu();
    cpu.store(FRAME, &0xd53c_1100u32.to_le_bytes()).unwrap(); // MRS X0, HCR_EL2
    cpu.sys.vbar = 0x10000;
    enter(&mut cpu);
    cpu.execute::<false>().unwrap();
    assert!(cpu.stage2);
    assert_eq!(
        (cpu.regs.pc, cpu.sys.elr, cpu.sys.esr),
        (0x10200, 0, 1 << 25)
    );
}

#[test]
fn stage_two_software_faults_and_block_offsets_are_preserved() {
    let mut cpu = cpu();
    cpu.store(
        RAM + 0x2008,
        &(RAM | READ | WRITE | PTE_AF | 1).to_le_bytes(),
    )
    .unwrap();
    cpu.store(RAM + 0x3000, &(FRAME | READ | 3).to_le_bytes())
        .unwrap();
    enter(&mut cpu);
    assert!(
        matches!(cpu.page(GuestVirtualAddress::from_raw(0), Access::Read), Err(Stop::Stage2(f)) if f.status == 11)
    );
    assert_eq!(
        cpu.page(GuestVirtualAddress::from_raw(0x345678), Access::Read)
            .unwrap()
            .as_raw(),
        RAM + 0x145678
    );
}

#[test]
fn fp_trap_gives_linux_the_chance_to_swap_simd_contexts() {
    let mut cpu = cpu();
    cpu.store(FRAME, &0x9e67_0000u32.to_le_bytes()).unwrap(); // FMOV D0, X0
    cpu.regs.x[0] = 42;
    cpu.sys.cpacr = 3 << 20;
    cpu.hyp.as_deref_mut().unwrap().cptr = 1 << 10;
    enter(&mut cpu);
    cpu.execute::<false>().unwrap();
    assert_eq!(cpu.regs.simd[0][0], 0);
    let hyp = cpu.hyp.as_deref_mut().unwrap();
    assert!(hyp.active);
    assert_eq!((hyp.sys.elr, hyp.sys.esr), (0, 0x1e00_0000));
    hyp.cptr = 0;
    enter(&mut cpu);
    cpu.execute::<false>().unwrap();
    assert_eq!(cpu.regs.simd[0][0], 42);
}

#[test]
fn physical_irq_preempts_a_masked_vcpu_and_virtual_eoi_releases_the_timer() {
    let mut cpu = cpu();
    let gicd = 0x0800_0000;
    let gicc = 0x0801_0000;
    let gich = 0x0802_0000;
    let gicv = 0x0803_0000;
    cpu.device(GuestPhysicalAddress::from_raw(gicd), 4, Some(1))
        .unwrap();
    cpu.device(
        GuestPhysicalAddress::from_raw(gicd + 0x100),
        4,
        Some(1 << 27),
    )
    .unwrap();
    cpu.device(GuestPhysicalAddress::from_raw(gicc), 4, Some(1))
        .unwrap();
    cpu.device(GuestPhysicalAddress::from_raw(gicc + 4), 4, Some(0xff))
        .unwrap();
    cpu.gic.timers[1].ctrl = 1;
    cpu.gic.timers[1].compare = 40;
    cpu.gic.timers[1].offset = 50;
    assert_eq!(cpu.gic.pending(89), None);
    assert_eq!(cpu.gic.pending(90), Some(27));
    cpu.ticks = 90 * 16;
    enter(&mut cpu);
    cpu.nested_irq();
    assert_eq!(cpu.regs.pc, VECTORS + 0x480);
    assert_eq!(cpu.hyp.as_ref().unwrap().sys.spsr, 0x3c5);

    // Linux marks the physical timer active, forwards it as virtual PPI 27.
    cpu.device(
        GuestPhysicalAddress::from_raw(gicd + 0x300),
        4,
        Some(1 << 27),
    )
    .unwrap();
    assert_eq!(cpu.gic.pending(90), None);
    cpu.device(GuestPhysicalAddress::from_raw(gich), 4, Some(1))
        .unwrap();
    cpu.device(GuestPhysicalAddress::from_raw(gicv), 4, Some(1))
        .unwrap();
    cpu.device(GuestPhysicalAddress::from_raw(gicv + 4), 4, Some(0xff))
        .unwrap();
    cpu.device(
        GuestPhysicalAddress::from_raw(gich + 0x100),
        4,
        Some(1 << 31 | 1 << 28 | 27 << 10 | 27),
    )
    .unwrap();
    cpu.hyp.as_deref_mut().unwrap().sys.spsr = 5;
    cpu.sys.vbar = 0x10000;
    enter(&mut cpu);
    cpu.nested_irq();
    assert!(cpu.stage2);
    assert_eq!(cpu.regs.pc, 0x10280);
    assert_eq!(
        cpu.device(GuestPhysicalAddress::from_raw(gicv + 0xc), 4, None)
            .unwrap(),
        27
    );
    assert_eq!(
        cpu.device(GuestPhysicalAddress::from_raw(gicv + 0xc), 4, None)
            .unwrap(),
        1023
    );
    cpu.device(GuestPhysicalAddress::from_raw(gicv + 0x10), 4, Some(27))
        .unwrap();
    assert_eq!(cpu.gic.pending(90), Some(27));
    assert_eq!(
        cpu.device(GuestPhysicalAddress::from_raw(gich + 0x30), 4, None)
            .unwrap()
            & 1,
        1
    );
}

#[test]
fn wfi_and_smc_traps_preserve_the_faulting_pc() {
    for (word, bit, syndrome) in [(WFI, 13, 0x0600_0000), (0xd400_0003, 19, 0x5e00_0000)] {
        let mut cpu = cpu();
        cpu.store(FRAME, &word.to_le_bytes()).unwrap();
        cpu.hyp.as_deref_mut().unwrap().hcr |= 1 << bit;
        cpu.regs.x[0] = 0x8400_0008;
        enter(&mut cpu);
        cpu.execute::<false>().unwrap();
        let hyp = cpu.hyp.as_ref().unwrap();
        assert!(hyp.active);
        assert_eq!((hyp.sys.elr, hyp.sys.esr), (0, syndrome));
    }
}

#[test]
fn invalid_virtual_device_access_aborts_only_the_inner_instruction() {
    for (insn, syndrome) in [(0xf940_0020u32, 0x9600_0010), (0xf900_0020, 0x9600_0050)] {
        let mut cpu = cpu();
        cpu.store(FRAME, &insn.to_le_bytes()).unwrap(); // LDR or STR X0, [X1]
        cpu.store(
            RAM + 0x3008,
            &(0x0803_0000 | READ | WRITE | PTE_AF | 3).to_le_bytes(),
        )
        .unwrap();
        cpu.sys.vbar = 0x10000;
        cpu.regs.x[1] = 0x1000;
        enter(&mut cpu);
        assert_eq!(cpu.load_scalar(0x1400, 4).unwrap(), 0);
        cpu.execute::<false>().unwrap();
        assert!(cpu.stage2);
        assert_eq!(cpu.regs.pc, 0x10200);
        assert_eq!((cpu.sys.esr, cpu.sys.far), (syndrome, 0x1000));
    }
}
