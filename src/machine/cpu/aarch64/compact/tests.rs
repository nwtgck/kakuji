use super::super::{Op, RAM, USER_END, batch::Code, decode};
use super::{Instructions, Interpreter, Registers, lower};

const CODE: u64 = 0x1_0008;
const DATA: u64 = 0x2_0000;
const PAGE: usize = 4096;
const FRAME: u64 = RAM + 0x4000;

fn mapped(base: u64, read_only: bool) -> Interpreter {
    let mut c = Interpreter::new(&[], &[], &[]);
    for (level, shift) in [39, 30, 21, 12].into_iter().enumerate() {
        let address = RAM + level as u64 * 4096 + ((base >> shift) & 511) * 8;
        let descriptor = if level == 3 {
            FRAME | (1 << 10) | (u64::from(read_only) << 7) | (1 << 6) | 3
        } else {
            RAM + (level as u64 + 1) * 4096 + 3
        };
        c.store(address, &descriptor.to_le_bytes()).unwrap();
    }
    c.sys.ttbr[0] = RAM;
    c.sys.tcr = 16;
    c.sys.sctlr = 1;
    c.sys.user = true;
    c.regs = Registers::new(base, 0);
    c.executing_frame = FRAME;
    c
}

fn run(cpu: &mut Interpreter, cache: &mut Code, mut n: u64) {
    while n > 0 {
        let steps = cpu.advance(cache, n).unwrap();
        assert!((1..=n).contains(&steps));
        n -= steps;
    }
}

fn check(word: u32, regs: Registers, cpus: &mut [Interpreter; 2]) -> anyhow::Result<()> {
    let [reference, fast] = cpus;
    reference.regs = regs.clone();
    fast.regs = regs;
    let op = decode(word);
    assert!(
        lower(op, CODE).is_some(),
        "no compact form for {word:#010x}"
    );
    let mut line = Instructions::empty();
    line.insert(CODE, op);
    let mut pc = CODE;
    let mut retired = 42;
    let mut remaining = 1;
    let expected = reference.step(&op, CODE);
    let result = fast
        .run_compact(&line, &mut pc, &mut retired, &mut remaining)
        .map(|()| pc);
    assert_eq!(
        format!("{result:?}"),
        format!("{expected:?}"),
        "word {word:#010x}"
    );
    assert_eq!(fast.regs, reference.regs, "word {word:#010x}");
    if expected.is_ok() {
        assert_eq!((retired, remaining), (43, 0));
    } else {
        assert_eq!((pc, retired, remaining), (CODE, 42, 1));
    }
    if matches!(op, Op::Transfer(_) | Op::VectorTransfer(_)) {
        assert_eq!(
            fast.load_bytes::<PAGE>(DATA).unwrap(),
            reference.load_bytes::<PAGE>(DATA).unwrap(),
            "word {word:#010x}"
        );
    }
    Ok(())
}

#[test]
fn decoded_registers_preserve_each_index_and_exclude_the_zero_or_stack_slot() {
    for n in 0..=u8::MAX {
        assert_eq!(super::gpr(n).map(|reg| reg as u8), (n < 31).then_some(n));
    }
}

#[test]
fn widening_multiply_uses_word_sources_and_a_doubleword_accumulator() -> anyhow::Result<()> {
    let mut cpus = [mapped(DATA, false), mapped(DATA, false)];
    for base in [0x9b20_0000, 0x9ba0_0000] {
        // SMADDL, UMADDL
        for add in [0, 1, 2, 31] {
            // XZR selects SMULL or UMULL.
            for dst in [0, 1, 2, 30] {
                let word = base | (1 << 16) | (add << 10) | dst;
                for rhs in [0, 1, 0x8000_0000, u64::MAX] {
                    let mut regs = Registers::new(CODE, 0);
                    regs.x[0] = 0x1234_5678_8000_0001;
                    regs.x[1] = rhs;
                    regs.x[2] = u64::MAX;
                    check(word, regs, &mut cpus)?;
                }
            }
        }
    }
    Ok(())
}

#[test]
fn shifted_add_and_subtract_match_the_interpreter() -> anyhow::Result<()> {
    let mut cpus = [mapped(DATA, false), mapped(DATA, false)];
    for (sf, bits) in [(0, 32), (1, 64)] {
        for sub in 0..=1 {
            for shift in 1..bits {
                for dst in [0, 1, 2] {
                    let word = 0x0b41_0000 | (sf << 31) | (sub << 30) | (shift << 10) | dst;
                    let mut regs = Registers::new(CODE, 0);
                    regs.x[0] = 0xffff_ffff_ffff_fff0;
                    regs.x[1] = 0x89ab_cdef_9123_4567;
                    check(word, regs, &mut cpus)?;
                }
            }
        }
    }
    Ok(())
}

#[test]
fn sha_registers_match_the_interpreter() -> anyhow::Result<()> {
    let mut cpus = [mapped(DATA, false), mapped(DATA, false)];
    for instruction in [
        0x5e02_0020,
        0x5e02_1020,
        0x5e02_2020,
        0x5e28_0820,
        0x5e02_3020,
        0x5e28_1820,
        0x5e02_4020,
        0x5e02_5020,
        0x5e28_2820,
        0x5e02_6020,
        0xce62_8020,
        0xce62_8420,
        0xcec0_8020,
        0xce62_8820,
    ] {
        for dst in [0, 1, 2, 31] {
            let mut regs = Registers::new(CODE, 0);
            for (i, pair) in regs.simd.iter_mut().enumerate() {
                *pair = [(i as u64).wrapping_mul(0xa910_29db_fc22_5b67), !i as u64];
            }
            check(instruction | dst, regs, &mut cpus)?;
        }
    }
    Ok(())
}

#[test]
fn bitfields_match_the_full_interpreter() -> anyhow::Result<()> {
    let mut cpus = [mapped(DATA, false), mapped(DATA, false)];
    for sf in [0, 1] {
        let bits = 32 << sf;
        for unsigned in [0, 1] {
            for end in 0..bits {
                for rotate in 0..bits {
                    // SBFM or UBFM, including the wrapping aliases for left shifts.
                    let word = 0x1300_0001
                        | (sf << 31)
                        | (sf << 22)
                        | (unsigned << 30)
                        | (rotate << 16)
                        | (end << 10);
                    for value in [
                        1 << end,
                        1 << rotate,
                        0xffff_ffff_0000_0000,
                        0x87ab_32c1_0f33_cc51,
                    ] {
                        let mut regs = Registers::new(CODE, 0);
                        regs.x[0] = value;
                        check(word, regs, &mut cpus)?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn compact_steps_match_the_full_interpreter_at_operand_boundaries() -> anyhow::Result<()> {
    let mut cpus = [mapped(DATA, false), mapped(DATA, false)];
    for cpu in &mut cpus {
        cpu.store(
            DATA,
            &std::array::from_fn::<_, PAGE, _>(|index| index as u8),
        )
        .unwrap();
    }
    // Use a fixed stream of encodings to cover different registers, aliases
    // and immediates without a dependency on an assembler or a guest image.
    let mut state = 0x9762_4b9d_41c2_be6a_u64;
    let mut random = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..65_536 {
        let word = random() as u32;
        if lower(decode(word), CODE).is_none() {
            continue;
        }
        let mut regs = Registers::new(CODE, DATA + PAGE as u64 - 8);
        for slot in &mut regs.x {
            let bits = random();
            *slot = match bits & 7 {
                0 => u64::MAX,
                1 => 1 << 63,
                2 => 0,
                3 => 1 << 31,
                4 => bits,
                5 => DATA + PAGE as u64 - 1 - (bits >> 60),
                _ => DATA + ((bits >> 5) & (PAGE as u64 - 1)),
            };
        }
        regs.nzcv = random() as u32 & 0xf000_0000;
        check(word, regs, &mut cpus)?;
    }
    Ok(())
}

#[test]
fn packed_line_state_preserves_faults_targets_and_budgets() {
    const FREQUENCY: u32 = 0xd53b_e001; // mrs x1, cntfrq_el0
    const ADD: u32 = 0x9100_0400; // add x0, x0, #1
    let mut fast = mapped(DATA, false);
    let mut reference = mapped(DATA, false);
    let mut cases = 0;
    for start in [0, 0x10000, 0x1_0000_0000, USER_END - 256] {
        for slot in [0, 1, 21, 60, 61, 62, 63] {
            for last in [
                0x15ff_ffff, // largest positive branch
                0x1600_0000, // largest negative branch
                0xd61f_0060, // br x3
                0x97ff_fffe, // bl #-8
                0x1000_0009, // adr x9, .
                0xd400_0001, // svc #0
                0xf940_006a, // ldr x10, [x3]
                0xb5ff_ffc0, // cbnz x0, #-8
            ] {
                let words = [ADD, FREQUENCY, last];
                let entry = start + slot * 4;
                let mut line = Instructions::empty();
                for (i, word) in words.iter().take((64 - slot) as usize).enumerate() {
                    line.insert(entry + 4 * i as u64, decode(*word));
                }
                for target in [
                    entry,
                    entry + 1,
                    entry + 8,
                    0,
                    USER_END - 4,
                    USER_END,
                    u64::MAX,
                ] {
                    for budget in [1, 2, 3, 4, 5, 24] {
                        for time in [0, 15] {
                            fast.ticks = time;
                            let mut initial = Registers::new(entry, DATA);
                            initial.x[3] = target;
                            reference.regs = initial.clone();
                            fast.regs = initial;
                            let mut expected_pc = entry;
                            let mut expected_count = 12345;
                            let mut expected_budget = budget;
                            let mut expected = Ok(());
                            while expected_budget != 0 && expected_pc & (!255 | 3) == start {
                                let Some(word) =
                                    words.get((expected_pc.wrapping_sub(entry) >> 2) as usize)
                                else {
                                    break;
                                };
                                match reference.step(&decode(*word), expected_pc) {
                                    Err(stop) => {
                                        expected = Err(stop);
                                        break;
                                    }
                                    Ok(pc) => {
                                        expected_pc = pc;
                                        expected_count += 1;
                                        expected_budget -= 1;
                                    }
                                }
                            }
                            let mut pc = entry;
                            let mut retired = 12345;
                            let mut remaining = budget;
                            let actual =
                                fast.run_compact(&line, &mut pc, &mut retired, &mut remaining);
                            assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
                            assert_eq!(
                                (pc, retired, remaining),
                                (expected_pc, expected_count, expected_budget)
                            );
                            assert_eq!(fast.regs, reference.regs);
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 18816);
}

#[test]
fn packed_state_survives_repeated_budget_rollover() {
    for base in [0, 0x1_0000_0000, USER_END - PAGE as u64] {
        for at in [0usize, 252, PAGE - 12] {
            for read_only in [true, false] {
                let mut cpu = mapped(base, read_only);
                let mut cache = Code::new();
                let entry = base + at as u64;
                cpu.regs.pc = entry;
                for (dst, inst) in cpu.bytes.window_mut(0).unwrap()[0x4000 + at..]
                    .chunks_exact_mut(4)
                    .zip([0x91000400u32, 0x91000421, 0x17fffffe])
                {
                    dst.copy_from_slice(&inst.to_le_bytes());
                }
                let mut total = 0;
                for n in [32767, 32768, 32769, 1, 250000] {
                    total += n;
                    run(&mut cpu, &mut cache, n);
                    assert_eq!(cpu.ticks, total);
                    assert_eq!(cpu.regs.pc, entry + 4 * (total % 3));
                    assert_eq!(cpu.regs.x[0], total.div_ceil(3));
                    assert_eq!(cpu.regs.x[1], (total + 1) / 3);
                }
            }
        }
    }
}

#[test]
fn executable_code_can_change_through_a_writable_alias_and_dma() {
    let mut cpu = mapped(0, true);
    let mut cache = Code::new();
    cpu.bytes.window_mut(0).unwrap()[0x3008..0x3010]
        .copy_from_slice(&(FRAME | 0x443).to_le_bytes());
    cpu.regs.x[1] = 0x9100_1c00; // add x0, x0, #7
    cpu.regs.x[2] = 4096 + 4;
    cpu.bytes.window_mut(0).unwrap()[0x4000..0x4004].copy_from_slice(&0xb900_0041u32.to_le_bytes()); // str w1, [x2]
    cpu.bytes.window_mut(0).unwrap()[0x4004..0x4008].copy_from_slice(&0x9100_0400u32.to_le_bytes()); // add x0, x0, #1
    run(&mut cpu, &mut cache, 2);
    assert_eq!((cpu.regs.x[0], cpu.regs.pc), (7, 8));
    cpu.bytes.window_mut(0).unwrap()[0x4004..0x4008].copy_from_slice(&0x9100_0400u32.to_le_bytes());
    cpu.regs.pc = 4;
    run(&mut cpu, &mut cache, 1);
    assert_eq!(cpu.regs.x[0], 8);
    cpu.bytes.window_mut(0).unwrap()[0x3000..0x3008]
        .copy_from_slice(&(FRAME | 0x443 | (1 << 54)).to_le_bytes());
    cpu.cache.clear_pages();
    cpu.regs.pc = 4;
    assert!(matches!(
        cpu.advance(&mut cache, 1),
        Err(super::Stop::Fault(4, super::super::Access::Execute, 15))
    ));
    assert_eq!((cpu.regs.x[0], cpu.ticks), (8, 3));
}

#[test]
fn decoded_instructions_follow_remaps_and_reclaimed_physical_memory() {
    use super::super::super::ram::REGION;
    let mut cpu = mapped(0, true);
    let mut cache = Code::new();
    // Both frames have the same version. Only the physical address changes.
    for i in 1..=2 {
        let offset = i * REGION;
        let word = 0x9100_0000u32 | ((i as u32) << 10); // add x0, x0, #i
        cpu.bytes.write(offset, &word.to_le_bytes()).unwrap();
        let pte = RAM + offset as u64 | 0x4c3;
        cpu.bytes.write(0x3000, &pte.to_le_bytes()).unwrap();
        cpu.cache.clear_pages();
        cpu.regs.pc = 0;
        run(&mut cpu, &mut cache, 1);
        assert_eq!(cpu.regs.x[0], if i == 1 { 1 } else { 3 });
    }
    // Reusing a mapping must never resurrect decoded instructions.
    cpu.bytes.release(2 * REGION..3 * REGION).unwrap();
    cpu.bytes
        .write(2 * REGION, &0x9100_1c00u32.to_le_bytes())
        .unwrap();
    cpu.regs.pc = 0;
    run(&mut cpu, &mut cache, 1);
    assert_eq!(cpu.regs.x[0], 10);
}

fn compare_branch_steps(
    slow: &mut Interpreter,
    fast: &mut Interpreter,
    code: &mut Code,
    steps: u64,
) {
    for _ in 0..steps {
        slow.execute::<false>().unwrap();
    }
    run(fast, code, steps);
    assert_eq!(fast.ticks, slow.ticks);
    assert_eq!(fast.regs, slow.regs);
    assert_eq!(fast.sys, slow.sys);
    let page = 0x4000..0x4000 + PAGE;
    assert_eq!(
        fast.bytes.window(0).unwrap()[page.clone()],
        slow.bytes.window(0).unwrap()[page]
    );
}

#[test]
fn cold_and_cached_branches_take_exceptions_at_the_target() {
    // Exercise branch targets at 256 bytes, around 1 KiB and on an unmapped page.
    for target in [256u64, 1020, 1024, PAGE as u64] {
        for (word, class) in [
            (0xd400_0021u32, 0x15), // svc #1
            (0xd420_0040, 0x3c),    // brk #2
            (0, 0),                 // undefined instruction
            (0xf940_006a, 0x24),    // ldr x10, [x3]
            (0xf900_006a, 0x24),    // str x10, [x3]
        ] {
            if target == PAGE as u64 && word != 0 {
                continue;
            }
            let mut slow = mapped(0, true);
            let mut fast = mapped(0, true);
            let mut code = Code::new();
            for cpu in [&mut slow, &mut fast] {
                cpu.sys.vbar = 0x8000;
                cpu.bytes
                    .write(0x4000, &0xd63f_03c0u32.to_le_bytes())
                    .unwrap(); // blr x30
                if target != PAGE as u64 {
                    cpu.bytes
                        .write(0x4000 + target as usize, &word.to_le_bytes())
                        .unwrap();
                }
            }
            // Repeat without changing the instruction bytes or discarding the decoded line.
            for _ in 0..2 {
                for cpu in [&mut slow, &mut fast] {
                    cpu.sys.user = true;
                    cpu.sys.daif = 0;
                    cpu.regs = Registers::new(0, 0x600);
                    cpu.regs.x[30] = target;
                    cpu.regs.x[3] = PAGE as u64;
                    cpu.regs.x[10] = 0x55;
                }
                compare_branch_steps(&mut slow, &mut fast, &mut code, 2);
                assert_eq!(fast.regs.x[30], 4);
                assert_eq!(fast.regs.x[10], 0x55);
                assert_eq!(fast.regs.pc, 0x8400);
                let expected = if target == PAGE as u64 { 0x20 } else { class };
                assert_eq!(fast.sys.esr >> 26, expected);
                assert_eq!(fast.sys.elr, target + if expected == 0x15 { 4 } else { 0 });
                if matches!(expected, 0x20 | 0x24) {
                    assert_eq!(fast.sys.far, PAGE as u64);
                    assert_eq!(fast.sys.esr & (1 << 6) != 0, word == 0xf900_006a);
                }
            }
        }
    }
}

#[test]
fn cached_branches_keep_sp_zero_and_vector_registers_distinct() {
    let mut slow = mapped(0, true);
    let mut fast = mapped(0, true);
    let mut code = Code::new();
    let value = 0xcafe_1234_5678_9000;
    for cpu in [&mut slow, &mut fast] {
        cpu.regs.simd[31] = [value, !value];
        cpu.bytes
            .write(0x4000, &0x1400_0040u32.to_le_bytes())
            .unwrap(); // b .+256
        for (dst, word) in cpu.bytes.window_mut(0).unwrap()[0x4100..]
            .chunks_exact_mut(4)
            .zip([
                0x9e66_03ffu32, // fmov xzr, d31 (valid, no compact form)
                0x9e66_03fe,    // fmov x30, d31
                0x9100_03df,    // mov sp, x30
                0x9100_03e0,    // mov x0, sp
                0x2a1e_03e1,    // mov w1, w30
                0xaa1f_03fe,    // mov x30, xzr
                0x17ff_ffba,    // b .-280
            ])
        {
            dst.copy_from_slice(&word.to_le_bytes());
        }
    }
    compare_branch_steps(&mut slow, &mut fast, &mut code, 8);
    assert_eq!((fast.regs.pc, fast.regs.sp, fast.regs.x[30]), (0, value, 0));
    assert_eq!((fast.regs.x[0], fast.regs.x[1]), (value, 0x5678_9000));
    for budget in [1, 2, 511, 512, 513] {
        compare_branch_steps(&mut slow, &mut fast, &mut code, budget);
    }
}

#[test]
fn cached_branch_to_cached_store_invalidates_the_next_instruction() {
    use super::super::super::ram::REGION;
    let mut cpu = mapped(0, true);
    let mut code = Code::new();
    cpu.bytes
        .write(0x3008, &(FRAME | 0x443).to_le_bytes())
        .unwrap();
    let scratch = (RAM + REGION as u64) | 0x443;
    cpu.bytes.write(0x3010, &scratch.to_le_bytes()).unwrap();
    for (offset, word) in [
        (0x4000, 0x1400_0040u32), // b .+256
        (0x4100, 0xb900_0041),    // str w1, [x2]
        (0x4104, 0x9100_0400),    // add x0, x0, #1
    ] {
        cpu.bytes.write(offset, &word.to_le_bytes()).unwrap();
    }
    // Warm the branch, store and add without touching the code region's version.
    cpu.regs.x[1] = 0x9100_1c00; // add x0, x0, #7
    cpu.regs.x[2] = 2 * PAGE as u64;
    run(&mut cpu, &mut code, 3);
    assert_eq!(cpu.regs.x[0], 1);
    assert_eq!(
        cpu.load_bytes::<4>(2 * PAGE as u64).unwrap(),
        0x9100_1c00u32.to_le_bytes()
    );
    cpu.regs.pc = 0;
    cpu.regs.x[2] = PAGE as u64 + 260;
    assert_eq!(cpu.advance(&mut code, 3).unwrap(), 2);
    assert_eq!((cpu.regs.pc, cpu.ticks, cpu.regs.x[0]), (260, 5, 1));
    run(&mut cpu, &mut code, 1);
    assert_eq!((cpu.regs.pc, cpu.ticks, cpu.regs.x[0]), (264, 6, 8));
}

#[test]
fn packed_state_preserves_full_width_branch_targets() {
    use super::super::{Access, Stop};
    for target in [CODE + 1, USER_END, 1u64 << 60, u64::MAX - 3, u64::MAX] {
        let mut cpu = mapped(CODE, true);
        let mut cache = Code::new();
        cpu.regs.x[3] = target;
        cpu.bytes.window_mut(0).unwrap()[0x4008..0x400c]
            .copy_from_slice(&0xd61f_0060u32.to_le_bytes());
        run(&mut cpu, &mut cache, 1);
        assert_eq!(cpu.regs.pc, target);
        let error = cpu.advance(&mut cache, 1).unwrap_err();
        assert_eq!((cpu.regs.pc, cpu.ticks), (target, 1));
        if target & 3 == 0 {
            assert!(matches!(error, Stop::Fault(addr,Access::Execute,_) if addr == target));
        } else {
            assert!(matches!(error, Stop::MisalignedPc(addr) if addr == target));
        }
    }
}

#[test]
fn faults_and_traps_match_single_steps_without_replaying_stores() {
    for last in [0xd400_0021u32, 0xd420_0040, 0, 0xf940_006a, 0xf900_006a] {
        let mut slow = mapped(0, false);
        let mut fast = mapped(0, false);
        for cpu in [&mut slow, &mut fast] {
            cpu.sys.vbar = 0x8000;
            cpu.regs.x[3] = 4096;
            cpu.ticks = 15;
            for (dst, word) in cpu.bytes.window_mut(0).unwrap()[0x4000..]
                .chunks_exact_mut(4)
                .zip([0x9100_0400u32, 0xd53b_e041, last])
            {
                dst.copy_from_slice(&word.to_le_bytes());
            }
        }
        for _ in 0..3 {
            slow.execute::<false>().unwrap();
        }
        run(&mut fast, &mut Code::new(), 3);
        assert!(!fast.sys.user);
        assert_eq!(fast.regs.x[1], 1);
        assert_eq!(fast.regs, slow.regs);
        assert_eq!(
            (fast.ticks, fast.sys.elr, fast.sys.esr, fast.sys.far),
            (slow.ticks, slow.sys.elr, slow.sys.esr, slow.sys.far)
        );
    }
}

#[test]
fn compare_and_branch_match_single_steps_at_line_and_budget_boundaries() {
    let mut slow = mapped(0, true);
    let mut fast = mapped(0, true);
    // CMP X0,X1 / W0,W1 / X0,#1 / W0,#1
    for cmp in [0xeb01_001f, 0x6b01_001f, 0xf100_041f, 0x7100_041f] {
        for cond in 0..16 {
            let branch = 0x5400_0040 | cond; // b.cond .+8
            for pc in [0, 248, 252] {
                let mut line = Instructions::empty();
                line.insert(pc, decode(cmp));
                // At the end of a line this puts a decoy at slot zero.
                line.insert(pc + 4, decode(branch));
                for value in [0, 1, 1 << 32 | 1, 1 << 31, 1 << 63, u64::MAX] {
                    let mut initial = Registers::new(pc, 0);
                    initial.x[0] = value;
                    initial.x[1] = 1;
                    slow.regs = initial.clone();
                    let second = slow.step(&decode(cmp), pc).unwrap();
                    let expected = slow.step(&decode(branch), second).unwrap();
                    for budget in [1, 2] {
                        fast.regs = initial.clone();
                        let (mut target, mut retired, mut remaining) = (pc, 0, budget);
                        fast.run_compact(&line, &mut target, &mut retired, &mut remaining)
                            .unwrap();
                        assert_eq!(fast.regs, slow.regs);
                        if pc == 252 || budget == 1 {
                            assert_eq!((target, retired, remaining), (second, 1, budget - 1));
                        } else {
                            assert_eq!((target, retired, remaining), (expected, 2, 0));
                        }
                    }
                }
            }
        }
    }
}

fn enable_timer_irq(cpu: &mut Interpreter) {
    cpu.sys.daif = 0;
    cpu.gic.access(0x08000000, 4, Some(1), 0).unwrap();
    cpu.gic.access(0x08010000, 4, Some(1), 0).unwrap();
    cpu.gic.access(0x08010004, 4, Some(0xff), 0).unwrap();
    cpu.gic.access(0x08000100, 4, Some(1 << 27), 0).unwrap();
    cpu.gic.timers[1].ctrl = 1;
    cpu.gic.timers[1].compare = 5;
}

#[test]
fn user_loop_stops_exactly_when_the_timer_becomes_pending() {
    let mut cpu = mapped(0, true);
    // The 79th instruction is a comparison. The branch must wait for IRQ return.
    cpu.bytes
        .write(0x4000, &0xf100_001fu32.to_le_bytes())
        .unwrap(); // cmp x0, #0
    cpu.bytes
        .write(0x4004, &0x54ff_ffe0u32.to_le_bytes())
        .unwrap(); // b.eq .-4
    enable_timer_irq(&mut cpu);
    cpu.ticks = 1;
    let mut cache = Code::new();
    assert_eq!(cpu.advance(&mut cache, 512).unwrap(), 79);
    assert_eq!(cpu.gic.pending(cpu.ticks / 16), Some(27));
    assert_eq!((cpu.regs.pc, cpu.regs.nzcv), (4, super::Z | super::C));
    // Execute exactly one instruction at the lower-EL IRQ vector.
    cpu.bytes.window_mut(0).unwrap()[0x4480..0x4484].copy_from_slice(&0xd503_201fu32.to_le_bytes());
    assert_eq!(cpu.advance(&mut cache, 512).unwrap(), 1);
    assert_eq!((cpu.sys.elr, cpu.regs.pc, cpu.ticks), (4, 0x484, 81));
    assert!(!cpu.sys.user);
}

#[test]
fn high_kernel_pc_survives_relative_address_call_and_data_abort() {
    let base = 0xffff_8000_8000_0100;
    let mut line = Instructions::empty();
    line.insert(base, decode(0x1000_0001)); // adr x1, .
    line.insert(base + 4, decode(0x9400_0002)); // bl .+8
    line.insert(base + 8, decode(0xd503_201f)); // skipped
    line.insert(base + 12, decode(0xf940_0040)); // ldr x0, [x2]
    let mut cpu = Interpreter::new(&[], &[], &[]);
    cpu.sys.sctlr = 1;
    cpu.executing_frame = FRAME;
    let mut pc = base;
    let (mut retired, mut remaining) = (0, 4);
    let fault = cpu.run_compact(&line, &mut pc, &mut retired, &mut remaining);
    assert!(matches!(
        fault,
        Err(super::Stop::Fault(0, super::super::Access::Read, _))
    ));
    assert_eq!(cpu.regs.x[1], base);
    assert_eq!(cpu.regs.x[30], base + 8);
    assert_eq!((pc, retired, remaining), (base + 12, 2, 2));
}

#[test]
fn cached_user_code_cannot_supply_a_kernel_translation() {
    // An EL0 instruction is valid here, but this RAM has no linked Linux site.
    let mut cpu = mapped(0, true);
    let mut code = Code::new();
    cpu.bytes
        .write(0x4000, &0x9100_0400u32.to_le_bytes())
        .unwrap();
    run(&mut cpu, &mut code, 1);
    assert_eq!(cpu.regs.x[0], 1);
    cpu.regs.pc = 0;
    cpu.sys.user = false;
    // Fetch the same virtual and physical addresses with EL1 permissions.
    cpu.cache.clear_pages();
    run(&mut cpu, &mut code, 1);
    assert_eq!(cpu.regs.x[0], 2);
    assert!(cpu.patches.contains_key(&0x9100_0400));
}

#[test]
fn compact_conditions_keep_the_original_width_and_flags() -> anyhow::Result<()> {
    let mut cpus = [mapped(DATA, false), mapped(DATA, false)];
    for sf in [0, 1 << 31] {
        for flags in 0..16 {
            for condition in 0..16 {
                let mut regs = Registers::new(CODE, 0);
                regs.x[0] = u64::MAX;
                regs.x[1] = 0x1234_5678_0000_0004;
                regs.x[2] = 0x8000_0000;
                regs.nzcv = flags << 28;
                for word in [
                    0x1a82_0020, // CSEL with two register sources.
                    0x1a9f_0020, // CSEL with ZR as the second operand.
                    0x1a80_0420, // CSINC with destination aliasing the second operand.
                    0x1a9f_07e0, // CSINC with two zero sources.
                    0x7a44_0823, // CCMP with an immediate and fallback flags.
                ] {
                    check(word | sf | (condition << 12), regs.clone(), &mut cpus)?;
                }
                check(0x6b02_0021 | sf, regs, &mut cpus)?; // SUBS
            }
        }
    }
    Ok(())
}

#[test]
fn compact_transfers_match_single_steps_at_page_boundaries() -> anyhow::Result<()> {
    for read_only in [false, true] {
        let mut cpus = [mapped(DATA, read_only), mapped(DATA, read_only)];
        let initial = std::array::from_fn::<_, PAGE, _>(|n| (n as u8).wrapping_mul(37));
        for cpu in &mut cpus {
            cpu.bytes.write((FRAME - RAM) as usize, &initial).unwrap();
        }
        for offset in [
            36,
            PAGE - 48,
            PAGE - 47,
            PAGE - 16,
            PAGE - 15,
            PAGE - 7,
            PAGE - 3,
            PAGE - 1,
            PAGE,
        ] {
            let base = DATA + offset as u64;
            let mut regs = Registers::new(CODE, base);
            regs.x[3] = base;
            regs.x[30] = u64::MAX;
            regs.simd[0] = [1, 2];
            regs.simd[31] = [3, 4];
            for word in [
                0xad7f_807f, // ldp q31, q0, [x3, #-16]
                0xad3f_807f, // stp q31, q0, [x3, #-16]
                0xad40_ffe0, // ldp q0, q31, [sp, #16]
                0xad00_ffe0, // stp q0, q31, [sp, #16]
                0x3dc0_047f, // ldr q31, [x3, #16]
                0x3d80_047f, // str q31, [x3, #16]
                0x4c40_707f, // ld1 {v31.16b}, [x3]
                0x4c00_707f, // st1 {v31.16b}, [x3]
                0x4c40_7fff, // ld1 {v31.2d}, [sp]
                0x4c00_7bff, // st1 {v31.4s}, [sp]
                0x3840_147e, // ldrb w30, [x3], #1
                0x785f_e47e, // ldrh w30, [x3], #-2
                0xb840_47fe, // ldr w30, [sp], #4
                0xf840_847e, // ldr x30, [x3], #8
            ] {
                check(word, regs.clone(), &mut cpus)?;
            }
        }
    }
    Ok(())
}

#[test]
fn vector_byte_steps_match_lane_operations_with_overlapping_registers() -> anyhow::Result<()> {
    let mut cpus = [mapped(DATA, false), mapped(DATA, false)];
    for seed in 0..=255u8 {
        let mut regs = Registers::new(CODE, 0);
        regs.tpidr_el0 = 0x1234_5678_9abc_def0;
        regs.nzcv = 0xf000_0000;
        regs.fpsr = 1 << 27;
        for (i, halves) in regs.simd.iter_mut().enumerate() {
            for (j, half) in halves.iter_mut().enumerate() {
                *half = u64::from_le_bytes(std::array::from_fn(|k| {
                    let offset = (i * 29 + j * 8 + k) as u8;
                    seed.wrapping_add(offset).wrapping_mul(197)
                }));
            }
        }
        regs.simd[1][0] = regs.simd[0][0];
        regs.x[1] = u64::from(seed) | 0x1234_5678_9000;
        for word in [
            0xd53b_d041, // mrs x1, tpidr_el0
            0x9e66_03fe, // fmov x30, d31
            0x0e20_9800, // cmeq v0.8b, v0.8b, #0
            0x4e20_9801, // cmeq v1.16b, v0.16b, #0
            0x4e01_0c20, // dup v0.16b, w1
            0x6e20_8c22, // cmeq v2.16b, v1.16b, v0.16b
            0x6e21_8c21, // cmeq v1.16b, v1.16b, v1.16b
            0x6e3f_8c1f, // cmeq v31.16b, v0.16b, v31.16b
            0x0f0c_8443, // shrn v3.8b, v2.8h, #4
            0x0f08_87ff, // shrn v31.8b, v31.8h, #8
            0x0f0f_8400, // shrn v0.8b, v0.8h, #1
            0x0e21_2801, // xtn v1.8b, v0.8h
            0x6e22_ac20, // uminp v0.16b, v1.16b, v2.16b
            0x6e20_ac00, // uminp v0.16b, v0.16b, v0.16b
            0x6e21_a421, // umaxp v1.16b, v1.16b, v1.16b
            0x6e3f_a41f, // umaxp v31.16b, v0.16b, v31.16b
        ] {
            check(word, regs.clone(), &mut cpus)?;
        }
    }
    assert!(lower(decode(0x9e66_001f), CODE).is_none()); // FMOV to XZR discards its result.
    Ok(())
}

#[test]
fn vector_transfers_check_both_pages_before_register_or_memory_writes() {
    use super::super::{Access, Stop};
    // Pre-indexed transfers must not write back the base on a fault.
    for (word, reg, displacement, first, len, access) in [
        (0xadc1_0821, 1, 32, 1, 32, Access::Read), // ldp q1, q2, [x1, #32]!
        (0xad81_8c62, 3, 48, 2, 32, Access::Write), // stp q2, q3, [x3, #48]!
        (0x3cc2_0c40, 2, 32, 0, 16, Access::Read), // ldr q0, [x2, #32]!
        (0x3c81_0c00, 0, 16, 0, 16, Access::Write), // str q0, [x0, #16]!
    ] {
        let op = decode(word);
        for offset in [0, 3, PAGE - len, PAGE - len + 1, PAGE - 1] {
            let mut cpu = mapped(DATA, false);
            let mut bytes = std::array::from_fn::<_, PAGE, _>(|i| i as u8);
            cpu.store(DATA, &bytes).unwrap();
            let address = DATA + offset as u64;
            cpu.regs.x[reg] = address - displacement;
            for (i, v) in cpu.regs.simd.iter_mut().enumerate() {
                *v = [0x1234 + i as u64, 0x8765 - i as u64];
            }
            let mut expected = cpu.regs.clone();
            let result = cpu.step(&op, CODE);
            if offset + len > PAGE {
                assert!(
                    matches!(result, Err(Stop::Fault(at,kind,7)) if at==DATA+PAGE as u64 && kind==access)
                );
            } else {
                assert_eq!(result.unwrap(), CODE + 4);
                for (i, chunk) in bytes[offset..offset + len].chunks_exact_mut(8).enumerate() {
                    let slot = &mut expected.simd[first + i / 2][i % 2];
                    if access == Access::Read {
                        *slot = u64::from_le_bytes(chunk.try_into().unwrap());
                    } else {
                        chunk.copy_from_slice(&slot.to_le_bytes());
                    }
                }
                expected.x[reg] = address;
            }
            assert_eq!(cpu.regs, expected, "{word:#x} at {offset}");
            assert_eq!(cpu.load_bytes::<PAGE>(DATA).unwrap(), bytes);
        }
    }
}

#[test]
fn paired_steps_preserve_every_entry_point_and_budget() {
    use super::Step;

    let sequences: &[&[u32]] = &[
        &[0xd503_233f, 0xa9be_7bfd, 0x9100_03fd], // paciasp; stp x29,x30,[sp,#-32]!; mov x29,sp
        &[0xa8c2_7bfd, 0xd503_23bf, 0xd65f_03c0], // ldp x29,x30,[sp],#32; autiasp; ret
        &[0xa901_53f3, 0xaa00_03f3, 0xaa13_03f4], // stp x19,x20,[sp,#16]; mov x19,x0; mov x20,x19
        &[0xf940_0462, 0xb400_0042],              // ldr x2,[x3,#8]; cbz x2,.+8
        &[0xf940_0462, 0xb5ff_ffc2],              // ldr x2,[x3,#8]; cbnz x2,.-8
        &[0xb940_0063, 0x1100_0464],              // ldr w3,[x3]; add w4,w3,#1
        &[0xb940_0063, 0x5100_0463],              // ldr w3,[x3]; sub w3,w3,#1
        &[0xf940_0462, 0xb508_0002], // out-of-range displacement keeps the original steps
    ];
    let mut fast = mapped(DATA, false);
    let mut reference = mapped(DATA, false);
    for (case, words) in sequences.iter().enumerate() {
        let mut line = Instructions::empty();
        for (i, &word) in words.iter().enumerate() {
            line.insert(4 * i as u64, decode(word));
        }
        match case {
            0 => assert!(matches!(line.steps[0], Step::HintPush(..))),
            1 => assert!(matches!(line.steps[0], Step::PopHint(..))),
            2 => {
                assert!(matches!(line.steps[0], Step::SaveCopy(..)));
                assert!(matches!(line.steps[1], Step::CopyTwo(..)));
            }
            3 | 4 => assert!(matches!(line.steps[0], Step::LoadTest(..))),
            5 | 6 => assert!(matches!(line.steps[0], Step::LoadAdd32(..))),
            7 => assert!(matches!(line.steps[0], Step::Load64(..))),
            _ => unreachable!(),
        }
        for i in 0..words.len() {
            for budget in 1..=words.len() - i {
                for value in [0u64, 0x2000, u64::MAX] {
                    let entry = i as u64 * 4;
                    let mut regs = Registers::new(entry, DATA + 32);
                    regs.x[0] = 27;
                    regs.x[3] = DATA + 32;
                    regs.x[19] = 55;
                    regs.x[20] = 64;
                    regs.x[29] = 73;
                    regs.x[30] = value;
                    for cpu in [&mut fast, &mut reference] {
                        cpu.executing_frame = FRAME + PAGE as u64;
                        cpu.regs = regs.clone();
                        cpu.store(DATA, &value.to_le_bytes().repeat(8)).unwrap();
                    }
                    let mut expected = entry;
                    for &word in &words[i..i + budget] {
                        expected = reference.step(&decode(word), expected).unwrap();
                    }
                    let (mut pc, mut count, mut left) = (entry, 0, budget as u64);
                    fast.run_compact(&line, &mut pc, &mut count, &mut left)
                        .unwrap();
                    assert_eq!(
                        (pc, count, left),
                        (expected, budget as u64, 0),
                        "{case} {i} {budget}"
                    );
                    assert_eq!(fast.regs, reference.regs);
                    assert_eq!(
                        fast.load_bytes::<64>(DATA).unwrap(),
                        reference.load_bytes::<64>(DATA).unwrap()
                    );
                }
            }
        }
    }
}

#[test]
fn hint_retires_before_the_store_faults() {
    use super::super::{Access, Stop};
    let mut cpu = mapped(DATA, true);
    cpu.regs.sp = DATA + 32;
    let saved = cpu.regs.clone();
    let mut line = Instructions::empty();
    line.insert(0, decode(0xd503_233f)); // paciasp
    line.insert(4, decode(0xa9be_7bfd)); // stp x29,x30,[sp,#-32]!
    let (mut pc, mut count, mut left) = (0, 0, 2);
    let result = cpu.run_compact(&line, &mut pc, &mut count, &mut left);
    assert!(matches!(result, Err(Stop::Fault(DATA, Access::Write, _))));
    assert_eq!((pc, count, left, cpu.ticks), (4, 1, 1, 1));
    assert_eq!(cpu.regs, saved);
    assert_eq!(cpu.load_bytes::<16>(DATA).unwrap(), [0; 16]);
}

#[test]
fn timer_can_interrupt_a_decoded_pair_before_its_store() {
    let mut cpu = mapped(0, true);
    cpu.bytes
        .write(0x4000, &0xd503_233fu32.to_le_bytes())
        .unwrap(); // paciasp
    cpu.bytes
        .write(0x4004, &0xa9be_7bfdu32.to_le_bytes())
        .unwrap(); // stp x29,x30,[sp,#-32]!
    cpu.bytes
        .write(0x4480, &0xd503_201fu32.to_le_bytes())
        .unwrap(); // nop
    cpu.regs.sp = 0xf00;
    enable_timer_irq(&mut cpu);
    cpu.ticks = 79;
    let mut code = Code::new();
    assert_eq!(cpu.advance(&mut code, 512).unwrap(), 1);
    assert_eq!((cpu.regs.pc, cpu.regs.sp, cpu.ticks), (4, 0xf00, 80));
    assert_eq!(cpu.advance(&mut code, 512).unwrap(), 1);
    assert_eq!((cpu.sys.elr, cpu.regs.pc), (4, 0x484));
}

#[test]
fn pair_at_end_of_line_cannot_consume_slot_zero() {
    let mut cpu = mapped(DATA, false);
    // The stack data and the instructions occupy different physical frames.
    cpu.executing_frame = FRAME + PAGE as u64;
    cpu.regs.sp = DATA;
    cpu.store(DATA + 8, &0x2000u64.to_le_bytes()).unwrap();
    let mut line = Instructions::empty();
    line.insert(248, decode(0xa8c2_7bfd)); // ldp x29,x30,[sp],#32
    line.insert(252, decode(0xd503_23bf)); // autiasp
    line.insert(0, decode(0xd65f_03c0)); // ret
    let (mut pc, mut count, mut left) = (248, 0, 3);
    cpu.run_compact(&line, &mut pc, &mut count, &mut left)
        .unwrap();
    assert_eq!((pc, count, left), (256, 2, 1));
    assert_eq!(cpu.regs.x[30], 0x2000);
}

#[test]
fn a_frame_store_can_replace_the_following_copy() {
    let mut cpu = mapped(DATA, false);
    let mut code = Code::new();
    cpu.regs.sp = DATA - 12;
    cpu.regs.x[19] = 0x9100_0400; // add x0,x0,#1
    cpu.store(DATA, &0xa901_53f3u32.to_le_bytes()).unwrap(); // stp x19,x20,[sp,#16]
    cpu.store(DATA + 4, &0xaa00_03f3u32.to_le_bytes()).unwrap(); // mov x19,x0
    assert_eq!(cpu.advance(&mut code, 2).unwrap(), 1);
    assert_eq!(cpu.regs.pc, DATA + 4);
    assert_eq!(cpu.advance(&mut code, 1).unwrap(), 1);
    assert_eq!(cpu.regs.x[0], 1);
    assert_eq!(cpu.regs.x[19], 0x9100_0400);
}

#[test]
fn host_clock_irq_uses_sampled_time_instead_of_instruction_count() {
    let mut cpu = mapped(0, true);
    cpu.bytes
        .write(0x4000, &0x1400_0000u32.to_le_bytes())
        .unwrap(); // b .
    cpu.bytes
        .write(0x4480, &0xd503_201fu32.to_le_bytes())
        .unwrap(); // nop
    enable_timer_irq(&mut cpu);
    cpu.clock = Some(std::time::Instant::now());
    cpu.ticks = 10_000;
    cpu.sampled_counter = cpu.gic.timers[1].compare - 1;
    let mut code = Code::new();
    assert_eq!(cpu.advance(&mut code, 64).unwrap(), 64);
    assert!(cpu.sys.user);
    cpu.sampled_counter += 1;
    assert_eq!(cpu.advance(&mut code, 64).unwrap(), 1);
    assert_eq!((cpu.sys.elr, cpu.regs.pc, cpu.ticks), (0, 0x484, 10_065));
    assert!(!cpu.sys.user);
}

#[test]
fn kernel_register_reads_follow_live_state_and_cannot_run_in_user_mode() {
    let base = 0xffff_8000_8000_0200;
    let mut cpu = Interpreter::new(&[], &[], &[]);
    cpu.sys.sp_el0 = 11;
    cpu.sys.tpidr = 22;
    cpu.sys.tcr = 33;
    cpu.sys.elr = 44;
    cpu.sys.spsr = 55;
    cpu.sys.esr = 66;
    cpu.sys.far = 77;
    for word in [
        0xd538_4100,
        0xd538_d080,
        0xd538_2040,
        0xd538_4020,
        0xd538_4000,
        0xd538_5200,
        0xd538_6000,
    ] {
        let mut line = Instructions::empty();
        assert!(line.insert_kernel_read(base, word));
        assert!(!line.insert_kernel_read(base + 4, word | 31));
        for _ in 0..2 {
            cpu.sys.user = false;
            cpu.privileged(word, base).unwrap();
            let expected = cpu.regs.x[0];
            cpu.regs.x[0] = 0;
            cpu.executing_frame = FRAME;
            let (mut pc, mut retired, mut remaining) = (base, 0, 1);
            cpu.run_compact(&line, &mut pc, &mut retired, &mut remaining)
                .unwrap();
            assert_eq!((pc, retired, remaining), (base + 4, 1, 0));
            assert_eq!(cpu.regs.x[0], expected);
            cpu.sys.user = true;
            cpu.regs.x[0] = 0;
            let (mut pc, mut retired, mut remaining) = (base, 0, 1);
            cpu.run_compact(&line, &mut pc, &mut retired, &mut remaining)
                .unwrap();
            assert_eq!((pc, retired, remaining), (base, 0, 1));
            assert_eq!(cpu.regs.x[0], 0);
            cpu.sys.sp_el0 += 1;
            cpu.sys.tpidr += 1;
            cpu.sys.tcr += 1;
            cpu.sys.elr += 1;
            cpu.sys.spsr += 1;
            cpu.sys.esr += 1;
            cpu.sys.far += 1;
        }
    }
    for word in [
        0xd518_4100,
        0xd518_d080,
        0xd518_2040,
        0xd53b_e020,
        0xd51b_4220,
        0xd503_207f,
    ] {
        assert!(!Instructions::empty().insert_kernel_read(base, word));
    }
}

#[test]
fn an_extended_fallthrough_preserves_the_high_pc_and_budget() {
    let base = 0xffff_8000_8000_0400;
    let mut line = Instructions::empty();
    line.insert(base, decode(0xd53b_e001)); // MRS X1, CNTFRQ_EL0
    line.insert(base + 4, decode(0x9100_0400)); // ADD X0, X0, #1
    for n in 1..=2 {
        let mut cpu = Interpreter::new(&[], &[], &[]);
        cpu.regs.x[0] = 0;
        cpu.executing_frame = FRAME;
        let (mut pc, mut retired, mut remaining) = (base, 0, n);
        cpu.run_compact(&line, &mut pc, &mut retired, &mut remaining)
            .unwrap();
        assert_eq!((pc, retired, remaining), (base + n * 4, n, 0));
        assert_eq!(cpu.regs.x[1], super::super::CLOCK);
        assert_eq!(cpu.regs.x[0], n - 1);
    }
}

#[test]
fn halfword_stores_match_single_steps_on_permission_and_page_boundaries() -> anyhow::Result<()> {
    for readonly in [false, true] {
        let mut pair = [mapped(DATA, readonly), mapped(DATA, readonly)];
        for address in [DATA, DATA + 1, DATA + 4094, DATA + 4095] {
            let mut regs = Registers::new(CODE, DATA);
            regs.x[1] = address;
            regs.x[0] = 0x1234_5678_9abc_deff;
            check(0x7900_0020, regs.clone(), &mut pair)?; // STRH W0, [X1]
            check(0x7900_003f, regs, &mut pair)?; // STRH WZR, [X1]
        }
    }
    Ok(())
}

#[test]
fn synchronous_el0_exceptions_keep_the_faulting_pc_in_both_execution_paths() {
    for batch in [false, true] {
        for (word, syndrome, address) in [
            (0xc8df_fc01u32, 0x9200_0021, 0x101), // ldar x1, [x0]
            (0xc89f_fc01, 0x9200_0061, 0x101),    // stlr x1, [x0]
            (0xc85f_7c01, 0x9200_0021, 0x101),    // ldxr x1, [x0]
            (0xc802_7c01, 0x9200_0061, 0x101),    // stxr w2, x1, [x0]
            (0x1e62_2820, 0x0200_0000, 0),        // unsupported floating-point mode
            (0xd420_0040, 0xf200_0002, 0),        // brk #2
            (0, 0x0200_0000, 0),                  // udf #0
        ] {
            let mut cpu = mapped(0, false);
            cpu.sys.vbar = 0x8000;
            cpu.sys.sp_el1 = 0x2000;
            cpu.regs.sp = 0x1000;
            cpu.regs.x[0] = 0x101;
            cpu.regs.x[1] = 0x1234;
            cpu.regs.x[2] = 0x9876;
            cpu.regs.fpcr = 1 << 8; // IOE, unsupported floating-point traps.
            cpu.reservation = Some((0x101, 8));
            cpu.bytes
                .write(0x4000, &0x9100_0463u32.to_le_bytes())
                .unwrap(); // add x3, x3, #1
            cpu.bytes.write(0x4004, &word.to_le_bytes()).unwrap();
            if batch {
                run(&mut cpu, &mut Code::new(), 2);
            } else {
                cpu.execute::<false>().unwrap();
                cpu.execute::<false>().unwrap();
            }
            assert_eq!(cpu.regs.pc, 0x8400, "word {word:#x}");
            assert_eq!(
                (cpu.sys.elr, cpu.sys.esr, cpu.sys.far),
                (4, syndrome, address)
            );
            assert_eq!((cpu.ticks, cpu.sys.user, cpu.reservation), (2, false, None));
            assert_eq!((cpu.regs.sp, cpu.sys.sp_el0), (0x2000, 0x1000));
            assert_eq!(&cpu.regs.x[1..4], &[0x1234, 0x9876, 1]);
            assert_eq!(&cpu.bytes.window(0x4101).unwrap()[..8], &[0; 8]);
        }

        let mut cpu = mapped(CODE, true);
        cpu.sys.vbar = 0x8000;
        cpu.regs.x[3] = CODE + 1;
        cpu.bytes
            .write(0x4008, &0xd61f_0060u32.to_le_bytes())
            .unwrap(); // br x3
        if batch {
            run(&mut cpu, &mut Code::new(), 2);
        } else {
            cpu.execute::<false>().unwrap();
            cpu.execute::<false>().unwrap();
        }
        assert_eq!((cpu.regs.pc, cpu.sys.user, cpu.ticks), (0x8400, false, 2));
        assert_eq!(
            (cpu.sys.elr, cpu.sys.esr, cpu.sys.far),
            (CODE + 1, 0x8a00_0000, CODE + 1)
        );
    }
}

#[test]
fn cached_dispatch_respects_every_interruption_in_mixed_spans() {
    // The branch goes back to the first add. It does not consume any
    // following words in this line. A sampled counter is visible in x1.
    let words = [
        0x9100_0400u32, // add x0, x0, #1
        0xd53b_e041,    // mrs x1, cntvct_el0
        0xf100_041f,    // cmp x0, #1
        0x5400_0040,    // b.eq .+8
        0x9100_0463,    // add x3, x3, #1
        0x1000_0002,    // adr x2, .
        0x17ff_fffa,    // b .-24
    ];
    for slot in [0, 1, 2, 3, 57, 58, 60, 63] {
        let mut fast = mapped(DATA, false);
        let mut slow = mapped(DATA, false);
        let start = DATA + slot * 4;
        for cpu in [&mut fast, &mut slow] {
            for (offset, word) in words.iter().enumerate() {
                cpu.store(start + offset as u64 * 4, &word.to_le_bytes())
                    .unwrap();
            }
        }
        let mut cache = Code::new();
        enable_timer_irq(&mut fast);
        for budget in 1..=80 {
            for cpu in [&mut fast, &mut slow] {
                cpu.regs = Registers::new(start, 0);
                cpu.ticks = 80 - budget;
            }
            for _ in 0..budget {
                slow.execute::<false>().unwrap();
            }
            let mut actual = 0;
            while actual < budget {
                let n = fast.advance(&mut cache, 512).unwrap();
                assert!((1..=budget - actual).contains(&n));
                actual += n;
            }
            assert_eq!(fast.ticks, 80);
            assert_eq!(fast.regs, slow.regs, "slot {slot}, budget {budget}");
            assert_eq!(fast.gic.pending(fast.ticks / 16), Some(27));
        }
    }
}

#[test]
fn a_cached_span_aborts_before_a_replaced_or_faulting_slot() {
    for offset in 0..4 {
        let mut fast = mapped(DATA, false);
        let mut slow = mapped(DATA, false);
        let mut cache = Code::new();
        for slot in 0..8 {
            for cpu in [&mut fast, &mut slow] {
                cpu.store(DATA + slot * 4, &0x9100_0400u32.to_le_bytes())
                    .unwrap();
            }
        }
        run(&mut fast, &mut cache, 8);
        for cpu in [&mut fast, &mut slow] {
            cpu.regs = Registers::new(DATA, 0);
            cpu.regs.x[2] = DATA + (offset + 1) * 4;
            cpu.regs.x[3] = 0x9100_0800; // add x0, x0, #2
            cpu.store(DATA + offset * 4, &0xb900_0043u32.to_le_bytes())
                .unwrap(); // str w3, [x2]
            cpu.ticks = 0;
        }
        run(&mut fast, &mut cache, 8);
        for _ in 0..8 {
            slow.execute::<false>().unwrap();
        }
        assert_eq!(fast.regs.x[0], 8);
        assert_eq!(fast.regs, slow.regs);
        for cpu in [&mut fast, &mut slow] {
            cpu.regs = Registers::new(DATA, 0);
            cpu.sys.vbar = DATA;
            cpu.ticks = 0;
        }
        run(&mut fast, &mut cache, offset + 1);
        for _ in 0..=offset {
            slow.execute::<false>().unwrap();
        }
        assert_eq!(fast.sys.elr, DATA + offset * 4);
        assert_eq!(fast.regs, slow.regs);
        assert_eq!((fast.sys.far, fast.sys.esr), (slow.sys.far, slow.sys.esr));
    }
}

#[test]
fn line_stops_when_a_load_updates_the_executing_page_table() {
    let mut cpu = mapped(0, false);
    cpu.sys.tcr |= super::super::TCR_HA;
    // Loading from VA zero sets the leaf's access flag. Model a cached
    // line executing from another offset within that same physical page.
    cpu.bytes.window_mut(0).unwrap()[0x3000..0x3008].copy_from_slice(&(FRAME | 0x43).to_le_bytes());
    cpu.executing_frame = RAM + 0x3000;
    let mut line = Instructions::empty();
    line.insert(CODE, decode(0xf940_0020)); // ldr x0, [x1]
    line.insert(CODE + 4, decode(0x9100_0442)); // add x2, x2, #1
    let (mut pc, mut retired, mut remaining) = (CODE, 0, 2);
    cpu.run_compact(&line, &mut pc, &mut retired, &mut remaining)
        .unwrap();
    assert_eq!(cpu.executing_frame, super::super::batch::INVALID);
    assert_eq!((pc, retired, remaining), (CODE + 4, 1, 1));
    assert_eq!(cpu.regs.x[2], 0);
}
