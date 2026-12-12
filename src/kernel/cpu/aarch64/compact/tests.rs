use super::super::{Engine, Op, PAGE, READ, WRITE, decode};
use super::{Instructions, Interpreter, Registers, lower};

const CODE: u64 = 0x1_0008;
const DATA: u64 = 0x2_0000;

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
    let expected = reference.step(&op, CODE, retired);
    let result = fast
        .run_compact::<false>(&line, &mut pc, &mut retired, &mut remaining)
        .map(|()| pc);
    assert_eq!(result, expected, "word {word:#010x}");
    assert_eq!(fast.regs, reference.regs, "word {word:#010x}");
    if expected.is_ok() {
        assert_eq!((retired, remaining), (43, 0));
    } else {
        assert_eq!((pc, retired, remaining), (CODE, 42, 1));
    }
    if matches!(op, Op::Transfer(_)) {
        assert_eq!(
            fast.read_page(DATA)?,
            reference.read_page(DATA)?,
            "word {word:#010x}"
        );
    }
    Ok(())
}

#[test]
fn bitfields_match_the_full_interpreter() -> anyhow::Result<()> {
    let mut cpus = [Interpreter::new(), Interpreter::new()];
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
    let mut cpus = [Interpreter::new(), Interpreter::new()];
    for cpu in &mut cpus {
        cpu.map_page(DATA, READ | WRITE, std::array::from_fn(|index| index as u8))?;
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
    use super::super::USER_END;
    const COUNT: u32 = 0xd53b_e041; // mrs x1, cntvct_el0
    const ADD: u32 = 0x9100_0400; // add x0, x0, #1
    let mut fast = Interpreter::new();
    let mut reference = Interpreter::new();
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
                let words = [ADD, COUNT, last];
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
                        for mutable in [true, false] {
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
                                match reference.step(&decode(*word), expected_pc, expected_count) {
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
                            let actual = if mutable {
                                fast.run_compact::<true>(
                                    &line,
                                    &mut pc,
                                    &mut retired,
                                    &mut remaining,
                                )
                            } else {
                                fast.run_compact::<false>(
                                    &line,
                                    &mut pc,
                                    &mut retired,
                                    &mut remaining,
                                )
                            };
                            assert_eq!(actual, expected);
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
fn packed_state_survives_repeated_budget_rollover() -> anyhow::Result<()> {
    use super::super::{EXECUTE, Stop, USER_END};
    for base in [0, 0x1_0000_0000, USER_END - PAGE as u64] {
        for at in [0usize, 252, PAGE - 12] {
            for rw in [0, WRITE] {
                let mut cpu = Interpreter::new();
                cpu.reset(&Registers::new(base + at as u64, DATA))?;
                let mut page = [0; PAGE];
                for (dst, inst) in
                    page[at..]
                        .chunks_exact_mut(4)
                        .zip([0x91000400u32, 0xd53be041, 0x17fffffe])
                {
                    dst.copy_from_slice(&inst.to_le_bytes());
                }
                cpu.map_page(base, READ | EXECUTE | rw, page)?;
                let mut total = 0;
                for n in [32767, 32768, 32769, 1, 250000] {
                    total += n;
                    let event = cpu.run(n)?;
                    assert_eq!(event.stop, Stop::Budget);
                    assert_eq!(event.instructions, total);
                    assert_eq!(event.pc, base + at as u64 + 4 * (total % 3));
                    assert_eq!(event.registers[0], total.div_ceil(3));
                    assert_eq!(event.registers[1], 1 + ((total - 2) / 3) * 3);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn packed_state_rechecks_modified_executable_pages() -> anyhow::Result<()> {
    use super::super::{EXECUTE, Stop};
    let mut cpu = Interpreter::new();
    let mut regs = Registers::new(CODE, DATA);
    regs.x[1] = 0x9100_1c00; // add x0, x0, #7
    regs.x[2] = CODE + 4;
    cpu.reset(&regs)?;
    let mut page = [0; PAGE];
    page[8..12].copy_from_slice(&0xb900_0041u32.to_le_bytes()); // str w1, [x2]
    page[12..16].copy_from_slice(&0x9100_0400u32.to_le_bytes()); // add x0, x0, #1
    cpu.map_page(CODE - 8, READ | WRITE | EXECUTE, page)?;
    let event = cpu.run(2)?;
    assert_eq!(event.stop, Stop::Budget);
    assert_eq!(event.instructions, 2);
    assert_eq!(event.pc, CODE + 8);
    assert_eq!(event.registers[0], 7);
    Ok(())
}

#[test]
fn packed_state_preserves_full_width_branch_targets() -> anyhow::Result<()> {
    use super::super::{Access, EXECUTE, Stop, USER_END};
    for target in [CODE + 1, USER_END, 1u64 << 60, u64::MAX - 3, u64::MAX] {
        let mut cpu = Interpreter::new();
        let mut regs = Registers::new(CODE, DATA);
        regs.x[3] = target;
        cpu.reset(&regs)?;
        let mut page = [0; PAGE];
        page[8..12].copy_from_slice(&0xd61f_0060u32.to_le_bytes());
        cpu.map_page(CODE - 8, READ | EXECUTE, page)?;
        let event = cpu.run(1)?;
        assert_eq!(event.stop, Stop::Budget);
        assert_eq!(event.pc, target);
        let event = cpu.run(1)?;
        assert_eq!(event.pc, target);
        assert_eq!(event.instructions, 1);
        let expected = if target & 3 == 0 {
            Stop::Fault {
                address: target,
                access: Access::Execute,
            }
        } else {
            Stop::Misaligned(target)
        };
        assert_eq!(event.stop, expected);
    }
    Ok(())
}
