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
