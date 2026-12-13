use super::*;

const FLOAT: &[u32] = &[
    0x1e62_03e0, // scvtf d0, wzr
    0x9e22_0061, // scvtf s1, x3
    0x5e61_d822, // scvtf d2, d1
    0xd2e0_0405, // mov x5, #0x20000000000000
    0x9100_04a5, // add x5, x5, #1
    0x9e63_00a3, // ucvtf d3, x5
    0x1e60_2008, // fcmp d0, #0.0
    0xd53b_4208, // mrs x8, nzcv
    0x1e20_2020, // fcmp s1, s0
    0xd53b_4209, // mrs x9, nzcv
    0xd2ef_fe05, // mov x5, #0x7ff0000000000000
    0x9100_04a5, // add x5, x5, #1
    0x9e67_00a4, // fmov d4, x5
    0x1e62_2080, // fcmp d4, d2
    0xd53b_420a, // mrs x10, nzcv
    0xd53b_442b, // mrs x11, fpsr
];

const FLOAT_ARITHMETIC: &[u32] = &[
    0x1e71_9000, // fmov d0, #-3.5
    0x1e60_c000, // fabs d0, d0
    0x1e6c_1001, // fmov d1, #0.5
    0x1e61_0800, // fmul d0, d0, d1
    0x1e61_2800, // fadd d0, d0, d1
    0x1e61_2000, // fcmp d0, d1
    0x1e61_cc00, // fcsel d0, d0, d1, gt
    0x1e65_4002, // frintm d2, d0
    0x9e79_0040, // fcvtzu x0, d2
    0x1e61_3821, // fsub d1, d1, d1
    0x1e61_1802, // fdiv d2, d0, d1
    0x9e66_0041, // fmov x1, d2
    0xd53b_4422, // mrs x2, fpsr
];

fn execute_user_code(words: &[u32]) -> Registers {
    let mut cpu = mapped_cpu();
    set_leaf(&mut cpu, PTE_AF | 1 << 6);
    cpu.regs = Registers::new(0, 0);
    cpu.regs.x[3] = 3;
    for (i, &word) in words.iter().enumerate() {
        install(&mut cpu, 4 * i as u64, word);
    }
    for _ in words {
        cpu.execute::<false>().unwrap();
    }
    assert_eq!(cpu.regs.pc, 4 * words.len() as u64);
    cpu.regs
}

#[test]
fn scalar_float_sets_comparison_and_exception_flags() {
    let regs = execute_user_code(FLOAT);
    assert_eq!(regs.simd[3], [(9_007_199_254_740_992_f64).to_bits(), 0]);
    assert_eq!(
        &regs.x[8..=11],
        &[0x6000_0000, 0x2000_0000, 0x3000_0000, 17]
    );
}

#[test]
fn scalar_float_arithmetic_preserves_division_by_zero() {
    let regs = execute_user_code(FLOAT_ARITHMETIC);
    assert_eq!(&regs.x[..3], &[2, f64::INFINITY.to_bits(), 2]);
}
