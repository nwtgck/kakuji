use super::{Registers, decode, step};

#[test]
fn scalar_uqsub_ignores_inactive_lanes_and_preserves_sticky_qc() {
    let mut regs = Registers::default();
    let op = decode(0x7e7f_2fde).unwrap(); // uqsub h30, h30, h31
    regs.fpsr = 1;
    regs.simd[30] = [7, u64::MAX];
    regs.simd[31] = [0x0001_0005, u64::MAX];
    step(&mut regs, op);
    assert_eq!(regs.simd[30], [2, 0]);
    assert_eq!(regs.fpsr, 1);
    step(&mut regs, op);
    assert_eq!(regs.simd[30], [0; 2]);
    assert_eq!(regs.fpsr, 1 | (1 << 27));
    regs.simd[30] = [5, 1];
    step(&mut regs, op);
    assert_eq!(regs.simd[30], [0; 2]);
    assert_eq!(regs.fpsr, 1 | (1 << 27));
}

#[test]
fn saturating_add_and_subtract_use_the_encoded_lane_count() {
    for size in 0..4 {
        let bits = 8 << size;
        let max = u64::MAX >> (64 - bits);
        let sign = 1u64 << (bits - 1);
        for (base, left, expected) in [
            (0x0e22_0c20, sign - 1, sign - 1), // SQADD
            (0x0e22_2c20, sign, sign),         // SQSUB
            (0x2e22_0c20, max, max),           // UQADD
            (0x2e22_2c20, 0, 0),               // UQSUB
        ] {
            let word = base | (size << 22);
            for (form, lanes) in [(0x5000_0000, 1), (0, 64 / bits), (0x4000_0000, 128 / bits)] {
                if form == 0 && bits == 64 {
                    assert!(decode(word).is_none()); // No 1D vector encoding.
                    continue;
                }
                // Only the last active lane saturates. Rd starts nonzero.
                let shift = (lanes - 1) * bits % 64;
                let half = ((lanes - 1) * bits / 64) as usize;
                let mut regs = Registers::default();
                regs.simd[0] = [u64::MAX; 2];
                regs.simd[1][half] = left << shift;
                regs.simd[2][half] = 1 << shift;
                step(&mut regs, decode(word | form).unwrap());
                let mut result = [0; 2];
                result[half] = expected << shift;
                assert_eq!(regs.simd[0], result);
                assert_eq!(regs.fpsr, 1 << 27);
            }
        }
    }
    for word in [0x5e62_8420, 0x5e62_0420, 0x5e62_2420] {
        assert!(decode(word).is_none());
    }
}

#[test]
fn rounds_and_saturates_doubling_high_products() {
    let mut regs = Registers::default();
    // sqrdmulh v26.8h, v26.8h, v7.h[3]. Ties round towards positive infinity.
    regs.simd[26] = [0x0003_fffd_0001_ffff, 0x8000_7fff_0000_0002];
    regs.simd[7] = [0x4000_0000_0000_0000, 0];
    step(&mut regs, decode(0x4f77_d35a).unwrap());
    assert_eq!(
        regs.simd[26],
        [0x0002_ffff_0001_0000, 0xc000_4000_0000_0001]
    );
    assert_eq!(regs.fpsr, 0);
    // sqrdmulh s9, s10, s11. Only MIN * MIN saturates.
    regs.simd[10] = [0x8000_0000, 0];
    regs.simd[11] = [0x8000_0000, 0];
    step(&mut regs, decode(0x7eab_b549).unwrap());
    assert_eq!(regs.simd[9], [0x7fff_ffff, 0]);
    assert_eq!(regs.fpsr, 1 << 27);
    // sqdmulh v2.4h, v0.4h, v1.4h. QC remains set.
    regs.simd[0] = [0x0003_fffd_0001_ffff, 0];
    regs.simd[1] = [0x4000_4000_4000_4000, 0];
    step(&mut regs, decode(0x0e61_b402).unwrap());
    assert_eq!(regs.simd[2], [0x0001_fffe_0000_ffff, 0]);
    assert_eq!(regs.fpsr, 1 << 27);
}

#[test]
fn widens_by_indexed_element() {
    let mut regs = Registers::default();
    regs.simd[3] = [0x0000_0001_0000_0001; 2];
    regs.simd[17] = [0x8000_7fff_0002_ffff, 0x0001_0002_0003_0004];
    regs.simd[8] = [0xfffe, 0x0003_0000_0000_0000];
    // smlal v3.4s, v17.4h, v8.h[0]
    step(&mut regs, decode(0x0f48_2223).unwrap());
    assert_eq!(regs.simd[3], [0xffff_fffd_0000_0003, 0x0001_0001_ffff_0003]);
    // smlal2 v3.4s, v17.8h, v8.h[7]
    step(&mut regs, decode(0x4f78_2a23).unwrap());
    assert_eq!(regs.simd[3], [0x0000_0006_0000_000f, 0x0001_0004_ffff_0009]);
    // umlal v9.2d, v16.2s, v25.s[3]
    regs.simd[16] = [0x0000_0002_ffff_ffff, 0];
    regs.simd[25] = [0, 0xffff_ffff_0000_0000];
    step(&mut regs, decode(0x2fb9_2a09).unwrap());
    assert_eq!(regs.simd[9], [0xffff_fffe_0000_0001, 0x0000_0001_ffff_fffe]);
    assert!(decode(0x0f08_2223).is_none());
}

#[test]
fn shifts_before_saturating_and_narrowing() {
    let mut regs = Registers::default();
    // sqshrn v3.4h, v3.4s, #14, with the same input and output register.
    regs.simd[3] = [0xffff_ffff_0000_4000, 0x8000_0000_7fff_ffff];
    step(&mut regs, decode(0x0f12_9463).unwrap());
    assert_eq!(regs.simd[3], [0x8000_7fff_ffff_0001, 0]);
    assert_eq!(regs.fpsr, 1 << 27);

    // uqrshrn2 v0.4s, v1.2d, #32, including a carry out of bit 63.
    regs.fpsr = 0;
    regs.simd[0] = [42, 0];
    regs.simd[1] = [u64::MAX, 0x8000_0000];
    step(&mut regs, decode(0x6f20_9c20).unwrap());
    assert_eq!(regs.simd[0], [42, 0x0000_0001_ffff_ffff]);
    assert_eq!(regs.fpsr, 1 << 27);

    // sqrshrun b1, h1, #1. Rounding -1 gives zero without saturation.
    regs.fpsr = 0;
    step(&mut regs, decode(0x7f0f_8c21).unwrap());
    assert_eq!(regs.simd[1], [0, 0]);
    assert_eq!(regs.fpsr, 0);
    regs.simd[1] = [0xfffe, 0];
    step(&mut regs, decode(0x7f0f_8c21).unwrap());
    assert_eq!(regs.simd[1], [0, 0]);
    assert_eq!(regs.fpsr, 1 << 27);
    assert!(decode(0x5f12_8463).is_none()); // SHRN has no scalar form.
    assert!(decode(0x0f40_9463).is_none()); // No 128-bit input lane.
}

#[test]
fn widens_absolute_differences() {
    let mut registers = Registers::default();
    registers.simd[19] = [0xffff_ffff_ffff_ffff, 0];
    let uabdl = decode(0x2e32_7262).expect("uabdl");
    step(&mut registers, uabdl);
    assert_eq!(registers.simd[2], [0x00ff_00ff_00ff_00ff; 2]);
    registers.simd[0] = [0xffff_ffff_ffff_ffff; 2];
    registers.simd[1] = [0, 0x8000_8000_8000_8000];
    registers.simd[2] = [0, 0x7fff_7fff_7fff_7fff];
    let sabal2 = decode(0x4e62_5020).expect("sabal2");
    step(&mut registers, sabal2);
    assert_eq!(registers.simd[0], [0x0000_fffe_0000_fffe; 2]);
}
