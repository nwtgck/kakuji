use super::{Registers, decode, step};

#[test]
fn sha256_matches_aarch64_with_distinct_and_overlapping_operands() {
    // Recorded on AArch64. Each pair lists the low and high 64-bit halves.
    let d = [0x0d7f_73a0_f9b3_29e7, 0xbdc9_e8d8_826b_4685];
    let n = [0xc7e0_af5b_9a87_be91, 0xa75e_cdf8_937f_6d9e];
    let m = [0x837f_933f_a2df_a388, 0xc0c7_87c6_5211_3dd3];
    for (word, expected) in [
        (0x5e02_4020, [0xac31_d2a2_8a22_ef5c, 0xad2d_630a_6a82_b510]), // SHA256H
        (0x5e02_5020, [0x14ce_923a_bbb0_0a0c, 0x8e10_cb36_d775_9b7a]), // SHA256H2
        (0x5e28_2820, [0xd868_5267_9710_3db3, 0x9d8b_86e6_5f5f_c83d]), // SHA256SU0
        (0x5e02_6020, [0xd42a_6ad8_7adb_2047, 0xd8ac_066a_1dff_f97b]), // SHA256SU1
        (0x5e00_4000, [0xeefd_1a1c_4789_7539, 0x44f5_7f48_187c_39f5]),
        (0x5e00_5000, [0x2a37_39da_d50f_20f0, 0xfb4f_6c75_0e6d_ab30]),
        (0x5e28_2800, [0xd868_5267_9710_3db3, 0xd886_e5db_5f5f_c83d]),
        (0x5e00_6000, [0x5942_f54c_d2e5_8930, 0xdb97_09f3_b5bf_f9a9]),
    ] {
        let mut regs = Registers::default();
        regs.simd[..3].copy_from_slice(&[d, n, m]);
        step(&mut regs, decode(word).unwrap());
        assert_eq!(regs.simd[..3], [expected, n, m], "{word:#x}");
    }
    assert!(decode(0x5e29_2820).is_none()); // Reserved SHA256SU0 encoding.
}

#[test]
fn sha512_matches_aarch64_with_distinct_and_overlapping_operands() {
    // Recorded on AArch64. Each pair lists the low and high 64-bit halves.
    let d = [0x0d7f_73a0_f9b3_29e7, 0xbdc9_e8d8_826b_4685];
    let n = [0xc7e0_af5b_9a87_be91, 0xa75e_cdf8_937f_6d9e];
    let m = [0x837f_933f_a2df_a388, 0xc0c7_87c6_5211_3dd3];
    for (word, expected) in [
        (0xce62_8020, [0xcf7f_b345_e5d6_bfd7, 0x00b5_b404_2ce3_8225]), // SHA512H
        (0xce62_8420, [0xd04b_7a4d_b2cb_4ba6, 0x3bb9_df65_1b23_2e29]), // SHA512H2
        (0xcec0_8020, [0x67a2_21f6_2266_4870, 0x3182_5f34_a457_9e10]), // SHA512SU0
        (0xce62_8820, [0x5cc7_c77e_4c4f_6693, 0x546a_30b7_7486_0784]), // SHA512SU1
        (0xce60_8000, [0x28b3_b18a_8f6c_7024, 0x7309_f74f_9e19_14cd]),
        (0xce60_8400, [0x8b90_6432_da70_d6b9, 0xaff6_8ed4_56d0_886c]),
        (0xcec0_8000, [0x67a2_21f6_2266_4870, 0x1f72_211d_203e_880e]),
        (0xce60_8800, [0x29f1_68a8_9371_f077, 0xfffc_a88f_511f_1684]),
    ] {
        let mut regs = Registers::default();
        regs.simd[..3].copy_from_slice(&[d, n, m]);
        step(&mut regs, decode(word).unwrap());
        assert_eq!(regs.simd[..3], [expected, n, m], "{word:#x}");
    }
}

#[test]
fn sha1_matches_aarch64_with_distinct_and_overlapping_operands() {
    // Recorded on AArch64. Each pair lists the low and high 64-bit halves.
    let d = [0x0d7f_73a0_f9b3_29e7, 0xbdc9_e8d8_826b_4685];
    let n = [0xc7e0_af5b_9a87_be91, 0xa75e_cdf8_937f_6d9e];
    let m = [0x837f_933f_a2df_a388, 0xc0c7_87c6_5211_3dd3];
    for (word, expected) in [
        (0x5e02_0020, [0x722d_804b_3746_3894, 0x092e_1a7c_f6ec_823e]), // SHA1C
        (0x5e02_2020, [0x5098_cced_c18d_ccd4, 0x004e_0066_3af1_3eff]), // SHA1M
        (0x5e02_1020, [0x1430_3a8d_6315_3db9, 0x69aa_9f45_63c8_3495]), // SHA1P
        (0x5e28_0820, [0x0000_0000_66a1_efa4, 0x0000_0000_0000_0000]), // SHA1H
        (0x5e02_3020, [0x33c9_0847_d907_ccea, 0xbaee_c045_4afd_c5c7]), // SHA1SU0
        (0x5e28_1820, [0x3c00_3c7d_7ca7_0d78, 0x82dd_cb41_4a6b_16fa]), // SHA1SU1
        (0x5e00_0000, [0x9247_5dd7_0902_4b1b, 0x76ad_d6e9_c964_0804]),
        (0x5e00_2000, [0x70b7_c9d9_5610_9b41, 0x6dcd_bcd3_cd68_c4c4]),
        (0x5e00_1000, [0xc64e_2f20_3ca8_225e, 0x972a_5bb2_763f_ba53]),
        (0x5e28_0800, [0x0000_0000_fe6c_ca79, 0x0000_0000_0000_0000]),
        (0x5e00_3000, [0xbdc9_e8d8_826b_4685, 0x0d7f_73a0_f9b3_29e7]),
        (0x5e28_1800, [0x1e28_6a4b_e998_b48f, 0xa8a2_b8ae_7f45_5cba]),
    ] {
        let mut regs = Registers::default();
        regs.simd[..3].copy_from_slice(&[d, n, m]);
        step(&mut regs, decode(word).unwrap());
        assert_eq!(regs.simd[..3], [expected, n, m], "{word:#x}");
    }
}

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
fn variable_shifts_round_the_signed_low_byte_count_and_saturate_only_left() {
    const QC: u32 = 1 << 27;
    for (word, value, shift, expected, flags) in [
        (0x5ee2_5420, -3i64 as u64, 0x12ff, u64::MAX, 0), // SRSHL D, -3 / 2
        (0x7ee2_5420, u64::MAX, 0xc0, 1, 0),              // URSHL D, right by 64
        (0x7ee2_5c20, u64::MAX, 0x80, 0, 0),              // UQRSHL D, right by 128
        (0x5ee2_4c20, u64::MAX, 63, 1 << 63, 0),          // SQSHL D
        (0x5ee2_4c20, u64::MAX, 64, 1 << 63, QC),
        (0x7ee2_4c20, 1, 127, u64::MAX, QC),            // UQSHL D
        (0x5e22_5c20, 0x7f, 0xff, 64, 0),               // SQRSHL B
        (0x5e62_5c20, 0x8000, 0x0101, 0x8000, QC),      // SQRSHL H
        (0x7ea2_5c20, 0x8000_0000, 1, 0xffff_ffff, QC), // UQRSHL S
        (0x7ea2_5c20, 0, 127, 0, 0),
    ] {
        let mut regs = Registers::default();
        regs.simd[1] = [value, u64::MAX];
        regs.simd[2] = [shift, 1];
        regs.fpsr = 4;
        step(&mut regs, decode(word).unwrap());
        assert_eq!(regs.simd[0], [expected, 0], "{word:#x}");
        assert_eq!(regs.fpsr, flags | 4, "{word:#x}");
    }
    assert!(decode(0x5ea2_5420).is_none()); // SRSHL has only the D scalar form.
    assert!(decode(0x0ee2_4c20).is_none()); // No 1D vector encoding.
}

#[test]
fn saturating_shifts_ignore_unused_lanes_and_preserve_sticky_qc() {
    let mut regs = Registers::default();
    regs.simd[0] = [0x0001_7fff_8000_ffff, u64::MAX];
    step(&mut regs, decode(0x2f10_6400).unwrap()); // SQSHLU v0.4h, v0.4h, #0
    assert_eq!(regs.simd[0], [0x0001_7fff_0000_0000, 0]);
    assert_eq!(regs.fpsr, 1 << 27);
    regs.simd[1] = [1, 0];
    step(&mut regs, decode(0x7f7f_7420).unwrap()); // UQSHL d0, d1, #63
    assert_eq!(regs.simd[0], [1 << 63, 0]);
    assert_eq!(regs.fpsr, 1 << 27);
    regs.fpsr = 0;
    regs.simd[1] = [0x0000_0000_8000_0001, 0x7fff_ffff_0000_0002];
    regs.simd[2] = [0x0000_0001_0000_00ff, 1 << 32];
    step(&mut regs, decode(0x0ea2_5c20).unwrap()); // SQRSHL v0.2s, v1.2s, v2.2s
    assert_eq!(regs.simd[0], [0xc000_0001, 0]);
    assert_eq!(regs.fpsr, 0);
    step(&mut regs, decode(0x4ea2_5c20).unwrap()); // SQRSHL v0.4s, v1.4s, v2.4s
    assert_eq!(regs.simd[0], [0xc000_0001, 0x7fff_ffff_0000_0002]);
    assert_eq!(regs.fpsr, 1 << 27);
    assert!(decode(0x0f40_7420).is_none()); // No SQSHL v0.1d.
    assert!(decode(0x5f08_6420).is_none()); // SQSHLU requires U=1.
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

#[test]
fn polynomial_multiply_keeps_byte_lanes_independent_when_registers_alias() {
    let mut regs = Registers::default();
    regs.simd[1] = [0x0080_ff03, 0x8001];
    regs.simd[2] = [0x0007_ff03, 0x8003];
    regs.fpsr = 1 << 27;
    for (word, expected) in [
        (0x2e22_9c20, [0x0080_5505, 0]),      // PMUL v0.8b
        (0x6e22_9c20, [0x0080_5505, 3]),      // PMUL v0.16b
        (0x0e22_e020, [0x0380_5555_0005, 0]), // PMULL
    ] {
        step(&mut regs, decode(word).unwrap());
        assert_eq!(regs.simd[0], expected);
    }
    step(&mut regs, decode(0x4e22_e021).unwrap()); // PMULL2 v1.8h, v1.16b, v2.16b
    assert_eq!(regs.simd[1], [0x4000_0003, 0]);
    assert_eq!(regs.fpsr, 1 << 27);
    assert!(decode(0x0e62_e020).is_none()); // Reserved 16-bit inputs.
    assert!(decode(0x0ee2_e020).is_none()); // Unadvertised 64-bit inputs.
}

#[test]
fn doubles_and_saturates_product_before_accumulating() {
    let mut regs = Registers::default();
    regs.simd[0] = [0xffff_ffff, 0];
    regs.simd[1] = [0x8000, 0];
    regs.simd[2] = [0x8000, 0];
    step(&mut regs, decode(0x5e62_9020).unwrap()); // SQDMLAL s0, h1, h2
    assert_eq!(regs.simd[0], [0x7fff_fffe, 0]);
    assert_eq!(regs.fpsr, 1 << 27);

    regs.fpsr = 0;
    regs.simd[0] = [0x8000_0000, 0];
    regs.simd[1][1] = 0xffff_0003_0002_0001;
    regs.simd[2][1] = 2 << 48;
    step(&mut regs, decode(0x4f72_7820).unwrap()); // SQDMLSL2 v0.4s, v1.8h, v2.h[7]
    assert_eq!(regs.simd[0], [0xffff_fff8_8000_0000, 0x0000_0004_ffff_fff4]);
    assert_eq!(regs.fpsr, 1 << 27);
    assert!(decode(0x5e22_9020).is_none()); // No byte operand.
}

#[test]
fn signed_saturation_uses_the_correct_sign_for_each_operand() {
    const QC: u32 = 1 << 27;
    for (word, previous, source, result, flags) in [
        (0x5ee0_7820, 0, 1 << 63, i64::MAX as u64, QC), // SQABS D
        (0x7e20_7820, 0, 0x80, 0x7f, QC),               // SQNEG B
        (0x5e20_3820, 0x80, 0xff, 0x7f, 0),             // SUQADD B
        (0x5e20_3820, 0x81, 0xff, 0x7f, QC),
        (0x7ee0_3820, u64::MAX, u64::MAX, u64::MAX - 1, 0), // USQADD D
        (0x7ee0_3820, 0, u64::MAX, 0, QC),
    ] {
        let mut regs = Registers::default();
        regs.simd[0] = [previous, u64::MAX];
        regs.simd[1] = [source, 0];
        step(&mut regs, decode(word).unwrap());
        assert_eq!(regs.simd[0], [result, 0], "{word:#x}");
        assert_eq!(regs.fpsr, flags, "{word:#x}");
    }
}

#[test]
fn signed_pairwise_extrema_and_bit_counts_are_lane_local() {
    let mut regs = Registers::default();
    regs.simd[1] = [0xffff_ffff_0000_0001, u64::MAX];
    regs.simd[2] = [0x8000_0000_7fff_ffff, 0];
    step(&mut regs, decode(0x0ea2_a420).unwrap()); // SMAXP
    assert_eq!(regs.simd[0], [0x7fff_ffff_0000_0001, 0]);
    step(&mut regs, decode(0x0ea2_ac20).unwrap()); // SMINP
    assert_eq!(regs.simd[0], [0x8000_0000_ffff_ffff, 0]);
    regs.simd[1][0] = 0xff00_807f_12f0_0102;
    step(&mut regs, decode(0x2e60_5820).unwrap()); // RBIT
    assert_eq!(regs.simd[0], [0xff00_01fe_480f_8040, 0]);
    step(&mut regs, decode(0x0e20_4820).unwrap()); // CLS
    assert_eq!(regs.simd[0], [0x0707_0000_0203_0605, 0]);
}

#[test]
fn unsigned_estimates_keep_fixed_point_boundaries_and_flags() {
    let mut regs = Registers::default();
    regs.simd[1] = [0x4000_0000_3fff_ffff, 0xa000_0000_8000_0000];
    regs.fpsr = 1;
    step(&mut regs, decode(0x4ea1_c820).unwrap()); // URECPE
    assert_eq!(regs.simd[0], [u64::MAX, 0xcc80_0000_ff80_0000]);
    step(&mut regs, decode(0x6ea1_c820).unwrap()); // URSQRTE
    assert_eq!(regs.simd[0], [0xff80_0000_ffff_ffff, 0xa180_0000_b480_0000]);
    step(&mut regs, decode(0x2ea1_c820).unwrap());
    assert_eq!(regs.simd[0], [0xff80_0000_ffff_ffff, 0]);
    assert_eq!(regs.fpsr, 1);
    assert!(decode(0x6ee1_c820).is_none()); // No D form.
}

#[test]
fn duplicate_and_insert_ignore_unused_index_bits_but_ext_requires_zero_size() {
    let mut regs = Registers::default();
    regs.x[1] = 0x1234;
    regs.simd[1] = [0x1234_5678, 0];
    step(&mut regs, decode(0x0e03_0c20).unwrap()); // DUP v0.8b, w1
    assert_eq!(regs.simd[0], [0x3434_3434_3434_3434, 0]);
    step(&mut regs, decode(0x6e04_0c20).unwrap()); // INS v0.s[0], v1.s[0]
    assert_eq!(regs.simd[0], [0x3434_3434_1234_5678, 0]);
    assert!(decode(0x2e00_0020).is_some());
    for word in [0x2e40_0020, 0x6e80_0020, 0x6ec0_0020, 0x2e00_4020] {
        assert!(decode(word).is_none(), "{word:#x}");
    }
}
