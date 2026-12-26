use super::{
    Arithmetic, INEXACT, INPUT_DENORMAL, INVALID, OVERFLOW, Registers, Size, Stop, UNDERFLOW,
    decode, step,
};

fn execute(word: u32, mode: u32, left: u64, right: u64, addend: u64) -> (u64, u32) {
    let mut regs = Registers::new(0, 0);
    regs.fpcr = mode;
    regs.simd[1][0] = left;
    regs.simd[2][0] = right;
    regs.simd[3][0] = addend;
    step(&mut regs, decode(word).unwrap()).unwrap();
    assert_eq!(regs.fpcr, mode);
    assert_eq!(regs.simd[0][1], 0);
    (regs.simd[0][0], regs.fpsr)
}

const UP: u32 = 1 << 22;
const DOWN: u32 = 2 << 22;
const ZERO: u32 = 3 << 22;
const FZ: u32 = 1 << 24;
const DN: u32 = 1 << 25;
const AHP: u32 = 1 << 26;

#[test]
fn directed_addition_handles_ties_cancellation_and_mixed_vector_lanes() {
    let one = 1.0_f64.to_bits();
    let half = 2.0_f64.powi(-53).to_bits();
    for mode in [0, UP, DOWN, ZERO] {
        let increment = u64::from(mode == UP);
        assert_eq!(
            execute(0x1e62_2820, mode, one, half, 0),
            (one + increment, INEXACT)
        );
        let zero = if mode == DOWN {
            (-0.0_f64).to_bits()
        } else {
            0
        };
        assert_eq!(execute(0x1e62_3820, mode, one, one, 0), (zero, 0));
        assert_eq!(
            execute(0x1f42_0c20, mode, one, one, (-1.0_f64).to_bits()),
            (zero, 0)
        );
        let pair = 0xbf80_0000_3f80_0000;
        let small = 0xb380_0000_3380_0000;
        let expected = pair + increment + (u64::from(mode == DOWN) << 32);
        assert_eq!(
            execute(0x0e22_d420, mode, pair, small, 0),
            (expected, INEXACT)
        );
    }
}

#[test]
fn directed_products_and_conversions_keep_exception_flags() {
    let two = 2.0_f64.to_bits();
    let max = f64::MAX.to_bits();
    assert_eq!(
        execute(0x1e62_0820, ZERO, max, two, 0),
        (max, OVERFLOW | INEXACT)
    );
    assert_eq!(
        execute(0x1e62_1820, UP, 1, two, 0),
        (1, UNDERFLOW | INEXACT)
    );
    assert_eq!(
        execute(0x1f42_0c20, UP, 1, 0.5_f64.to_bits(), 0),
        (1, UNDERFLOW | INEXACT)
    );
    assert_eq!(
        execute(0x1e61_c020, DOWN, two, 0, 0),
        (2.0_f64.sqrt().to_bits() - 1, INEXACT)
    );
    let input = (1.0 + 2.0_f64.powi(-24)).to_bits();
    assert_eq!(
        execute(0x1e62_4020, UP, input, 0, 0),
        (0x3f80_0001, INEXACT)
    );
    let mut regs = Registers::new(0, 0);
    regs.x[4] = u64::MAX;
    regs.fpcr = ZERO;
    step(&mut regs, decode(0x9e63_0080).unwrap()).unwrap(); // ucvtf d0, x4
    assert_eq!(regs.simd[0][0], 2.0_f64.powi(64).to_bits() - 1);
    assert_eq!(regs.fpsr, INEXACT);
}

#[test]
fn only_current_mode_integral_rounding_uses_fpcr() {
    let value = 1.25_f64.to_bits();
    let two = 2.0_f64.to_bits();
    assert_eq!(execute(0x1e67_c020, UP, value, 0, 0), (two, 0)); // frinti
    assert_eq!(execute(0x1e67_4020, UP, value, 0, 0), (two, INEXACT)); // frintx
    assert_eq!(
        execute(0x1e64_4020, UP, value, 0, 0),
        (1.0_f64.to_bits(), 0)
    ); // frintn
}

#[test]
fn unsupported_fpcr_controls_still_trap_before_mutating_registers() {
    let mut regs = Registers::new(0, 0);
    regs.fpcr = UP | (1 << 8); // IOE, trapping invalid operations.
    let before = regs.clone();
    let word = 0x1e62_2820;
    assert!(matches!(step(&mut regs, decode(word).unwrap()), Err(Stop::Illegal(w)) if w == word));
    assert_eq!(regs, before);
}

#[test]
fn flush_to_zero_distinguishes_input_denormals_from_tiny_results() {
    let fadd = 0x1e22_2820; // FADD s0, s1, s2
    assert_eq!(
        execute(fadd, FZ, 0x3f80_0000, 0x4000_0000, 0),
        (0x4040_0000, 0)
    );
    assert_eq!(
        execute(fadd, FZ, 0x8000_0001, 0x807f_ffff, 0),
        (0x8000_0000, INPUT_DENORMAL)
    );
    assert_eq!(
        execute(fadd, FZ, 0x0080_0000, 0x8080_0001, 0),
        (0x8000_0000, UNDERFLOW)
    );
    // Just below the smallest normal single. Even upward rounding flushes.
    let tiny = 0x380f_ffff_ffff_ffff;
    assert_eq!(
        execute(0x1e62_4020, UP, tiny, 0, 0),
        (0x0080_0000, UNDERFLOW | INEXACT)
    );
    assert_eq!(execute(0x1e62_4020, FZ | UP, tiny, 0, 0), (0, UNDERFLOW));
    // FADD v0.2s. The first lane raises IDC and the second raises UFC.
    assert_eq!(
        execute(
            0x0e22_d420,
            FZ,
            0x0080_0000_0000_0001,
            0x8080_0001_0000_0000,
            0
        ),
        (1 << 63, INPUT_DENORMAL | UNDERFLOW)
    );
}

#[test]
fn default_nan_preserves_exceptions_and_respects_operation_order() {
    let qnan = 0xffca_5678;
    let snan = 0xff81_0001;
    let canonical = 0x7fc0_0000;
    assert_eq!(execute(0x1e22_2820, DN, qnan, 0, 0), (canonical, 0));
    assert_eq!(
        execute(0x1e22_2820, DN | FZ, snan, 1, 0),
        (canonical, INVALID | INPUT_DENORMAL)
    );
    // FNMUL negates the result. FABS only changes the sign of the raw bits.
    assert_eq!(execute(0x1e22_8820, DN, qnan, 0, 0), (0xffc0_0000, 0));
    assert_eq!(execute(0x1e20_c020, DN, snan, 0, 0), (0x7f81_0001, 0));
}

#[test]
fn scalar_half_conversion_rounds_once_and_obeys_alternative_half() {
    let to_half = 0x1e63_c020; // FCVT h0, d1
    let from_half = 0x1ee2_4020; // FCVT s0, h1
    // The second value would become the midpoint if first converted to f32.
    let midpoint = 0x3ff0_0200_0000_0000;
    assert_eq!(execute(to_half, 0, midpoint, 0, 0), (0x3c00, INEXACT));
    assert_eq!(execute(to_half, 0, midpoint + 1, 0, 0), (0x3c01, INEXACT));
    assert_eq!(execute(to_half, UP, 1, 0, 0), (1, UNDERFLOW | INEXACT));
    assert_eq!(execute(to_half, FZ | UP, 1, 0, 0), (0, INPUT_DENORMAL));
    assert_eq!(execute(from_half, FZ, 0x8001, 0, 0), (0xb380_0000, 0));
    assert_eq!(execute(from_half, DN, 0xfc01, 0, 0), (0x7fc0_0000, INVALID));
    assert_eq!(execute(from_half, AHP, 0x7c00, 0, 0), (0x4780_0000, 0));
    assert_eq!(execute(from_half, AHP, 0xffff, 0, 0), (0xc7ff_e000, 0));
    let big = 131072.0f64.to_bits();
    assert_eq!(
        execute(to_half, ZERO, big, 0, 0),
        (0x7bff, OVERFLOW | INEXACT)
    );
    assert_eq!(execute(to_half, AHP, big, 0, 0), (0x7fff, INVALID));
    assert_eq!(
        execute(to_half, AHP | DN, (-f64::NAN).to_bits(), 0, 0),
        (0x8000, INVALID)
    );
}

#[test]
fn vector_precision_conversions_preserve_the_correct_half_when_registers_alias() {
    let mut regs = Registers::default();
    regs.simd[0] = [0x4000_0000_3f80_0000, 0x8000_0000_7f80_0000];
    step(&mut regs, decode(0x4e21_6800).unwrap()).unwrap(); // FCVTN2 v0.8h, v0.4s
    assert_eq!(regs.simd[0], [0x4000_0000_3f80_0000, 0x8000_7c00_4000_3c00]);
    step(&mut regs, decode(0x4e21_7800).unwrap()).unwrap(); // FCVTL2 v0.4s, v0.8h
    assert_eq!(regs.simd[0], [0x4000_0000_3f80_0000, 0x8000_0000_7f80_0000]);
    regs.simd[1] = [1.0_f64.to_bits() + 1, f64::MAX.to_bits()];
    regs.fpcr = DOWN;
    step(&mut regs, decode(0x6e61_6820).unwrap()).unwrap(); // FCVTXN2 v0.4s, v1.2d
    assert_eq!(regs.simd[0], [0x4000_0000_3f80_0000, 0x7f7f_ffff_3f80_0001]);
    assert_eq!(regs.fpsr, OVERFLOW | INEXACT);
    assert!(decode(0x1ee2_2820).is_none()); // No FP16 arithmetic extension.
    assert!(decode(0x2e21_6820).is_none()); // No round-to-odd conversion to half.
}

#[test]
fn fused_multiply_add_rounds_once_and_reports_exceptions() {
    let fp = Arithmetic::new(Size::Double, 0).unwrap();
    let delta = 2.0_f64.powi(-27);
    assert_eq!(
        super::fused_multiply_add(
            fp,
            (1.0 + delta).to_bits(),
            (1.0 - delta).to_bits(),
            (-1.0_f64).to_bits()
        ),
        ((-delta * delta).to_bits(), 0)
    );
    assert_eq!(
        super::fused_multiply_add(
            fp,
            1.0_f64.to_bits(),
            1.0_f64.to_bits(),
            f64::MIN_POSITIVE.to_bits()
        ),
        (1.0_f64.to_bits(), INEXACT)
    );
    assert_eq!(
        super::fused_multiply_add(fp, 1, 0.5_f64.to_bits(), 0),
        (0, UNDERFLOW | INEXACT)
    );
    assert_eq!(
        super::fused_multiply_add(fp, 0, f64::INFINITY.to_bits(), f64::NAN.to_bits()),
        (f64::NAN.to_bits(), INVALID)
    );
}

#[test]
fn scalar_fixed_point_uses_the_encoded_width_and_clears_the_upper_lanes() {
    // Q must be set for scalar forms. Only S and D are available here.
    for (word, input, result, flags) in [
        (0x5f3f_fc20, 0x3f80_0000, 2, 0),                 // FCVTZS S, #1
        (0x7f3f_fc20, 0x3f80_0000, 2, 0),                 // FCVTZU S, #1
        (0x5f38_e420, 0x100, 0x3f80_0000, 0),             // SCVTF S, #8
        (0x7f38_e420, 0x100, 0x3f80_0000, 0),             // UCVTF S, #8
        (0x5f20_fc20, 0x3f00_0000, 0x7fff_ffff, INVALID), // FCVTZS S, #32
        (0x7f20_fc20, 0x3f00_0000, 0x8000_0000, 0),       // FCVTZU S, #32
        (0x5f20_e420, 0x8000_0000, 0xbf00_0000, 0),       // SCVTF S, #32
        (0x7f20_e420, 0x8000_0000, 0x3f00_0000, 0),       // UCVTF S, #32
    ] {
        assert_eq!(
            execute(word, 0, input | 0xffff_ffff_0000_0000, 0, 0),
            (result, flags)
        );
    }
    assert!(super::decode_simd_fixed(0x1f20_fc20).is_none()); // Q=0 is a different instruction class.
    assert!(decode(0x5f1f_fc20).is_none()); // No scalar FP16 extension.
    assert!(decode(0x0f40_fc20).is_none()); // No one-lane D vector.
}

#[test]
fn estimates_use_arm_midpoints_and_raise_the_expected_exceptions() {
    let reciprocal = 0x5ea1_d820; // FRECPE s0, s1
    assert_eq!(execute(reciprocal, 0, 0x3f80_0000, 0, 0), (0x3f7f_8000, 0));
    assert_eq!(execute(reciprocal, 0, 0x0020_0000, 0, 0), (0x7f7f_8000, 0));
    assert_eq!(
        execute(reciprocal, ZERO, 0x001f_ffff, 0, 0),
        (0x7f7f_ffff, OVERFLOW | INEXACT)
    );
    assert_eq!(
        execute(reciprocal, FZ, 0xff7f_ffff, 0, 0),
        (0x8000_0000, UNDERFLOW)
    );
    assert_eq!(
        execute(reciprocal, FZ, 0x8000_0001, 0, 0),
        (0xff80_0000, INPUT_DENORMAL | super::DIVIDE_BY_ZERO)
    );
    let root = 0x7ea1_d820; // FRSQRTE s0, s1
    assert_eq!(execute(root, 0, 0x3f00_0000, 0, 0), (0x3fb4_8000, 0));
    assert_eq!(execute(root, 0, 0x3f80_0000, 0, 0), (0x3f7f_8000, 0));
    assert_eq!(execute(root, 0, 0xff80_0000, 0, 0), (0x7fc0_0000, INVALID));
    assert_eq!(execute(0x5ea1_f820, 0, 0x8000_0000, 0, 0), (0xff00_0000, 0)); // FRECPX
}

#[test]
fn simd_float_special_cases_use_one_rounding_and_clear_unused_lanes() {
    let neg_inf = 0xff80_0000;
    // Zero times infinity has architecturally defined results here.
    assert_eq!(execute(0x5e22_dc20, 0, 0, neg_inf, 0), (0xc000_0000, 0)); // FMULX
    assert_eq!(execute(0x5e22_fc20, 0, 0, neg_inf, 0), (0x4000_0000, 0)); // FRECPS
    assert_eq!(execute(0x5ea2_fc20, 0, 0, neg_inf, 0), (0x3fc0_0000, 0)); // FRSQRTS
    // The product overflows before halving if these operations are split.
    assert_eq!(
        execute(0x5ea2_fc20, 0, 0x7f7f_ffff, 0x4000_0000, 0),
        (0xff7f_ffff, INEXACT)
    );
    assert_eq!(execute(0x7e22_ec20, 0, neg_inf, 0, 0), (0xffff_ffff, 0)); // FACGE
    assert_eq!(execute(0x7e22_ec20, 0, 0x7fc0_0001, 0, 0), (0, INVALID));
    assert_eq!(
        execute(0x7e30_c820, 0, 0x7fc0_0000_3f80_0000, 0, 0),
        (0x3f80_0000, 0)
    ); // FMAXNMP
    assert_eq!(
        execute(0x7eb0_f820, 0, 0x8000_0000_0000_0000, 0, 0),
        (0x8000_0000, 0)
    ); // FMINP
}
