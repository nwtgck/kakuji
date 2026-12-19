use super::{
    Arithmetic, INEXACT, INVALID, OVERFLOW, Registers, Size, Stop, UNDERFLOW, decode, step,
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
    regs.fpcr = UP | (1 << 24);
    let before = regs.clone();
    let word = 0x1e62_2820;
    assert!(matches!(step(&mut regs, decode(word).unwrap()), Err(Stop::Illegal(w)) if w == word));
    assert_eq!(regs, before);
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
