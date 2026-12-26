//! ARM's reciprocal estimates are defined by a small quantized table,
//! independent of the host's hardware estimate and rounding mode.
use super::{Arithmetic, DIVIDE_BY_ZERO, INEXACT, INVALID, OVERFLOW, propagate_nan, rounded_fused};

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Reciprocal,
    ReciprocalRoot,
    Exponent,
}

// Evaluate at the midpoint of the selected interval. Both tables
// return a 9-bit significand including the implicit leading one.
fn reciprocal(top: u64) -> u64 {
    ((1_u64 << 18) + top) / (2 * top + 1)
}

fn reciprocal_root(top: u64, odd_exponent: bool) -> u64 {
    let index = top >> 1;
    let twice = ((1_u64 << (28 - u32::from(odd_exponent))) / (2 * index + 1)).isqrt();
    twice.div_ceil(2)
}

// URECPE and URSQRTE take unsigned fixed-point lanes. FPCR and FPSR do
// not participate even when the input is too small for an estimate.
pub(in super::super) fn unsigned_estimate(bits: u64, root: bool) -> u64 {
    let estimate = if bits >= 1 << 31 {
        if root {
            reciprocal_root(bits >> 23, true)
        } else {
            reciprocal(bits >> 23)
        }
    } else if root && bits >= 1 << 30 {
        reciprocal_root(bits >> 22, false)
    } else {
        return u64::from(u32::MAX);
    };
    estimate << 23
}

pub(super) fn estimate(fp: Arithmetic, bits: u64, kind: Kind) -> (u64, u32) {
    let size = fp.size;
    fp.evaluate([bits], |[bits]| {
        if let Some(nan) = propagate_nan(size, bits, 0) {
            return nan;
        }
        let sign = bits & size.sign_bit();
        let magnitude = size.absolute(bits);
        let fraction = size.fraction_bits();
        if matches!(kind, Kind::Exponent) {
            let exponent = (magnitude >> fraction).max(1);
            return (sign | (size.infinity() - (exponent << fraction)), 0);
        }
        if magnitude == 0 {
            return (sign | size.infinity(), DIVIDE_BY_ZERO);
        }
        let root = matches!(kind, Kind::ReciprocalRoot);
        if root && sign != 0 {
            return (size.infinity() | size.quiet_bit(), INVALID);
        }
        if magnitude == size.infinity() {
            return (sign, 0);
        }

        let (sig, power) = size.significand(magnitude);
        let top = (sig << sig.leading_zeros()) >> (64 - 9);
        let n = power + sig.ilog2() as i32;
        let bias = (1_i32 << (size.exponent_bits() - 1)) - 1;
        let (estimate, exponent) = if root {
            (reciprocal_root(top, n & 1 != 0), bias - (n >> 1) - 1)
        } else {
            (reciprocal(top), bias - n - 1)
        };
        if exponent > 2 * bias {
            let finite = !fp.mode.overflow_to_infinity(sign != 0);
            return (
                sign | (size.infinity() - u64::from(finite)),
                OVERFLOW | INEXACT,
            );
        }
        let mantissa = estimate << (fraction - 8);
        let value = if exponent <= 0 {
            mantissa >> (1 - exponent)
        } else {
            (((exponent - 1) as u64) << fraction) + mantissa
        };
        (sign | value, 0)
    })
}

pub(super) fn step(fp: Arithmetic, left: u64, right: u64, root: bool) -> (u64, u32) {
    let size = fp.size;
    fp.evaluate([left, right], |[mut left, mut right]| {
        let a = size.absolute(left);
        let b = size.absolute(right);
        let constant = size.from_f64(if root { 1.5 } else { 2.0 });
        if (a == 0 && b == size.infinity()) || (b == 0 && a == size.infinity()) {
            return (constant, 0);
        }
        if root {
            // Compute (3 - a*b)/2 with one rounding and no intermediate
            // overflow. Halve one operand exactly. If both are too tiny
            // to halve, only the sign of a nonzero residual matters.
            let unit = 1 << size.fraction_bits();
            if (2 * unit..size.infinity()).contains(&a) {
                left -= unit;
            } else if (2 * unit..size.infinity()).contains(&b) {
                right -= unit;
            }
        }
        rounded_fused(fp, left ^ size.sign_bit(), right, constant)
    })
}
