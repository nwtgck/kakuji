//! Keep the host's rounding mode unchanged. For directed rounding, the
//! nearest result and the sign of its exact residual select adjacent values.
use super::{INEXACT, OVERFLOW, Rounding, Size, Term, residual_sign};
use std::cmp::Ordering;

#[derive(Clone, Copy)]
pub(super) struct Arithmetic {
    pub(super) size: Size,
    pub(super) mode: Rounding,
}

impl Arithmetic {
    pub(super) fn new(size: Size, fpcr: u32) -> Option<Self> {
        let mode = match fpcr {
            0 => Rounding::Even,
            0x400000 => Rounding::Up,
            0x800000 => Rounding::Down,
            0xc00000 => Rounding::Zero,
            _ => return None,
        };
        Some(Self { size, mode })
    }

    // Compare exact and rounded magnitudes only for inexact directed
    // operations. Encodings of positive finite numbers are consecutive.
    pub(super) fn adjust(
        self,
        nearest: (u64, u32),
        compare: impl FnOnce(Term) -> Ordering,
    ) -> (u64, u32) {
        let (bits, mut flags) = nearest;
        if flags & INEXACT == 0 || matches!(self.mode, Rounding::Even) {
            return nearest;
        }
        let size = self.size;
        let sign = bits & size.sign_bit();
        let magnitude = size.absolute(bits);
        let outward = match self.mode {
            Rounding::Up => sign == 0,
            Rounding::Down => sign != 0,
            Rounding::Zero => false,
            Rounding::Even | Rounding::Away => unreachable!("Expected directed rounding"),
        };
        // For infinity produced by finite inputs, compare against the first
        // power of two beyond the largest finite value. An inward rounding
        // just below this threshold is inexact but does not overflow.
        let reference = if magnitude == size.infinity() {
            Term {
                significand: 1,
                exponent: 1 << (size.exponent_bits() - 1),
            }
        } else {
            Term::from_bits(size, magnitude)
        };
        let order = compare(reference);
        let adjusted = if magnitude == size.infinity() {
            if outward {
                magnitude
            } else {
                if order.is_lt() {
                    flags &= !OVERFLOW;
                }
                magnitude - 1
            }
        } else if outward && order.is_gt() {
            if magnitude + 1 == size.infinity() {
                flags |= OVERFLOW;
            }
            magnitude + 1
        } else if !outward && order.is_lt() {
            magnitude - 1
        } else {
            magnitude
        };
        (sign | adjusted, flags)
    }

    pub(super) fn sum(
        self,
        nearest: (u64, u32),
        first_sign: u64,
        second_sign: u64,
        terms: impl FnOnce() -> (Term, Term),
    ) -> (u64, u32) {
        let (bits, flags) = nearest;
        let sign = self.size.sign_bit();
        // Only cancellation changes the sign of an exact zero. Two zeros
        // of the same sign retain that sign in every mode.
        if matches!(self.mode, Rounding::Down)
            && flags == 0
            && self.size.absolute(bits) == 0
            && (first_sign ^ second_sign) & sign != 0
        {
            return (sign, 0);
        }
        self.adjust(nearest, |rounded| {
            let (mut a, mut b) = terms();
            if bits & sign != 0 {
                a.significand = -a.significand;
                b.significand = -b.significand;
            }
            residual_sign(a, b, rounded)
        })
    }
}

impl Term {
    pub(super) fn product(self, other: Self) -> Self {
        Self {
            significand: self.significand * other.significand,
            exponent: self.exponent + other.exponent,
        }
    }

    pub(super) fn compare_magnitude(self, other: Self) -> Ordering {
        self.top().cmp(&other.top()).then_with(|| {
            let normalize = |term: Self| {
                let value = term.significand.unsigned_abs();
                if value == 0 {
                    0
                } else {
                    value << value.leading_zeros()
                }
            };
            normalize(self).cmp(&normalize(other))
        })
    }
}
