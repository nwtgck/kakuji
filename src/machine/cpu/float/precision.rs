//! FCVT between floating-point formats. The base architecture includes
//! conversion to and from half precision even without FP16 arithmetic.
use super::super::vector::{lane, put_lane};
use super::{
    Arithmetic, INEXACT, INVALID, Instruction, OVERFLOW, Operation, Registers, Rounding, Size,
    Term, UNDERFLOW,
};

#[derive(Clone, Copy)]
enum Kind {
    FromHalf,
    ToHalf,
    Widen,
    Narrow,
    NarrowOdd,
}

#[derive(Clone, Copy)]
enum Lanes {
    Scalar,
    Vector { upper: bool },
}

#[derive(Clone, Copy)]
pub(super) struct Conversion {
    kind: Kind,
    lanes: Lanes,
    dst: usize,
    source: usize,
}

pub(super) fn decode(word: u32) -> Option<Instruction> {
    use Kind::*;
    use Size::*;
    // Size selects the single/double side of a half conversion and the
    // source precision otherwise. The vector forms never skip a width.
    let (kind, size, lanes) = match word & 0xffff_fc00 {
        0x1e23_c000 => (ToHalf, Single, Lanes::Scalar),
        0x1e63_c000 => (ToHalf, Double, Lanes::Scalar),
        0x1ee2_4000 => (FromHalf, Single, Lanes::Scalar),
        0x1ee2_c000 => (FromHalf, Double, Lanes::Scalar),
        0x1e22_c000 => (Widen, Single, Lanes::Scalar),
        0x1e62_4000 => (Narrow, Double, Lanes::Scalar),
        0x7e61_6800 => (NarrowOdd, Double, Lanes::Scalar),
        _ => {
            let vector = Lanes::Vector {
                upper: word & (1 << 30) != 0,
            };
            match word & 0xbfff_fc00 {
                0x0e21_6800 => (ToHalf, Single, vector),
                0x0e21_7800 => (FromHalf, Single, vector),
                0x0e61_6800 => (Narrow, Double, vector),
                0x0e61_7800 => (Widen, Single, vector),
                0x2e61_6800 => (NarrowOdd, Double, vector),
                _ => return None,
            }
        }
    };
    Some(Instruction {
        word,
        size,
        operation: Operation::ConvertPrecision(Conversion {
            kind,
            lanes,
            dst: (word & 31) as usize,
            source: ((word >> 5) & 31) as usize,
        }),
    })
}

impl Conversion {
    pub(super) fn execute(self, fp: Arithmetic, regs: &mut Registers) {
        let input = regs.simd[self.source];
        let convert = |bits| match self.kind {
            Kind::FromHalf => from_half(fp, bits),
            Kind::ToHalf => to_half(fp, bits),
            Kind::Widen | Kind::Narrow => convert_precision(fp, bits, false),
            Kind::NarrowOdd => convert_precision(fp, bits, true),
        };
        let Lanes::Vector { upper } = self.lanes else {
            let (value, flags) = convert(input[0]);
            regs.simd[self.dst] = [value, 0];
            regs.fpsr |= flags;
            return;
        };
        let (src, dst) = match self.kind {
            Kind::FromHalf => (16, 32),
            Kind::ToHalf => (32, 16),
            Kind::Widen => (32, 64),
            Kind::Narrow | Kind::NarrowOdd => (64, 32),
        };
        let count = 128 / core::cmp::max(src, dst);
        let mut result = [0; 2];
        let start_in = if upper && src < dst { count } else { 0 };
        let start_out = if upper && src > dst {
            result[0] = regs.simd[self.dst][0];
            count
        } else {
            0
        };
        for i in 0..count {
            let (value, flags) = convert(lane(input, start_in + i, src));
            put_lane(&mut result, start_out + i, dst, value);
            regs.fpsr |= flags;
        }
        regs.simd[self.dst] = result;
    }
}

fn from_half(fp: Arithmetic, bits: u64) -> (u64, u32) {
    let target = fp.size;
    let sign = if bits & 0x8000 != 0 {
        target.sign_bit()
    } else {
        0
    };
    let mut exponent = (bits >> 10) & 31;
    let mut fraction = bits & 1023;
    let shift = target.fraction_bits() - 10;
    if exponent == 31 && !fp.alternative_half {
        if fraction == 0 {
            return (sign | target.infinity(), 0);
        }
        let flags = if fraction & 512 == 0 { INVALID } else { 0 };
        let result = sign | target.infinity() | target.quiet_bit() | (fraction << shift);
        return fp.output(result, flags);
    }
    // Every nonzero finite half, even a subnormal, is normal in the target.
    let bias = (1 << (target.exponent_bits() - 1)) - 1;
    if exponent == 0 {
        if fraction == 0 {
            return (sign, 0);
        }
        let n = 10 - fraction.ilog2();
        exponent = bias - 14 - u64::from(n);
        fraction = (fraction << n) & 1023;
    } else {
        exponent += bias - 15;
    }
    (
        sign | (exponent << target.fraction_bits()) | (fraction << shift),
        0,
    )
}

fn to_half(fp: Arithmetic, bits: u64) -> (u64, u32) {
    let source = fp.size;
    let sign = if bits & source.sign_bit() != 0 {
        0x8000
    } else {
        0
    };
    let mut flags = 0;
    let magnitude = source.absolute(fp.input(bits, &mut flags));
    if magnitude == 0 {
        return (sign, flags);
    }
    if magnitude >= source.infinity() {
        let nan = magnitude > source.infinity();
        if fp.alternative_half {
            return (sign | if nan { 0 } else { 0x7fff }, INVALID);
        }
        if !nan {
            return (sign | 0x7c00, 0);
        }
        let flags = if source.signaling_nan(bits) {
            INVALID
        } else {
            0
        };
        if fp.default_nan {
            return (0x7e00, flags);
        }
        let payload = (magnitude - source.infinity()) >> (source.fraction_bits() - 10);
        return (sign | 0x7e00 | payload, flags);
    }

    // Round the original significand once. Using f32 as an intermediate
    // for a double would change ties. The smallest half quantum is 2^-24.
    let (sig, power) = source.significand(magnitude);
    let exponent = power + sig.ilog2() as i32;
    let shift = exponent.max(-14) - 10 - power;
    let outward = fp.mode.overflow_to_infinity(sign != 0);
    let rounded = if shift <= 0 {
        sig << -shift
    } else {
        // sig is odd and at most 53 bits. Above 63 bits the quotient
        // stays zero and the discarded fraction is always below a tie.
        let shift = shift.min(63);
        flags |= INEXACT;
        if exponent < -14 {
            flags |= UNDERFLOW;
        }
        let retained = sig >> shift;
        let discarded = sig & ((1 << shift) - 1);
        let half = 1 << (shift - 1);
        let increment = match fp.mode {
            Rounding::Even => discarded > half || (discarded == half && retained & 1 == 1),
            Rounding::Away => discarded >= half,
            Rounding::Up | Rounding::Down | Rounding::Zero => outward,
        };
        retained + u64::from(increment)
    };
    // Include the leading one in the sum so a carry updates the exponent.
    let encoded = (((exponent.max(-14) + 14) as u64) << 10) + rounded;
    if fp.alternative_half {
        if encoded > 0x7fff {
            return (sign | 0x7fff, INVALID);
        }
    } else if encoded >= 0x7c00 {
        return (
            sign | if outward { 0x7c00 } else { 0x7bff },
            OVERFLOW | INEXACT,
        );
    }
    (sign | encoded, flags)
}

fn convert_precision(fp: Arithmetic, bits: u64, odd: bool) -> (u64, u32) {
    let source = fp.size;
    let target = match source {
        Size::Single => Size::Double,
        Size::Double => Size::Single,
    };
    let target_fp = Arithmetic {
        size: target,
        mode: if odd { Rounding::Zero } else { fp.mode },
        ..fp
    };
    let mut input_flags = 0;
    let bits = fp.input(bits, &mut input_flags);
    let magnitude = source.absolute(bits);
    if magnitude > source.infinity() {
        let sign = if bits & source.sign_bit() != 0 {
            target.sign_bit()
        } else {
            0
        };
        let payload = magnitude - source.infinity();
        let payload = match source {
            Size::Single => payload << (target.fraction_bits() - source.fraction_bits()),
            Size::Double => payload >> (source.fraction_bits() - target.fraction_bits()),
        };
        let flags = if source.signaling_nan(bits) {
            INVALID
        } else {
            0
        };
        return target_fp.output(
            sign | target.infinity() | target.quiet_bit() | payload,
            flags,
        );
    }
    let value = source.to_f64(bits);
    let result = target.from_f64(value);
    let flags = if target.to_f64(result) == value {
        0
    } else if target.absolute(result) == target.infinity() {
        OVERFLOW | INEXACT
    } else if value.abs() < target.to_f64(1 << target.fraction_bits()) {
        UNDERFLOW | INEXACT
    } else {
        INEXACT
    };
    let (mut bits, flags) = target_fp.adjust((result, flags), |rounded| {
        Term::from_bits(source, bits).compare_magnitude(rounded)
    });
    // FCVTXN truncates, then sets the low bit of an inexact result.
    if odd && flags & INEXACT != 0 {
        bits |= 1;
    }
    target_fp.output(bits, flags | input_flags)
}
