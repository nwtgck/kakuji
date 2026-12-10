use std::cmp::Ordering;

use super::aarch64::condition_holds;
use super::{Registers, Stop};

const INVALID: u32 = 1 << 0;
const DIVIDE_BY_ZERO: u32 = 1 << 1;
const OVERFLOW: u32 = 1 << 2;
const UNDERFLOW: u32 = 1 << 3;
const INEXACT: u32 = 1 << 4;

#[derive(Clone, Copy)]
pub(super) enum Size {
    Single,
    Double,
}

impl Size {
    fn precision(self) -> u32 {
        match self {
            Self::Single => f32::MANTISSA_DIGITS,
            Self::Double => f64::MANTISSA_DIGITS,
        }
    }

    fn exponent_bits(self) -> u32 {
        match self {
            Self::Single => 8,
            Self::Double => 11,
        }
    }

    fn fraction_bits(self) -> u32 {
        self.precision() - 1
    }

    fn infinity(self) -> u64 {
        ((1 << self.exponent_bits()) - 1) << self.fraction_bits()
    }

    fn quiet_bit(self) -> u64 {
        1 << (self.fraction_bits() - 1)
    }

    fn sign_bit(self) -> u64 {
        1 << (self.fraction_bits() + self.exponent_bits())
    }

    fn absolute(self, bits: u64) -> u64 {
        bits & (self.sign_bit() - 1)
    }

    fn scalar(self, bits: u64) -> u64 {
        bits & (self.sign_bit() | (self.sign_bit() - 1))
    }

    fn compare(self, left: u64, right: u64) -> Option<Ordering> {
        match self {
            Self::Single => f32::from_bits(left as u32).partial_cmp(&f32::from_bits(right as u32)),
            Self::Double => f64::from_bits(left).partial_cmp(&f64::from_bits(right)),
        }
    }

    fn to_f64(self, bits: u64) -> f64 {
        match self {
            Self::Single => f64::from(f32::from_bits(bits as u32)),
            Self::Double => f64::from_bits(bits),
        }
    }

    fn from_f64(self, value: f64) -> u64 {
        match self {
            Self::Single => u64::from((value as f32).to_bits()),
            Self::Double => value.to_bits(),
        }
    }

    fn signaling_nan(self, bits: u64) -> bool {
        self.absolute(bits) > self.infinity() && bits & self.quiet_bit() == 0
    }

    pub(super) fn immediate(self, encoding: u64) -> u64 {
        let high_exponent = (encoding >> 6) & 1;
        let middle_exponent = high_exponent * ((1 << (self.exponent_bits() - 3)) - 1);
        let exponent = (1 - high_exponent) << (self.exponent_bits() - 1)
            | middle_exponent << 2
            | (encoding >> 4) & 3;
        (encoding >> 7) << (self.exponent_bits() + self.fraction_bits())
            | exponent << self.fraction_bits()
            | (encoding & 15) << (self.fraction_bits() - 4)
    }

    // Decompose a finite, nonzero magnitude into an odd significand times a power of two.
    fn significand(self, bits: u64) -> (u64, i32) {
        let fraction_bits = self.fraction_bits();
        let exponent = (bits >> fraction_bits) as i32;
        let bias = (1 << (self.exponent_bits() - 1)) - 1;
        let fraction = bits & ((1 << fraction_bits) - 1);
        let mantissa = if exponent == 0 {
            fraction
        } else {
            fraction | (1 << fraction_bits)
        };
        let trailing = mantissa.trailing_zeros();
        (
            mantissa >> trailing,
            exponent.max(1) - bias - fraction_bits as i32 + trailing as i32,
        )
    }
}

#[derive(Clone, Copy)]
enum Operation {
    Vector {
        dst: usize,
        first: usize,
        second: usize,
        elements: u32,
        operation: VectorOperation,
    },
    ConvertInt {
        dst: usize,
        source: usize,
        general: bool,
        wide: bool,
        unsigned: bool,
        fraction: u8,
    },
    Compare {
        first: usize,
        second: Option<usize>,
        signaling: bool,
        condition: Option<(u8, u8)>,
    },
    Immediate {
        dst: usize,
        bits: u64,
    },
    Binary {
        dst: usize,
        left: usize,
        right: usize,
        operation: Binary,
    },
    FusedMultiplyAdd {
        dst: usize,
        left: usize,
        right: usize,
        addend: usize,
        negate_addend: bool,
        negate_product: bool,
    },
    ConvertFloat {
        dst: usize,
        source: usize,
        general: bool,
        wide: bool,
        unsigned: bool,
        fraction: u8,
        rounding: Rounding,
    },
    ConvertPrecision {
        dst: usize,
        source: usize,
    },
    Select {
        dst: usize,
        first: usize,
        second: usize,
        condition: u8,
    },
    Round {
        dst: usize,
        source: usize,
        rounding: Rounding,
    },
    Sign {
        dst: usize,
        source: usize,
        negate: bool,
    },
}

#[derive(Clone, Copy)]
enum VectorOperation {
    ConvertInt { unsigned: bool },
    ConvertFloat { unsigned: bool },
    Binary(Binary),
    FusedMultiply { subtract: bool },
    Round(Rounding),
    Compare(VectorComparison),
}

#[derive(Clone, Copy)]
enum VectorComparison {
    Equal,
    AtLeast,
    Greater,
}

#[derive(Clone, Copy)]
enum Rounding {
    Even,
    Up,
    Down,
    Zero,
    Away,
    EvenExact,
}

impl Rounding {
    fn round(self, value: f64) -> f64 {
        match self {
            Self::Even | Self::EvenExact => value.round_ties_even(),
            Self::Up => value.ceil(),
            Self::Down => value.floor(),
            Self::Zero => value.trunc(),
            Self::Away => value.round(),
        }
    }
}

#[derive(Clone, Copy)]
enum Binary {
    Multiply,
    Divide,
    Add,
    Subtract,
    AbsoluteDifference,
    Extremum { minimum: bool, prefer_number: bool },
}

#[derive(Clone, Copy)]
pub(super) struct Instruction {
    word: u32,
    size: Size,
    operation: Operation,
}

pub(super) fn decode(word: u32) -> Option<Instruction> {
    if let Some(vector) = decode_vector(word) {
        return Some(vector);
    }
    let scalar_convert = word & 0xdfbf_fc00 == 0x5ea1_b800;
    let scalar_difference = word & 0xffa0_fc00 == 0x7ea0_d400;
    let size = match (word >> 22)
        & if scalar_convert || scalar_difference {
            1
        } else {
            3
        } {
        0 => Size::Single,
        1 => Size::Double,
        _ => return None,
    };
    let dst = (word & 31) as usize;
    let first = ((word >> 5) & 31) as usize;
    let second = ((word >> 16) & 31) as usize;
    let unsigned = match word >> 24 {
        0x5e | 0x7e => word & (1 << 29) != 0,
        _ => word & (1 << 16) != 0,
    };
    let fixed = word & 0x7fbe_0000;
    let fraction = if matches!(fixed, 0x1e02_0000 | 0x1e18_0000) {
        let bits = 64 - ((word >> 10) & 63) as u8;
        if word >> 31 == 0 && bits > 32 {
            return None;
        }
        bits
    } else {
        0
    };
    let operation = if word & 0xdfbf_fc00 == 0x5e21_d800 {
        Operation::ConvertInt {
            dst,
            source: first,
            general: false,
            wide: matches!(size, Size::Double),
            unsigned,
            fraction: 0,
        }
    } else if fixed == 0x1e02_0000 || word & 0x7fbe_fc00 == 0x1e22_0000 {
        Operation::ConvertInt {
            dst,
            source: first,
            general: true,
            wide: word >> 31 != 0,
            unsigned,
            fraction,
        }
    } else if matches!(word & 0xffff_fc00, 0x1e22_c000 | 0x1e62_4000) {
        Operation::ConvertPrecision { dst, source: first }
    } else if word & 0xffa0_fc07 == 0x1e20_2000 {
        let zero = word & 8 != 0;
        if zero && second != 0 {
            return None;
        }
        Operation::Compare {
            first,
            second: (!zero).then_some(second),
            signaling: word & 16 != 0,
            condition: None,
        }
    } else if word & 0xffa0_0c00 == 0x1e20_0400 {
        Operation::Compare {
            first,
            second: Some(second),
            signaling: word & 16 != 0,
            condition: Some((((word >> 12) & 15) as u8, (word & 15) as u8)),
        }
    } else if word & 0xffa0_1fe0 == 0x1e20_1000 {
        Operation::Immediate {
            dst,
            bits: size.immediate(u64::from((word >> 13) & 255)),
        }
    } else if word & 0xff80_0000 == 0x1f00_0000 {
        let negate_addend = word & (1 << 21) != 0;
        Operation::FusedMultiplyAdd {
            dst,
            left: first,
            right: second,
            addend: ((word >> 10) & 31) as usize,
            negate_addend,
            negate_product: negate_addend ^ (word & (1 << 15) != 0),
        }
    } else if scalar_difference || word & 0xffa0_0c00 == 0x1e20_0800 {
        let operation = if scalar_difference {
            Binary::AbsoluteDifference
        } else {
            match (word >> 12) & 15 {
                0 => Binary::Multiply,
                1 => Binary::Divide,
                2 => Binary::Add,
                3 => Binary::Subtract,
                kind @ 4..=7 => Binary::Extremum {
                    minimum: kind & 1 != 0,
                    prefer_number: kind >= 6,
                },
                _ => return None,
            }
        };
        Operation::Binary {
            dst,
            left: first,
            right: second,
            operation,
        }
    } else if scalar_convert || fixed == 0x1e18_0000 || word & 0x7fa2_fc00 == 0x1e20_0000 {
        let rounding = if scalar_convert || fixed == 0x1e18_0000 {
            Rounding::Zero
        } else {
            match ((word >> 19) & 3, word & (1 << 18) != 0) {
                (0, false) => Rounding::Even,
                (1, false) => Rounding::Up,
                (2, false) => Rounding::Down,
                (3, false) => Rounding::Zero,
                (0, true) => Rounding::Away,
                _ => return None,
            }
        };
        Operation::ConvertFloat {
            dst,
            source: first,
            general: !scalar_convert,
            wide: if scalar_convert {
                matches!(size, Size::Double)
            } else {
                word >> 31 != 0
            },
            unsigned,
            fraction,
            rounding,
        }
    } else if word & 0xffa0_0c00 == 0x1e20_0c00 {
        Operation::Select {
            dst,
            first,
            second,
            condition: ((word >> 12) & 15) as u8,
        }
    } else if word & 0xffbc_7c00 == 0x1e24_4000 {
        let rounding = match (word >> 15) & 7 {
            0 | 7 => Rounding::Even,
            1 => Rounding::Up,
            2 => Rounding::Down,
            3 => Rounding::Zero,
            4 => Rounding::Away,
            6 => Rounding::EvenExact,
            _ => return None,
        };
        Operation::Round {
            dst,
            source: first,
            rounding,
        }
    } else if matches!(word & 0xffbf_fc00, 0x1e20_c000 | 0x1e21_4000) {
        Operation::Sign {
            dst,
            source: first,
            negate: word & (1 << 16) != 0,
        }
    } else {
        return None;
    };
    Some(Instruction {
        word,
        size,
        operation,
    })
}

fn decode_vector(word: u32) -> Option<Instruction> {
    let unsigned = word & (1 << 29) != 0;
    let operation = match word & 0x9fbf_fc00 {
        0x0e21_d800 => VectorOperation::ConvertInt { unsigned },
        0x0ea1_b800 => VectorOperation::ConvertFloat { unsigned },
        0x0ea1_8800 if !unsigned => VectorOperation::Round(Rounding::Up),
        0x0e21_9800 if !unsigned => VectorOperation::Round(Rounding::Down),
        _ => match word & 0xbfa0_fc00 {
            0x0e20_d400 => VectorOperation::Binary(Binary::Add),
            0x0ea0_d400 => VectorOperation::Binary(Binary::Subtract),
            0x2e20_dc00 => VectorOperation::Binary(Binary::Multiply),
            0x2e20_fc00 => VectorOperation::Binary(Binary::Divide),
            0x2ea0_d400 => VectorOperation::Binary(Binary::AbsoluteDifference),
            0x0e20_cc00 | 0x0ea0_cc00 => VectorOperation::FusedMultiply {
                subtract: word & (1 << 23) != 0,
            },
            kind @ (0x0e20_f400 | 0x0ea0_f400 | 0x0e20_c400 | 0x0ea0_c400) => {
                VectorOperation::Binary(Binary::Extremum {
                    minimum: kind & (1 << 23) != 0,
                    prefer_number: kind & (1 << 12) == 0,
                })
            }
            0x0e20_e400 => VectorOperation::Compare(VectorComparison::Equal),
            0x2e20_e400 => VectorOperation::Compare(VectorComparison::AtLeast),
            0x2ea0_e400 => VectorOperation::Compare(VectorComparison::Greater),
            _ => return None,
        },
    };
    let full = word & (1 << 30) != 0;
    let (size, elements) = if word & (1 << 22) != 0 {
        if !full {
            return None;
        }
        (Size::Double, 2)
    } else {
        (Size::Single, if full { 4 } else { 2 })
    };
    Some(Instruction {
        word,
        size,
        operation: Operation::Vector {
            dst: (word & 31) as usize,
            first: ((word >> 5) & 31) as usize,
            second: ((word >> 16) & 31) as usize,
            elements,
            operation,
        },
    })
}

pub(super) fn step(regs: &mut Registers, instruction: Instruction) -> Result<(), Stop> {
    if regs.fpcr != 0 {
        return Err(Stop::Illegal(instruction.word));
    }
    let size = instruction.size;
    match instruction.operation {
        Operation::Vector {
            dst,
            first,
            second,
            elements,
            operation,
        } => {
            let first = regs.simd[first];
            let second = regs.simd[second];
            let (result, flags) =
                vector_operation(size, first, second, regs.simd[dst], elements, operation);
            regs.simd[dst] = result;
            regs.fpsr |= flags;
        }
        Operation::ConvertInt {
            dst,
            source,
            general,
            wide,
            unsigned,
            fraction,
        } => {
            let value = if general {
                regs.x.get(source).copied().unwrap_or(0)
            } else {
                regs.simd[source][0]
            };
            let (bits, flags) = convert_integer(size, value, wide, unsigned, fraction);
            regs.fpsr |= flags;
            regs.simd[dst] = [bits, 0];
        }
        Operation::Compare {
            first,
            second,
            signaling,
            condition,
        } => {
            if let Some((predicate, otherwise)) = condition
                && !condition_holds(regs.nzcv, predicate)
            {
                regs.nzcv = u32::from(otherwise) << 28;
                return Ok(());
            }
            let left = regs.simd[first][0];
            let right = second.map_or(0, |reg| regs.simd[reg][0]);
            regs.nzcv = match size.compare(left, right) {
                Some(Ordering::Less) => 0b1000,
                Some(Ordering::Equal) => 0b0110,
                Some(Ordering::Greater) => 0b0010,
                None => {
                    if signaling || size.signaling_nan(left) || size.signaling_nan(right) {
                        regs.fpsr |= INVALID;
                    }
                    0b0011
                }
            } << 28;
        }
        Operation::Immediate { dst, bits } => regs.simd[dst] = [bits, 0],
        Operation::Binary {
            dst,
            left,
            right,
            operation,
        } => {
            let left = regs.simd[left][0];
            let right = regs.simd[right][0];
            let (result, flags) = binary_operation(size, left, right, operation);
            regs.simd[dst] = [result, 0];
            regs.fpsr |= flags;
        }
        Operation::FusedMultiplyAdd {
            dst,
            left,
            right,
            addend,
            negate_addend,
            negate_product,
        } => {
            let sign = size.sign_bit();
            let left = regs.simd[left][0] ^ if negate_product { sign } else { 0 };
            let addend = regs.simd[addend][0] ^ if negate_addend { sign } else { 0 };
            let (result, flags) = fused_multiply_add(size, left, regs.simd[right][0], addend);
            regs.simd[dst] = [result, 0];
            regs.fpsr |= flags;
        }
        Operation::ConvertFloat {
            dst,
            source,
            general,
            wide,
            unsigned,
            fraction,
            rounding,
        } => {
            let (result, flags) = convert_to_integer(
                size,
                regs.simd[source][0],
                wide,
                unsigned,
                fraction,
                rounding,
            );
            regs.fpsr |= flags;
            if general {
                if let Some(target) = regs.x.get_mut(dst) {
                    *target = result;
                }
            } else {
                regs.simd[dst] = [result, 0];
            }
        }
        Operation::ConvertPrecision { dst, source } => {
            let (result, flags) = convert_precision(size, regs.simd[source][0]);
            regs.simd[dst] = [result, 0];
            regs.fpsr |= flags;
        }
        Operation::Select {
            dst,
            first,
            second,
            condition,
        } => {
            let source = if condition_holds(regs.nzcv, condition) {
                first
            } else {
                second
            };
            let bits = regs.simd[source][0];
            let mask = match size {
                Size::Single => u64::from(u32::MAX),
                Size::Double => u64::MAX,
            };
            regs.simd[dst] = [bits & mask, 0];
        }
        Operation::Round {
            dst,
            source,
            rounding,
        } => {
            let bits = regs.simd[source][0];
            let (result, flags) = round_float(size, bits, rounding);
            regs.simd[dst] = [result, 0];
            regs.fpsr |= flags;
        }
        Operation::Sign {
            dst,
            source,
            negate,
        } => {
            let raw = regs.simd[source][0];
            let sign = size.sign_bit();
            let magnitude = size.absolute(raw);
            let bits = if negate {
                magnitude | (raw ^ sign) & sign
            } else {
                magnitude
            };
            regs.simd[dst] = [bits, 0];
        }
    }
    Ok(())
}

fn vector_operation(
    size: Size,
    first: [u64; 2],
    second: [u64; 2],
    previous: [u64; 2],
    elements: u32,
    operation: VectorOperation,
) -> ([u64; 2], u32) {
    use super::vector::{lane, put_lane};

    let wide = matches!(size, Size::Double);
    let bits = if wide { 64 } else { 32 };
    let mut result = [0; 2];
    let mut flags = 0;
    for index in 0..elements {
        let left = lane(first, index, bits);
        let right = lane(second, index, bits);
        let (value, exceptions) = match operation {
            VectorOperation::ConvertInt { unsigned } => {
                convert_integer(size, left, wide, unsigned, 0)
            }
            VectorOperation::ConvertFloat { unsigned } => {
                convert_to_integer(size, left, wide, unsigned, 0, Rounding::Zero)
            }
            VectorOperation::Binary(operation) => binary_operation(size, left, right, operation),
            VectorOperation::FusedMultiply { subtract } => {
                let left = left ^ if subtract { size.sign_bit() } else { 0 };
                fused_multiply_add(size, left, right, lane(previous, index, bits))
            }
            VectorOperation::Round(rounding) => round_float(size, left, rounding),
            VectorOperation::Compare(comparison) => match size.compare(left, right) {
                Some(Ordering::Greater) if !matches!(comparison, VectorComparison::Equal) => {
                    (u64::MAX, 0)
                }
                Some(Ordering::Equal) if !matches!(comparison, VectorComparison::Greater) => {
                    (u64::MAX, 0)
                }
                Some(_) => (0, 0),
                None if !matches!(comparison, VectorComparison::Equal)
                    || size.signaling_nan(left)
                    || size.signaling_nan(right) =>
                {
                    (0, INVALID)
                }
                None => (0, 0),
            },
        };
        put_lane(&mut result, index, bits, value);
        flags |= exceptions;
    }
    (result, flags)
}

fn binary_operation(size: Size, left: u64, right: u64, operation: Binary) -> (u64, u32) {
    match operation {
        Binary::Multiply => multiply(size, left, right),
        Binary::Divide => divide(size, left, right),
        Binary::Add => add(size, left, right, false),
        Binary::Subtract => add(size, left, right, true),
        Binary::AbsoluteDifference => {
            let (result, flags) = add(size, left, right, true);
            (size.absolute(result), flags)
        }
        Binary::Extremum {
            minimum,
            prefer_number,
        } => extremum(size, left, right, minimum, prefer_number),
    }
}

fn convert_integer(size: Size, value: u64, wide: bool, unsigned: bool, fraction: u8) -> (u64, u32) {
    let mut flags = 0;
    let value = if wide { value } else { u64::from(value as u32) };
    let signed = if wide {
        value as i64
    } else {
        i64::from(value as i32)
    };
    let magnitude = if unsigned {
        value
    } else {
        signed.unsigned_abs()
    };
    if 64 - magnitude.leading_zeros() > size.precision() + magnitude.trailing_zeros() {
        flags |= INEXACT;
    }
    // Scaling a nonzero integer by at most 2^-64 keeps it normal in either format.
    let scale = f64::from_bits((1023 - u64::from(fraction)) << 52);
    let bits = match (size, unsigned) {
        (Size::Single, false) => u64::from((signed as f32 * scale as f32).to_bits()),
        (Size::Single, true) => u64::from((value as f32 * scale as f32).to_bits()),
        (Size::Double, false) => (signed as f64 * scale).to_bits(),
        (Size::Double, true) => (value as f64 * scale).to_bits(),
    };
    (bits, flags)
}

fn convert_to_integer(
    size: Size,
    bits: u64,
    wide: bool,
    unsigned: bool,
    fraction: u8,
    rounding: Rounding,
) -> (u64, u32) {
    let mut flags = 0;
    let scale = f64::from_bits((1023 + u64::from(fraction)) << 52);
    let value = size.to_f64(bits) * scale;
    let rounded = rounding.round(value);
    let (result, upper) = match (wide, unsigned) {
        (true, true) => (rounded as u64, 18_446_744_073_709_551_616.0),
        (true, false) => (rounded as i64 as u64, 9_223_372_036_854_775_808.0),
        (false, true) => (u64::from(rounded as u32), 4_294_967_296.0),
        (false, false) => (u64::from(rounded as i32 as u32), 2_147_483_648.0),
    };
    let lower = if unsigned { 0.0 } else { -upper };
    if !(lower..upper).contains(&rounded) {
        flags |= INVALID;
    } else if rounded != value {
        flags |= INEXACT;
    }
    (result, flags)
}

fn round_float(size: Size, bits: u64, rounding: Rounding) -> (u64, u32) {
    if let Some(nan) = propagate_nan(size, bits, 0) {
        nan
    } else {
        let value = size.to_f64(bits);
        let result = rounding.round(value);
        let flags = if matches!(rounding, Rounding::EvenExact) && value != result {
            INEXACT
        } else {
            0
        };
        (size.from_f64(result), flags)
    }
}

fn convert_precision(source: Size, bits: u64) -> (u64, u32) {
    let target = match source {
        Size::Single => Size::Double,
        Size::Double => Size::Single,
    };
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
        return (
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
    (result, flags)
}

fn propagate_nan(size: Size, left: u64, right: u64) -> Option<(u64, u32)> {
    propagate_nans(size, [left, right])
}

fn propagate_nans<const N: usize>(size: Size, operands: [u64; N]) -> Option<(u64, u32)> {
    let operands = operands.map(|bits| size.scalar(bits));
    if let Some(nan) = operands.into_iter().find(|&bits| size.signaling_nan(bits)) {
        return Some((nan | size.quiet_bit(), INVALID));
    }
    operands
        .into_iter()
        .find(|&bits| size.absolute(bits) > size.infinity())
        .map(|nan| (nan, 0))
}

fn extremum(size: Size, left: u64, right: u64, minimum: bool, prefer_number: bool) -> (u64, u32) {
    let left = size.scalar(left);
    let right = size.scalar(right);
    if let Some((nan, flags)) = propagate_nan(size, left, right) {
        let a = size.absolute(left) > size.infinity();
        let b = size.absolute(right) > size.infinity();
        if flags == 0 && prefer_number && a != b {
            return (if a { right } else { left }, 0);
        }
        return (nan, flags);
    }
    let result = match size.compare(left, right) {
        Some(Ordering::Less) if minimum => left,
        Some(Ordering::Greater) if !minimum => left,
        Some(Ordering::Equal) if minimum => left | right,
        Some(Ordering::Equal) => left & right,
        _ => right,
    };
    (result, 0)
}

#[derive(Clone, Copy)]
struct Term {
    significand: i128,
    exponent: i32,
}

impl Term {
    fn from_bits(size: Size, bits: u64) -> Self {
        let magnitude = size.absolute(bits);
        if magnitude == 0 {
            return Self {
                significand: 0,
                exponent: 0,
            };
        }
        let (significand, exponent) = size.significand(magnitude);
        let significand = i128::from(significand);
        Self {
            significand: if bits & size.sign_bit() == 0 {
                significand
            } else {
                -significand
            },
            exponent,
        }
    }

    fn top(self) -> i32 {
        if self.significand == 0 {
            i32::MIN
        } else {
            self.exponent + self.significand.unsigned_abs().ilog2() as i32
        }
    }

    fn sum(self, other: Self) -> Self {
        let exponent = self.exponent.min(other.exponent);
        let first = self.significand << (self.exponent - exponent);
        let second = other.significand << (other.exponent - exponent);
        Self {
            significand: first + second,
            exponent,
        }
    }
}

fn residual_sign(product: Term, addend: Term, rounded: Term) -> Ordering {
    let mut terms = [
        product,
        addend,
        Term {
            significand: -rounded.significand,
            ..rounded
        },
    ];
    terms.sort_unstable_by_key(|term| std::cmp::Reverse(term.top()));
    let [first, second, third] = terms;
    // Two smaller terms cannot reach the largest term when their top bits are two places lower.
    if second.significand == 0 || first.top() >= second.top().saturating_add(2) {
        return first.significand.cmp(&0);
    }
    // With nearby top bits, aligning the terms needs at most 107 bits before adding.
    let sum = first.sum(second);
    match sum.top().cmp(&third.top()) {
        Ordering::Greater => sum.significand.cmp(&0),
        Ordering::Less => third.significand.cmp(&0),
        Ordering::Equal if sum.significand == 0 => Ordering::Equal,
        Ordering::Equal => sum.sum(third).significand.cmp(&0),
    }
}

fn fused_multiply_add(size: Size, left: u64, right: u64, addend: u64) -> (u64, u32) {
    let infinity = size.infinity();
    let a = size.absolute(left);
    let b = size.absolute(right);
    let c = size.absolute(addend);
    let invalid_product = (a == 0 && b == infinity) || (a == infinity && b == 0);
    if invalid_product && c > infinity && !size.signaling_nan(addend) {
        return (infinity | size.quiet_bit(), INVALID);
    }
    if let Some(nan) = propagate_nans(size, [addend, left, right]) {
        return nan;
    }
    let result = match size {
        Size::Single => u64::from(
            f32::from_bits(left as u32)
                .mul_add(f32::from_bits(right as u32), f32::from_bits(addend as u32))
                .to_bits(),
        ),
        Size::Double => f64::from_bits(left)
            .mul_add(f64::from_bits(right), f64::from_bits(addend))
            .to_bits(),
    };
    let magnitude = size.absolute(result);
    if magnitude > infinity {
        return (infinity | size.quiet_bit(), INVALID);
    }
    if [a, b, c].contains(&infinity) {
        return (result, 0);
    }
    if magnitude == infinity {
        return (result, OVERFLOW | INEXACT);
    }
    let first = Term::from_bits(size, left);
    let second = Term::from_bits(size, right);
    let product = Term {
        significand: first.significand * second.significand,
        exponent: first.exponent + second.exponent,
    };
    let rounded = Term::from_bits(size, result);
    let residual = residual_sign(product, Term::from_bits(size, addend), rounded);
    if residual == Ordering::Equal {
        return (result, 0);
    }
    let min_normal = 1 << size.fraction_bits();
    let tiny = magnitude < min_normal
        || (magnitude == min_normal && residual != rounded.significand.cmp(&0));
    (result, if tiny { UNDERFLOW | INEXACT } else { INEXACT })
}

fn add(size: Size, left: u64, right: u64, subtract: bool) -> (u64, u32) {
    if let Some(nan) = propagate_nan(size, left, right) {
        return nan;
    }
    let mut a = size.to_f64(left);
    let mut b = size.to_f64(right);
    if subtract {
        b = -b;
    }
    if a.abs() < b.abs() {
        std::mem::swap(&mut a, &mut b);
    }
    let sum = a + b;
    let (result, rounded) = match size {
        Size::Single => {
            let single = sum as f32;
            (u64::from(single.to_bits()), f64::from(single))
        }
        Size::Double => (sum.to_bits(), sum),
    };
    if rounded.is_nan() {
        return (size.infinity() | size.quiet_bit(), INVALID);
    }
    if !a.is_finite() {
        return (result, 0);
    }
    if rounded.is_infinite() {
        return (result, OVERFLOW | INEXACT);
    }
    // With the larger magnitude first, this recovers the part rounded away by f64 addition.
    let lost = b - (sum - a);
    (
        result,
        if lost != 0.0 || rounded != sum {
            INEXACT
        } else {
            0
        },
    )
}

fn multiply(size: Size, left: u64, right: u64) -> (u64, u32) {
    if let Some(nan) = propagate_nan(size, left, right) {
        return nan;
    }
    let a = size.absolute(left);
    let b = size.absolute(right);
    let infinity = size.infinity();
    if (a == 0 && b == infinity) || (a == infinity && b == 0) {
        return (infinity | size.quiet_bit(), INVALID);
    }
    let result = match size {
        Size::Single => {
            u64::from((f32::from_bits(left as u32) * f32::from_bits(right as u32)).to_bits())
        }
        Size::Double => (f64::from_bits(left) * f64::from_bits(right)).to_bits(),
    };
    let magnitude = size.absolute(result);
    if a == 0 || b == 0 || a == infinity || b == infinity {
        return (result, 0);
    }
    if magnitude == infinity {
        return (result, OVERFLOW | INEXACT);
    }
    if magnitude == 0 {
        return (result, UNDERFLOW | INEXACT);
    }
    let (a, ea) = size.significand(a);
    let (b, eb) = size.significand(b);
    let (r, er) = size.significand(magnitude);
    let product = u128::from(a) * u128::from(b);
    let exponent = ea + eb;
    if u128::from(r) == product && er == exponent {
        return (result, 0);
    }
    let tiny = exponent + (product.ilog2() as i32) < 2 - (1 << (size.exponent_bits() - 1));
    (result, if tiny { UNDERFLOW | INEXACT } else { INEXACT })
}

fn divide(size: Size, left: u64, right: u64) -> (u64, u32) {
    if let Some(nan) = propagate_nan(size, left, right) {
        return nan;
    }
    let a = size.absolute(left);
    let b = size.absolute(right);
    let infinity = size.infinity();
    if (a == 0 && b == 0) || (a == infinity && b == infinity) {
        return (infinity | size.quiet_bit(), INVALID);
    }
    let result = match size {
        Size::Single => {
            u64::from((f32::from_bits(left as u32) / f32::from_bits(right as u32)).to_bits())
        }
        Size::Double => (f64::from_bits(left) / f64::from_bits(right)).to_bits(),
    };
    let magnitude = size.absolute(result);
    if a == 0 || a == infinity || b == infinity {
        return (result, 0);
    }
    if b == 0 {
        return (result, DIVIDE_BY_ZERO);
    }
    if magnitude == infinity {
        return (result, OVERFLOW | INEXACT);
    }
    if magnitude == 0 {
        return (result, UNDERFLOW | INEXACT);
    }
    let (a, ea) = size.significand(a);
    let (b, eb) = size.significand(b);
    let (r, er) = size.significand(magnitude);
    if u128::from(a) == u128::from(b) * u128::from(r) && ea == eb + er {
        return (result, 0);
    }
    let bias = (1 << (size.exponent_bits() - 1)) - 1;
    let min_normal = 1 - bias;
    let left_exp = ea + a.ilog2() as i32;
    let right_exp = eb + b.ilog2() as i32 + min_normal;
    let tiny = left_exp < right_exp
        || (left_exp == right_exp && a << a.leading_zeros() < b << b.leading_zeros());
    (result, if tiny { UNDERFLOW | INEXACT } else { INEXACT })
}

#[cfg(test)]
#[test]
fn fused_multiply_add_rounds_once_and_reports_exceptions() {
    let size = Size::Double;
    let delta = 2.0_f64.powi(-27);
    assert_eq!(
        fused_multiply_add(
            size,
            (1.0 + delta).to_bits(),
            (1.0 - delta).to_bits(),
            (-1.0_f64).to_bits()
        ),
        ((-delta * delta).to_bits(), 0)
    );
    assert_eq!(
        fused_multiply_add(
            size,
            1.0_f64.to_bits(),
            1.0_f64.to_bits(),
            f64::MIN_POSITIVE.to_bits()
        ),
        (1.0_f64.to_bits(), INEXACT)
    );
    assert_eq!(
        fused_multiply_add(size, 1, 0.5_f64.to_bits(), 0),
        (0, UNDERFLOW | INEXACT)
    );
    assert_eq!(
        fused_multiply_add(size, 0, f64::INFINITY.to_bits(), f64::NAN.to_bits()),
        (f64::NAN.to_bits(), INVALID)
    );
}
