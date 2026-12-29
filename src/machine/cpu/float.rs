#[path = "float/estimate.rs"]
mod estimate;
pub(super) use estimate::unsigned_estimate;
#[path = "float/precision.rs"]
mod precision;
#[path = "float/rounding.rs"]
mod rounding;
use core::cmp::Ordering;
use rounding::Arithmetic;

use super::aarch64::condition_holds;
use super::{Registers, Stop};

const INVALID: u32 = 1 << 0;
const DIVIDE_BY_ZERO: u32 = 1 << 1;
const OVERFLOW: u32 = 1 << 2;
const UNDERFLOW: u32 = 1 << 3;
const INEXACT: u32 = 1 << 4;
const INPUT_DENORMAL: u32 = 1 << 7;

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

    fn subnormal(self, bits: u64) -> bool {
        (1..(1 << self.fraction_bits())).contains(&self.absolute(bits))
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
        second: Option<u8>,
        second_element: Option<u32>,
        elements: u32,
        operation: VectorOperation,
    },
    ReduceExtremum {
        dst: usize,
        source: usize,
        minimum: bool,
        prefer_number: bool,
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
        dst: u8,
        left: u8,
        right: u8,
        addend: u8,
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
    ConvertPrecision(precision::Conversion),
    SquareRoot {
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
        rounding: IntegralRounding,
    },
    Sign {
        dst: usize,
        source: usize,
        negate: bool,
    },
}

#[derive(Clone, Copy)]
enum VectorOperation {
    ConvertInt {
        unsigned: bool,
        fraction: u8,
    },
    ConvertFloat {
        unsigned: bool,
        fraction: u8,
        rounding: Rounding,
    },
    Binary(Binary),
    Pairwise(Binary),
    SquareRoot,
    Estimate(estimate::Kind),
    ReciprocalStep {
        root: bool,
    },
    FusedMultiply {
        subtract: bool,
    },
    Round(IntegralRounding),
    Compare(VectorComparison),
}

#[derive(Clone, Copy)]
enum VectorComparison {
    Equal,
    AtLeast,
    Greater,
    AbsoluteAtLeast,
    AbsoluteGreater,
    AtMost,
    Less,
}

#[derive(Clone, Copy)]
enum IntegralRounding {
    Fixed(Rounding),
    Current { exact: bool },
}

#[derive(Clone, Copy)]
enum Rounding {
    Even,
    Up,
    Down,
    Zero,
    Away,
}

impl Rounding {
    fn overflow_to_infinity(self, negative: bool) -> bool {
        match self {
            Self::Even | Self::Away => true,
            Self::Up => !negative,
            Self::Down => negative,
            Self::Zero => false,
        }
    }

    fn round(self, value: f64) -> f64 {
        match self {
            Self::Even => value.round_ties_even(),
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
    ExtendedMultiply,
    NegatedMultiply,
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
    if matches!(word & 0xff7f_fc00, 0x6e30_f800 | 0x6e30_c800) {
        return Some(Instruction {
            word,
            size: Size::Single,
            operation: Operation::ReduceExtremum {
                dst: (word & 31) as usize,
                source: ((word >> 5) & 31) as usize,
                minimum: word & (1 << 23) != 0,
                prefer_number: word & (1 << 12) == 0,
            },
        });
    }
    if let Some(vector) = decode_vector(word)
        .or_else(|| decode_indexed(word))
        .or_else(|| decode_compare_zero(word))
        .or_else(|| decode_simd_fixed(word))
    {
        return Some(vector);
    }
    if let Some(conversion) = precision::decode(word) {
        return Some(conversion);
    }
    let scalar_convert = simd_conversion_rounding((word & 0xdfbf_fc00) ^ 0x5000_0000);
    let scalar_difference = word & 0xffa0_fc00 == 0x7ea0_d400;
    let size = match (word >> 22)
        & if scalar_convert.is_some() || scalar_difference {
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
    } else if word & 0xffbf_fc00 == 0x1e21_c000 {
        Operation::SquareRoot { dst, source: first }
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
            dst: dst as u8,
            left: first as u8,
            right: second as u8,
            addend: ((word >> 10) & 31) as u8,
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
                8 => Binary::NegatedMultiply,
                _ => return None,
            }
        };
        Operation::Binary {
            dst,
            left: first,
            right: second,
            operation,
        }
    } else if scalar_convert.is_some() || fixed == 0x1e18_0000 || word & 0x7fa2_fc00 == 0x1e20_0000
    {
        let rounding = if let Some(rounding) = scalar_convert {
            rounding
        } else if fixed == 0x1e18_0000 {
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
            general: scalar_convert.is_none(),
            wide: if scalar_convert.is_some() {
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
            0 => IntegralRounding::Fixed(Rounding::Even),
            1 => IntegralRounding::Fixed(Rounding::Up),
            2 => IntegralRounding::Fixed(Rounding::Down),
            3 => IntegralRounding::Fixed(Rounding::Zero),
            4 => IntegralRounding::Fixed(Rounding::Away),
            6 => IntegralRounding::Current { exact: true },
            7 => IntegralRounding::Current { exact: false },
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

fn simd_conversion_rounding(encoding: u32) -> Option<Rounding> {
    Some(match encoding {
        0x0e21_a800 => Rounding::Even,
        0x0ea1_a800 => Rounding::Up,
        0x0e21_b800 => Rounding::Down,
        0x0ea1_b800 => Rounding::Zero,
        0x0e21_c800 => Rounding::Away,
        _ => return None,
    })
}

fn decode_vector(word: u32) -> Option<Instruction> {
    let unsigned = word & (1 << 29) != 0;
    let extremum = Binary::Extremum {
        minimum: word & (1 << 23) != 0,
        prefer_number: word & (1 << 12) == 0,
    };
    let scalar_pair = match word & 0xffbf_fc00 {
        0x7e30_d800 => Some(Binary::Add),
        0x7e30_f800 | 0x7eb0_f800 | 0x7e30_c800 | 0x7eb0_c800 => Some(extremum),
        _ => None,
    };
    let scalar_estimate = matches!(word & 0xffbf_fc00, 0x5ea1_d800 | 0x7ea1_d800 | 0x5ea1_f800);
    let scalar_binary = matches!(
        word & 0xffa0_fc00,
        0x5e20_e400
            | 0x7e20_e400
            | 0x7ea0_e400
            | 0x7e20_ec00
            | 0x7ea0_ec00
            | 0x5e20_dc00
            | 0x5e20_fc00
            | 0x5ea0_fc00
    );
    let arithmetic = (word & 0xbfa0_fc00) & !(u32::from(scalar_binary) << 28);
    let unary = (word & 0x9fbf_fc00) & !(u32::from(scalar_estimate) << 28);
    let operation = match unary {
        0x0ea1_d800 => VectorOperation::Estimate(if unsigned {
            estimate::Kind::ReciprocalRoot
        } else {
            estimate::Kind::Reciprocal
        }),
        0x0ea1_f800 if scalar_estimate => VectorOperation::Estimate(estimate::Kind::Exponent),
        0x0ea1_f800 if unsigned => VectorOperation::SquareRoot,
        0x0e21_d800 => VectorOperation::ConvertInt {
            unsigned,
            fraction: 0,
        },
        kind @ (0x0e21_a800 | 0x0ea1_a800 | 0x0e21_b800 | 0x0ea1_b800 | 0x0e21_c800) => {
            VectorOperation::ConvertFloat {
                unsigned,
                fraction: 0,
                rounding: simd_conversion_rounding(kind)?,
            }
        }
        0x0e21_8800 => VectorOperation::Round(IntegralRounding::Fixed(if unsigned {
            Rounding::Away
        } else {
            Rounding::Even
        })),
        0x0ea1_8800 if !unsigned => VectorOperation::Round(IntegralRounding::Fixed(Rounding::Up)),
        0x0e21_9800 => VectorOperation::Round(if unsigned {
            IntegralRounding::Current { exact: true }
        } else {
            IntegralRounding::Fixed(Rounding::Down)
        }),
        0x0ea1_9800 => VectorOperation::Round(if unsigned {
            IntegralRounding::Current { exact: false }
        } else {
            IntegralRounding::Fixed(Rounding::Zero)
        }),
        _ => match arithmetic {
            0x0e20_d400 => VectorOperation::Binary(Binary::Add),
            0x2e20_d400 => VectorOperation::Pairwise(Binary::Add),
            0x0ea0_d400 => VectorOperation::Binary(Binary::Subtract),
            0x2e20_dc00 => VectorOperation::Binary(Binary::Multiply),
            0x0e20_dc00 => VectorOperation::Binary(Binary::ExtendedMultiply),
            0x0e20_fc00 | 0x0ea0_fc00 => VectorOperation::ReciprocalStep {
                root: word & (1 << 23) != 0,
            },
            0x2e20_fc00 => VectorOperation::Binary(Binary::Divide),
            0x2ea0_d400 => VectorOperation::Binary(Binary::AbsoluteDifference),
            0x0e20_cc00 | 0x0ea0_cc00 => VectorOperation::FusedMultiply {
                subtract: word & (1 << 23) != 0,
            },
            0x0e20_f400 | 0x0ea0_f400 | 0x0e20_c400 | 0x0ea0_c400 => {
                VectorOperation::Binary(extremum)
            }
            0x0e20_e400 => VectorOperation::Compare(VectorComparison::Equal),
            0x2e20_e400 => VectorOperation::Compare(VectorComparison::AtLeast),
            0x2ea0_e400 => VectorOperation::Compare(VectorComparison::Greater),
            0x2e20_ec00 => VectorOperation::Compare(VectorComparison::AbsoluteAtLeast),
            0x2ea0_ec00 => VectorOperation::Compare(VectorComparison::AbsoluteGreater),
            0x2e20_f400 | 0x2ea0_f400 | 0x2e20_c400 | 0x2ea0_c400 => {
                VectorOperation::Pairwise(extremum)
            }
            _ => VectorOperation::Pairwise(scalar_pair?),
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
            second: Some(((word >> 16) & 31) as u8),
            second_element: None,
            elements: if scalar_pair.is_some() || scalar_binary || scalar_estimate {
                1
            } else {
                elements
            },
            operation,
        },
    })
}

fn decode_indexed(word: u32) -> Option<Instruction> {
    let operation = match word & 0xaf80_f400 {
        0x0f80_9000 => VectorOperation::Binary(Binary::Multiply),
        0x2f80_9000 => VectorOperation::Binary(Binary::ExtendedMultiply),
        0x0f80_1000 => VectorOperation::FusedMultiply { subtract: false },
        0x0f80_5000 => VectorOperation::FusedMultiply { subtract: true },
        _ => return None,
    };
    let full = word & (1 << 30) != 0;
    let scalar = word & (1 << 28) != 0;
    let double = word & (1 << 22) != 0;
    let low_index = (word >> 21) & 1;
    let high_index = (word >> 11) & 1;
    if (scalar || double) && !full || double && low_index != 0 {
        return None;
    }
    let (size, element, vector_elements) = if double {
        (Size::Double, high_index, 2)
    } else {
        (
            Size::Single,
            (high_index << 1) | low_index,
            if full { 4 } else { 2 },
        )
    };
    Some(Instruction {
        word,
        size,
        operation: Operation::Vector {
            dst: (word & 31) as usize,
            first: ((word >> 5) & 31) as usize,
            second: Some(((word >> 16) & 31) as u8),
            second_element: Some(element),
            elements: if scalar { 1 } else { vector_elements },
            operation,
        },
    })
}

fn decode_compare_zero(word: u32) -> Option<Instruction> {
    let scalar = word & 0x5000_0000 == 0x5000_0000;
    let kind = (word & 0xbfbf_fc00) & !(u32::from(scalar) << 28);
    let comparison = match kind {
        0x0ea0_d800 => VectorComparison::Equal,
        0x2ea0_c800 => VectorComparison::AtLeast,
        0x0ea0_c800 => VectorComparison::Greater,
        0x2ea0_d800 => VectorComparison::AtMost,
        0x0ea0_e800 => VectorComparison::Less,
        _ => return None,
    };
    let full = word & (1 << 30) != 0;
    let double = word & (1 << 22) != 0;
    if double && !full {
        return None;
    }
    Some(Instruction {
        word,
        size: if double { Size::Double } else { Size::Single },
        operation: Operation::Vector {
            dst: (word & 31) as usize,
            first: ((word >> 5) & 31) as usize,
            second: None,
            second_element: None,
            elements: if scalar {
                1
            } else {
                (if full { 4 } else { 2 }) >> u32::from(double)
            },
            operation: VectorOperation::Compare(comparison),
        },
    })
}

fn decode_simd_fixed(word: u32) -> Option<Instruction> {
    let kind = word & 0x8f80_fc00;
    if !matches!(kind, 0x0f00_e400 | 0x0f00_fc00) {
        return None;
    }
    let scalar = word & (1 << 28) != 0;
    let full = word & (1 << 30) != 0;
    let immediate = ((word >> 16) & 127) as u8;
    let (size, width, elements) = match immediate {
        32..64 if scalar && full => (Size::Single, 32, 1),
        32..64 if !scalar => (Size::Single, 32, if full { 4 } else { 2 }),
        64..=127 if full => (Size::Double, 64, if scalar { 1 } else { 2 }),
        _ => return None,
    };
    let fraction = width - (immediate - width);
    let unsigned = word & (1 << 29) != 0;
    let operation = if kind == 0x0f00_e400 {
        VectorOperation::ConvertInt { unsigned, fraction }
    } else {
        VectorOperation::ConvertFloat {
            unsigned,
            fraction,
            rounding: Rounding::Zero,
        }
    };
    Some(Instruction {
        word,
        size,
        operation: Operation::Vector {
            dst: (word & 31) as usize,
            first: ((word >> 5) & 31) as usize,
            second: None,
            second_element: None,
            elements,
            operation,
        },
    })
}

// Keep floating-point dispatch out of the scalar interpreter loop.
#[inline(never)]
pub(super) fn step(regs: &mut Registers, instruction: Instruction) -> Result<(), Stop> {
    let size = instruction.size;
    let Some(fp) = Arithmetic::new(size, regs.fpcr) else {
        return Err(Stop::Illegal(instruction.word));
    };
    match instruction.operation {
        Operation::ReduceExtremum {
            dst,
            source,
            minimum,
            prefer_number,
        } => {
            use super::vector::lane;

            let values = regs.simd[source];
            let operation = Binary::Extremum {
                minimum,
                prefer_number,
            };
            let pair = |left, right| {
                binary_operation(
                    fp,
                    lane(values, left, 32),
                    lane(values, right, 32),
                    operation,
                )
            };
            let (low, low_flags) = pair(0, 1);
            let (high, high_flags) = pair(2, 3);
            let (result, flags) = binary_operation(fp, low, high, operation);
            regs.simd[dst] = [result, 0];
            regs.fpsr |= low_flags | high_flags | flags;
        }
        Operation::Vector {
            dst,
            first,
            second,
            second_element,
            elements,
            operation,
        } => {
            let first = regs.simd[first];
            let second = second.map_or([0; 2], |reg| regs.simd[usize::from(reg)]);
            let (result, flags) = vector_operation(
                fp,
                first,
                second,
                regs.simd[dst],
                elements,
                second_element,
                operation,
            );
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
            let (bits, flags) = convert_integer(fp, value, wide, unsigned, fraction);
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
            let left = fp.input(regs.simd[first][0], &mut regs.fpsr);
            let right = fp.input(second.map_or(0, |reg| regs.simd[reg][0]), &mut regs.fpsr);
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
            let (result, flags) = binary_operation(fp, left, right, operation);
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
            let left = regs.simd[usize::from(left)][0] ^ if negate_product { sign } else { 0 };
            let addend = regs.simd[usize::from(addend)][0] ^ if negate_addend { sign } else { 0 };
            let (result, flags) =
                fused_multiply_add(fp, left, regs.simd[usize::from(right)][0], addend);
            regs.simd[usize::from(dst)] = [result, 0];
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
            let (result, flags) =
                convert_to_integer(fp, regs.simd[source][0], wide, unsigned, fraction, rounding);
            regs.fpsr |= flags;
            if general {
                if let Some(target) = regs.x.get_mut(dst) {
                    *target = result;
                }
            } else {
                regs.simd[dst] = [result, 0];
            }
        }
        Operation::ConvertPrecision(conversion) => conversion.execute(fp, regs),
        Operation::SquareRoot { dst, source } => {
            let (result, flags) = square_root(fp, regs.simd[source][0]);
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
            let (result, flags) = round_float(fp, bits, rounding);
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
    fp: Arithmetic,
    first: [u64; 2],
    second: [u64; 2],
    previous: [u64; 2],
    elements: u32,
    second_element: Option<u32>,
    operation: VectorOperation,
) -> ([u64; 2], u32) {
    use super::vector::{lane, put_lane};

    let size = fp.size;
    let wide = matches!(size, Size::Double);
    let bits = if wide { 64 } else { 32 };
    let mut result = [0; 2];
    let mut flags = 0;
    for index in 0..elements {
        let left = lane(first, index, bits);
        let right = lane(second, second_element.unwrap_or(index), bits);
        let (value, exceptions) = match operation {
            VectorOperation::ConvertInt { unsigned, fraction } => {
                convert_integer(fp, left, wide, unsigned, fraction)
            }
            VectorOperation::ConvertFloat {
                unsigned,
                fraction,
                rounding,
            } => convert_to_integer(fp, left, wide, unsigned, fraction, rounding),
            VectorOperation::Binary(operation) => binary_operation(fp, left, right, operation),
            VectorOperation::Pairwise(operation) => {
                let pairs = elements.div_ceil(2);
                let source = if index < pairs { first } else { second };
                let pair = (index % pairs) * 2;
                binary_operation(
                    fp,
                    lane(source, pair, bits),
                    lane(source, pair + 1, bits),
                    operation,
                )
            }
            VectorOperation::SquareRoot => square_root(fp, left),
            VectorOperation::Estimate(kind) => estimate::estimate(fp, left, kind),
            VectorOperation::ReciprocalStep { root } => estimate::step(fp, left, right, root),
            VectorOperation::FusedMultiply { subtract } => {
                let left = left ^ if subtract { size.sign_bit() } else { 0 };
                fused_multiply_add(fp, left, right, lane(previous, index, bits))
            }
            VectorOperation::Round(rounding) => round_float(fp, left, rounding),
            VectorOperation::Compare(comparison) => {
                let left = fp.input(left, &mut flags);
                let right = fp.input(right, &mut flags);
                let order = match comparison {
                    VectorComparison::AbsoluteAtLeast | VectorComparison::AbsoluteGreater => {
                        size.compare(size.absolute(left), size.absolute(right))
                    }
                    _ => size.compare(left, right),
                };
                match order {
                    Some(order) => {
                        let matched = match comparison {
                            VectorComparison::Equal => order.is_eq(),
                            VectorComparison::AtLeast | VectorComparison::AbsoluteAtLeast => {
                                order.is_ge()
                            }
                            VectorComparison::Greater | VectorComparison::AbsoluteGreater => {
                                order.is_gt()
                            }
                            VectorComparison::AtMost => order.is_le(),
                            VectorComparison::Less => order.is_lt(),
                        };
                        (if matched { u64::MAX } else { 0 }, 0)
                    }
                    None if !matches!(comparison, VectorComparison::Equal)
                        || size.signaling_nan(left)
                        || size.signaling_nan(right) =>
                    {
                        (0, INVALID)
                    }
                    None => (0, 0),
                }
            }
        };
        put_lane(&mut result, index, bits, value);
        flags |= exceptions;
    }
    (result, flags)
}

fn binary_operation(fp: Arithmetic, left: u64, right: u64, operation: Binary) -> (u64, u32) {
    let (bits, flags) = fp.evaluate([left, right], |[left, right]| match operation {
        Binary::Multiply | Binary::NegatedMultiply => multiply(fp, left, right),
        Binary::ExtendedMultiply => {
            let size = fp.size;
            let a = size.absolute(left);
            let b = size.absolute(right);
            // FMULX produces signed 2.0 for zero times infinity.
            if (a == 0 && b == size.infinity()) || (a == size.infinity() && b == 0) {
                (((left ^ right) & size.sign_bit()) | size.from_f64(2.0), 0)
            } else {
                multiply(fp, left, right)
            }
        }
        Binary::Divide => divide(fp, left, right),
        Binary::Add => add(fp, left, right, false),
        Binary::Subtract => add(fp, left, right, true),
        Binary::AbsoluteDifference => {
            let (result, flags) = add(fp, left, right, true);
            (fp.size.absolute(result), flags)
        }
        Binary::Extremum {
            minimum,
            prefer_number,
        } => extremum(fp.size, left, right, minimum, prefer_number),
    });
    // FNMUL negates even the default NaN after the multiplication.
    if matches!(operation, Binary::NegatedMultiply) {
        (bits ^ fp.size.sign_bit(), flags)
    } else {
        (bits, flags)
    }
}

fn convert_integer(
    fp: Arithmetic,
    value: u64,
    wide: bool,
    unsigned: bool,
    fraction: u8,
) -> (u64, u32) {
    let size = fp.size;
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
    fp.adjust((bits, flags), |rounded| {
        Term {
            significand: magnitude.into(),
            exponent: -i32::from(fraction),
        }
        .compare_magnitude(rounded)
    })
}

fn convert_to_integer(
    fp: Arithmetic,
    bits: u64,
    wide: bool,
    unsigned: bool,
    fraction: u8,
    rounding: Rounding,
) -> (u64, u32) {
    let mut flags = 0;
    let scale = f64::from_bits((1023 + u64::from(fraction)) << 52);
    let value = fp.size.to_f64(fp.input(bits, &mut flags)) * scale;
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

fn round_float(fp: Arithmetic, bits: u64, rounding: IntegralRounding) -> (u64, u32) {
    let size = fp.size;
    let (rounding, exact) = match rounding {
        IntegralRounding::Fixed(mode) => (mode, false),
        IntegralRounding::Current { exact } => (fp.mode, exact),
    };
    fp.evaluate([bits], |[bits]| {
        if let Some(nan) = propagate_nan(size, bits, 0) {
            return nan;
        }
        let value = size.to_f64(bits);
        let result = rounding.round(value);
        let flags = if exact && value != result { INEXACT } else { 0 };
        (size.from_f64(result), flags)
    })
}

fn square_root(fp: Arithmetic, bits: u64) -> (u64, u32) {
    fp.evaluate([bits], |[bits]| rounded_square_root(fp, bits))
}

fn rounded_square_root(fp: Arithmetic, bits: u64) -> (u64, u32) {
    let size = fp.size;
    let bits = size.scalar(bits);
    if let Some(nan) = propagate_nan(size, bits, 0) {
        return nan;
    }
    if size.absolute(bits) == 0 || bits == size.infinity() {
        return (bits, 0);
    }
    if bits & size.sign_bit() != 0 {
        return (size.infinity() | size.quiet_bit(), INVALID);
    }
    let result = match size {
        Size::Single => u64::from(f32::from_bits(bits as u32).sqrt().to_bits()),
        Size::Double => f64::from_bits(bits).sqrt().to_bits(),
    };
    let (root, root_exponent) = size.significand(result);
    let (input, input_exponent) = size.significand(bits);
    let exact = u128::from(root) * u128::from(root) == u128::from(input)
        && 2 * root_exponent == input_exponent;
    fp.adjust((result, if exact { 0 } else { INEXACT }), |rounded| {
        Term::from_bits(size, bits).compare_magnitude(rounded.product(rounded))
    })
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
    terms.sort_unstable_by_key(|term| core::cmp::Reverse(term.top()));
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

fn fused_multiply_add(fp: Arithmetic, left: u64, right: u64, addend: u64) -> (u64, u32) {
    fp.evaluate([left, right, addend], |[left, right, addend]| {
        rounded_fused(fp, left, right, addend)
    })
}

fn rounded_fused(fp: Arithmetic, left: u64, right: u64, addend: u64) -> (u64, u32) {
    let size = fp.size;
    let nearest = nearest_fused(size, left, right, addend);
    fp.sum(nearest, left ^ right, addend, || {
        (
            Term::from_bits(size, left).product(Term::from_bits(size, right)),
            Term::from_bits(size, addend),
        )
    })
}

fn nearest_fused(size: Size, left: u64, right: u64, addend: u64) -> (u64, u32) {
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
    let product = first.product(second);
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

fn add(fp: Arithmetic, left: u64, right: u64, subtract: bool) -> (u64, u32) {
    let size = fp.size;
    let nearest = nearest_add(size, left, right, subtract);
    let second = if subtract {
        right ^ size.sign_bit()
    } else {
        right
    };
    fp.sum(nearest, left, second, || {
        (Term::from_bits(size, left), Term::from_bits(size, second))
    })
}

fn nearest_add(size: Size, left: u64, right: u64, subtract: bool) -> (u64, u32) {
    if let Some(nan) = propagate_nan(size, left, right) {
        return nan;
    }
    let mut a = size.to_f64(left);
    let mut b = size.to_f64(right);
    if subtract {
        b = -b;
    }
    if a.abs() < b.abs() {
        core::mem::swap(&mut a, &mut b);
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

fn multiply(fp: Arithmetic, left: u64, right: u64) -> (u64, u32) {
    let size = fp.size;
    fp.adjust(nearest_multiply(size, left, right), |rounded| {
        Term::from_bits(size, left)
            .product(Term::from_bits(size, right))
            .compare_magnitude(rounded)
    })
}

fn nearest_multiply(size: Size, left: u64, right: u64) -> (u64, u32) {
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

fn divide(fp: Arithmetic, left: u64, right: u64) -> (u64, u32) {
    let size = fp.size;
    fp.adjust(nearest_divide(size, left, right), |rounded| {
        Term::from_bits(size, left).compare_magnitude(rounded.product(Term::from_bits(size, right)))
    })
}

fn nearest_divide(size: Size, left: u64, right: u64) -> (u64, u32) {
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
#[path = "float/test/mod.rs"]
mod test;
