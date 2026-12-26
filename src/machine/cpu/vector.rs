use super::Registers;
use super::decode::sign_extend;
use super::float::Size;

#[path = "vector/sha1.rs"]
mod sha1;
#[path = "vector/sha256.rs"]
mod sha256;
#[path = "vector/sha512.rs"]
mod sha512;

#[derive(Clone, Copy)]
pub(super) enum Operation {
    And,
    AndNot,
    Or,
    OrNot,
    Xor,
    Not,
    ReverseBits,
    Select,
    InsertOne,
    InsertZero,
}

#[derive(Clone, Copy)]
pub(super) enum LaneOperation {
    Add,
    Subtract,
    Multiply {
        operation: MultiplyResult,
        element: Option<u32>,
    },
    Halving {
        signed: bool,
        subtract: bool,
        round: bool,
    },
    AbsoluteDifference {
        signed: bool,
        accumulate: bool,
    },
    Negate,
    Absolute,
    Equal,
    TestBits,
    UnsignedAtLeast,
    UnsignedHigher,
    SignedAtLeast,
    SignedHigher,
    SignedAtMost,
    SignedLess,
    Extremum {
        signed: bool,
        minimum: bool,
    },
    Saturating {
        signed: bool,
        operation: Saturating,
    },
    PairwiseExtremum {
        signed: bool,
        minimum: bool,
    },
    PairwiseAdd,
}

#[derive(Clone, Copy)]
pub(super) enum Saturating {
    Add,
    Subtract,
    MixedAdd,
    Absolute,
    Negate,
}

#[derive(Clone, Copy)]
pub(super) enum Permutation {
    Unzip,
    Transpose,
    Zip,
}

#[derive(Clone, Copy)]
pub(super) enum ImmediateShift {
    Left,
    SaturatingLeft {
        signed_input: bool,
        signed_output: bool,
    },
    InsertLeft,
    Right,
    InsertRight,
    SignedRight,
    RoundedRight {
        signed: bool,
    },
}

#[derive(Clone, Copy)]
pub(super) enum MultiplyResult {
    Product,
    Add,
    Subtract,
}

#[derive(Clone, Copy)]
pub(super) enum WideningProduct {
    Regular { signed: bool },
    SaturatingDouble { scalar: bool },
}

#[derive(Clone, Copy)]
pub(super) enum Sha {
    Sha1(sha1::Operation),
    Sha256(sha256::Operation),
    Sha512(sha512::Operation),
}

impl Sha {
    pub(super) fn apply(self, dst: [u64; 2], first: [u64; 2], second: [u64; 2]) -> [u64; 2] {
        match self {
            Self::Sha1(op) => op.apply(dst, first, second),
            Self::Sha256(op) => op.apply(dst, first, second),
            Self::Sha512(op) => op.apply(dst, first, second),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Op {
    Sha {
        dst: usize,
        first: usize,
        second: usize,
        operation: Sha,
    },
    CountBits {
        dst: usize,
        source: usize,
        full: bool,
    },
    CountLeading {
        dst: usize,
        source: usize,
        bits: u32,
        elements: u32,
        signed: bool,
    },
    UnsignedEstimate {
        dst: usize,
        source: usize,
        full: bool,
        root: bool,
    },
    SumLanes {
        dst: usize,
        source: usize,
        bits: u32,
        output_bits: u32,
        elements: u32,
        signed: bool,
    },
    LaneExtremum {
        dst: usize,
        source: usize,
        bits: u32,
        elements: u32,
        signed: bool,
        minimum: bool,
    },
    ReverseLanes {
        dst: usize,
        source: usize,
        bits: u32,
        elements: u32,
        group: u32,
    },
    FloatSign {
        dst: usize,
        source: usize,
        mask: u64,
        negate: bool,
        full: bool,
    },
    ExtractBytes {
        dst: usize,
        first: usize,
        second: usize,
        shift: u32,
        full: bool,
    },
    Lanes {
        dst: usize,
        first: usize,
        second: Option<u8>,
        bits: u32,
        elements: u32,
        operation: LaneOperation,
    },
    Permute {
        dst: usize,
        first: usize,
        second: usize,
        bits: u32,
        elements: u32,
        upper: u32,
        operation: Permutation,
    },
    ShiftVariable {
        dst: usize,
        first: usize,
        second: usize,
        bits: u32,
        elements: u32,
        signed: bool,
        round: bool,
        saturating: bool,
    },
    Widen {
        dst: usize,
        first: usize,
        bits: u32,
        shift: u32,
        upper: bool,
        signed: bool,
    },
    WidenArithmetic {
        dst: usize,
        first: usize,
        second: usize,
        bits: u32,
        upper: bool,
        signed: bool,
        wide_first: bool,
        subtract: bool,
    },
    WidenMultiply {
        dst: usize,
        first: usize,
        second: usize,
        element: Option<u32>,
        bits: u32,
        upper: bool,
        kind: WideningProduct,
        operation: MultiplyResult,
    },
    PolynomialBytes {
        dst: usize,
        first: usize,
        second: usize,
        full: bool,
        widen: bool,
    },
    DoublingMultiplyHigh {
        dst: usize,
        first: usize,
        second: usize,
        element: Option<u32>,
        bits: u32,
        elements: u32,
        round: bool,
    },
    WidenDifference {
        dst: usize,
        first: usize,
        second: usize,
        bits: u32,
        upper: bool,
        signed: bool,
        accumulate: bool,
    },
    WidenPairs {
        dst: usize,
        source: usize,
        bits: u32,
        pairs: u32,
        signed: bool,
        accumulate: bool,
    },
    Narrow {
        dst: usize,
        first: usize,
        bits: u32,
        shift: u32,
        upper: bool,
        round: bool,
    },
    SaturatingNarrow {
        dst: usize,
        source: usize,
        bits: u32,
        elements: u32,
        upper: bool,
        signed_input: bool,
        signed_output: bool,
        shift: u32,
        round: bool,
    },
    ShiftImmediate {
        dst: usize,
        first: usize,
        bits: u32,
        elements: u32,
        shift: u32,
        operation: ImmediateShift,
        accumulate: bool,
    },
    NarrowArithmetic {
        dst: usize,
        first: usize,
        second: usize,
        bits: u32,
        sub: bool,
        round: bool,
        upper: bool,
    },
    MoveScalar {
        dst: usize,
        first: usize,
        to_vector: bool,
        full: bool,
        upper: bool,
    },
    TableLookup {
        dst: usize,
        table: usize,
        indexes: usize,
        tables: u32,
        elements: u32,
        keep: bool,
    },
    MoveLane {
        dst: usize,
        first: usize,
        element: u32,
        bits: u32,
    },
    Duplicate {
        dst: usize,
        first: usize,
        element: Option<u32>,
        bits: u32,
        full: bool,
    },
    Extract {
        dst: usize,
        first: usize,
        element: u32,
        bits: u32,
        signed: bool,
        full: bool,
    },
    Insert {
        dst: usize,
        first: usize,
        element: u32,
        bits: u32,
        from_lane: Option<u32>,
    },
    Logic {
        dst: usize,
        first: usize,
        second: usize,
        operation: Operation,
        full: bool,
    },
    Immediate {
        dst: usize,
        pattern: u64,
        operation: Option<Operation>,
        full: bool,
    },
}

fn field(word: u32, offset: u32, mask: u32) -> u32 {
    (word >> offset) & mask
}

pub(super) fn repeat(value: u64, bits: u32) -> u64 {
    let scalar = value & (u64::MAX >> (64 - bits));
    let mut result = scalar;
    let mut bits = bits;
    while bits < 64 {
        result |= result << bits;
        bits *= 2;
    }
    result
}

fn modified_immediate(word: u32, dst: usize, full: bool) -> Option<Op> {
    let mode = field(word, 12, 15);
    let op = field(word, 29, 1) != 0;
    let byte = u64::from(field(word, 16, 7) << 5 | field(word, 5, 31));
    let mut operation = None;
    let mut pattern = match mode {
        0..=7 => {
            if mode & 1 != 0 {
                operation = Some(if op { Operation::AndNot } else { Operation::Or });
            }
            repeat(byte << ((mode >> 1) * 8), 32)
        }
        8..=11 => {
            if mode & 1 != 0 {
                operation = Some(if op { Operation::AndNot } else { Operation::Or });
            }
            repeat(byte << (((mode - 8) >> 1) * 8), 16)
        }
        12 => repeat(byte << 8 | 255, 32),
        13 => repeat(byte << 16 | 65535, 32),
        14 if !op => repeat(byte, 8),
        14 => (0..8)
            .map(|bit| {
                if byte & (1 << bit) != 0 {
                    255 << (bit * 8)
                } else {
                    0
                }
            })
            .sum(),
        15 if !op => repeat(Size::Single.immediate(byte), 32),
        15 if full => Size::Double.immediate(byte),
        _ => return None,
    };
    if op && mode < 14 && operation.is_none() {
        pattern = !pattern;
    }
    Some(Op::Immediate {
        dst,
        pattern,
        operation,
        full,
    })
}

fn indexed_multiplier(word: u32, second: usize, bits: u32) -> Option<(usize, u32)> {
    let high = field(word, 11, 1);
    let low = field(word, 21, 1);
    match bits {
        16 => Some((second & 15, (high << 2) | (low << 1) | field(word, 20, 1))),
        32 => Some((second, (high << 1) | low)),
        _ => None,
    }
}

pub(super) fn decode(word: u32) -> Option<Op> {
    let dst = field(word, 0, 31) as usize;
    let first = field(word, 5, 31) as usize;
    let second = field(word, 16, 31) as usize;
    let full = field(word, 30, 1) != 0;
    let encoding = word & 0xffff_fc00;
    if let Some(operation) = sha1::decode(word)
        .map(Sha::Sha1)
        .or_else(|| sha256::decode(word).map(Sha::Sha256))
        .or_else(|| sha512::decode(word).map(Sha::Sha512))
    {
        return Some(Op::Sha {
            dst,
            first,
            second,
            operation,
        });
    }
    if word & 0x9fbf_fc00 == 0x0ea0_f800 {
        let double = field(word, 22, 1) != 0;
        if double && !full {
            return None;
        }
        let mask = if double {
            1 << 63
        } else {
            0x8000_0000_8000_0000
        };
        return Some(Op::FloatSign {
            dst,
            source: first,
            mask,
            negate: field(word, 29, 1) != 0,
            full,
        });
    }
    if word & 0xbfff_fc00 == 0x0e20_5800 {
        return Some(Op::CountBits {
            dst,
            source: first,
            full,
        });
    }
    if word & 0x9f3f_fc00 == 0x0e20_4800 {
        let bits = 8 << field(word, 22, 3);
        if bits == 64 {
            return None;
        }
        return Some(Op::CountLeading {
            dst,
            source: first,
            bits,
            elements: (if full { 128 } else { 64 }) / bits,
            signed: field(word, 29, 1) == 0,
        });
    }
    if encoding == 0x5ef1_b800 {
        return Some(Op::SumLanes {
            dst,
            source: first,
            bits: 64,
            output_bits: 64,
            elements: 2,
            signed: false,
        });
    }
    if matches!(encoding, 0x1e20_4000 | 0x1e60_4000) {
        return Some(Op::MoveLane {
            dst,
            first,
            element: 0,
            bits: 32 << field(word, 22, 1),
        });
    }
    if word & 0x9fff_fc00 == 0x0ea1_c800 {
        return Some(Op::UnsignedEstimate {
            dst,
            source: first,
            full,
            root: field(word, 29, 1) != 0,
        });
    }
    if word & 0xbfe0_8400 == 0x2e00_0000 {
        let bytes = field(word, 11, 15);
        return (full || bytes < 8).then_some(Op::ExtractBytes {
            dst,
            first,
            second,
            shift: bytes * 8,
            full,
        });
    }
    if word & 0xbfe0_8c00 == 0x0e00_0000 {
        return Some(Op::TableLookup {
            dst,
            table: first,
            indexes: second,
            tables: field(word, 13, 3) + 1,
            elements: if full { 16 } else { 8 },
            keep: field(word, 12, 1) != 0,
        });
    }
    if word & 0x9ff8_0c00 == 0x0f00_0400 {
        return modified_immediate(word, dst, full);
    }
    let scalar = word & 0x5000_0000 == 0x5000_0000;
    let encoding = word & !(u32::from(scalar) << 28);
    let unsigned = field(word, 29, 1) != 0;
    let shift = match encoding & 0x9f80_fc00 {
        0x0f00_0400 | 0x0f00_1400 => Some(if unsigned {
            ImmediateShift::Right
        } else {
            ImmediateShift::SignedRight
        }),
        0x0f00_2400 | 0x0f00_3400 => Some(ImmediateShift::RoundedRight { signed: !unsigned }),
        0x0f00_4400 if unsigned => Some(ImmediateShift::InsertRight),
        0x0f00_5400 => Some(if unsigned {
            ImmediateShift::InsertLeft
        } else {
            ImmediateShift::Left
        }),
        0x0f00_6400 if unsigned => Some(ImmediateShift::SaturatingLeft {
            signed_input: true,
            signed_output: false,
        }),
        0x0f00_7400 => Some(ImmediateShift::SaturatingLeft {
            signed_input: !unsigned,
            signed_output: !unsigned,
        }),
        _ => None,
    };
    if let Some(operation) = shift {
        let immediate = field(word, 16, 127);
        if immediate < 8 {
            return None;
        }
        let bits = 1 << immediate.ilog2();
        if (bits == 64 && !full)
            || (scalar && bits != 64 && !matches!(operation, ImmediateShift::SaturatingLeft { .. }))
        {
            return None;
        }
        let elements = if scalar {
            1
        } else {
            (if full { 128 } else { 64 }) / bits
        };
        let left = matches!(
            operation,
            ImmediateShift::Left
                | ImmediateShift::InsertLeft
                | ImmediateShift::SaturatingLeft { .. }
        );
        return Some(Op::ShiftImmediate {
            dst,
            first,
            bits,
            elements,
            shift: if left {
                immediate - bits
            } else {
                2 * bits - immediate
            },
            operation,
            accumulate: !left && field(word, 12, 1) != 0,
        });
    }
    if word & 0x9f80_fc00 == 0x0f00_a400 {
        let immediate = field(word, 16, 127);
        if !(8..64).contains(&immediate) {
            return None;
        }
        let bits = 1 << immediate.ilog2();
        return Some(Op::Widen {
            dst,
            first,
            bits,
            shift: immediate - bits,
            upper: full,
            signed: field(word, 29, 1) == 0,
        });
    }
    let narrow = encoding & 0xbf80_f400;
    if matches!(
        narrow,
        0x0f00_8400 | 0x2f00_8400 | 0x0f00_9400 | 0x2f00_9400
    ) {
        let immediate = field(word, 16, 127);
        if !(8..64).contains(&immediate) {
            return None;
        }
        let bits = 1 << immediate.ilog2();
        let shift = bits * 2 - immediate;
        let round = field(word, 11, 1) != 0;
        if narrow != 0x0f00_8400 {
            return Some(Op::SaturatingNarrow {
                dst,
                source: first,
                bits,
                elements: if scalar { 1 } else { 64 / bits },
                upper: full && !scalar,
                signed_input: narrow != 0x2f00_9400,
                signed_output: narrow == 0x0f00_9400,
                shift,
                round,
            });
        }
        if scalar {
            return None;
        }
        return Some(Op::Narrow {
            dst,
            first,
            bits,
            shift,
            upper: full,
            round,
        });
    }
    let bits = 8 << field(word, 22, 3);
    let elements = (if full { 128 } else { 64 }) / bits;
    let indexed_high = encoding & 0xbf00_e400 == 0x0f00_c000;
    if indexed_high || encoding & 0x9f20_fc00 == 0x0e20_b400 {
        let (second, element, round) = if indexed_high {
            let (register, element) = indexed_multiplier(word, second, bits)?;
            (register, Some(element), field(word, 12, 1) != 0)
        } else {
            if !matches!(bits, 16 | 32) {
                return None;
            }
            (second, None, field(word, 29, 1) != 0)
        };
        return Some(Op::DoublingMultiplyHigh {
            dst,
            first,
            second,
            element,
            bits,
            elements: if scalar { 1 } else { elements },
            round,
        });
    }
    if bits < 64 && word & 0xbf3f_fc00 == 0x2e21_3800 {
        return Some(Op::Widen {
            dst,
            first,
            bits,
            shift: bits,
            upper: full,
            signed: false,
        });
    }
    if matches!(bits, 16 | 32) {
        let long = match encoding & 0xbf20_fc00 {
            0x0e20_9000 => Some(MultiplyResult::Add),
            0x0e20_b000 => Some(MultiplyResult::Subtract),
            0x0e20_d000 => Some(MultiplyResult::Product),
            _ => None,
        };
        let indexed = match encoding & 0xbf00_f400 {
            0x0f00_3000 => Some(MultiplyResult::Add),
            0x0f00_7000 => Some(MultiplyResult::Subtract),
            0x0f00_b000 => Some(MultiplyResult::Product),
            _ => None,
        };
        if let Some(operation) = long.or(indexed) {
            let (second, element) = if indexed.is_some() {
                let (register, element) = indexed_multiplier(word, second, bits)?;
                (register, Some(element))
            } else {
                (second, None)
            };
            return Some(Op::WidenMultiply {
                dst,
                first,
                second,
                element,
                bits,
                upper: full && !scalar,
                kind: WideningProduct::SaturatingDouble { scalar },
                operation,
            });
        }
    }
    // Base ASIMD has byte operands only. The 64-bit variant requires
    // a separate extension, so include both size bits in this mask.
    let polynomial = word & 0xbfe0_fc00;
    if matches!(polynomial, 0x2e20_9c00 | 0x0e20_e000) {
        return Some(Op::PolynomialBytes {
            dst,
            first,
            second,
            full,
            widen: polynomial == 0x0e20_e000,
        });
    }
    let multiply = match word & 0x9f20_fc00 {
        0x0e20_8000 => Some(MultiplyResult::Add),
        0x0e20_a000 => Some(MultiplyResult::Subtract),
        0x0e20_c000 => Some(MultiplyResult::Product),
        _ => None,
    };
    if bits < 64
        && let Some(operation) = multiply
    {
        return Some(Op::WidenMultiply {
            dst,
            first,
            second,
            element: None,
            bits,
            upper: full,
            kind: WideningProduct::Regular { signed: !unsigned },
            operation,
        });
    }
    let indexed_multiply = match word & 0xbf00_f400 {
        0x0f00_8000 => Some(MultiplyResult::Product),
        0x2f00_0000 => Some(MultiplyResult::Add),
        0x2f00_4000 => Some(MultiplyResult::Subtract),
        _ => None,
    };
    let indexed_widen = match word & 0x9f00_f400 {
        0x0f00_2000 => Some(MultiplyResult::Add),
        0x0f00_6000 => Some(MultiplyResult::Subtract),
        0x0f00_a000 => Some(MultiplyResult::Product),
        _ => None,
    };
    if let Some(operation) = indexed_multiply.or(indexed_widen) {
        let (register, element) = indexed_multiplier(word, second, bits)?;
        if indexed_widen.is_some() {
            return Some(Op::WidenMultiply {
                dst,
                first,
                second: register,
                element: Some(element),
                bits,
                upper: full,
                kind: WideningProduct::Regular { signed: !unsigned },
                operation,
            });
        }
        return Some(Op::Lanes {
            dst,
            first,
            second: Some(register as u8),
            bits,
            elements,
            operation: LaneOperation::Multiply {
                operation,
                element: Some(element),
            },
        });
    }
    if bits < 64 && word & 0x9f20_cc00 == 0x0e20_0000 {
        return Some(Op::WidenArithmetic {
            dst,
            first,
            second,
            bits,
            upper: full,
            signed: field(word, 29, 1) == 0,
            wide_first: field(word, 12, 1) != 0,
            subtract: field(word, 13, 1) != 0,
        });
    }
    if bits < 64 && matches!(word & 0x9f20_fc00, 0x0e20_5000 | 0x0e20_7000) {
        return Some(Op::WidenDifference {
            dst,
            first,
            second,
            bits,
            upper: full,
            signed: field(word, 29, 1) == 0,
            accumulate: field(word, 13, 1) == 0,
        });
    }
    if bits < 64 && word & 0x9f3f_bc00 == 0x0e20_2800 {
        return Some(Op::WidenPairs {
            dst,
            source: first,
            bits,
            pairs: elements / 2,
            signed: field(word, 29, 1) == 0,
            accumulate: field(word, 14, 1) != 0,
        });
    }
    let reverse = match word & 0xbf3f_fc00 {
        0x0e20_0800 => 64,
        0x2e20_0800 => 32,
        0x0e20_1800 => 16,
        _ => 0,
    };
    if bits < reverse {
        return Some(Op::ReverseLanes {
            dst,
            source: first,
            bits,
            elements,
            group: reverse / bits,
        });
    }
    let add_widen = word & 0x9f3f_fc00 == 0x0e30_3800;
    if bits < 64 && (bits < 32 || full) && (add_widen || word & 0xbf3f_fc00 == 0x0e31_b800) {
        return Some(Op::SumLanes {
            dst,
            source: first,
            bits,
            output_bits: if add_widen { bits * 2 } else { bits },
            elements,
            signed: add_widen && field(word, 29, 1) == 0,
        });
    }
    if bits < 64 && (bits < 32 || full) && word & 0x9f3e_fc00 == 0x0e30_a800 {
        return Some(Op::LaneExtremum {
            dst,
            source: first,
            bits,
            elements,
            signed: field(word, 29, 1) == 0,
            minimum: field(word, 16, 1) != 0,
        });
    }
    if encoding & 0x9f20_e400 == 0x0e20_4400 {
        let saturating = field(word, 11, 1) != 0;
        if elements < 2 || (scalar && !saturating && bits != 64) {
            return None;
        }
        return Some(Op::ShiftVariable {
            dst,
            first,
            second,
            bits,
            elements: if scalar { 1 } else { elements },
            signed: !unsigned,
            round: field(word, 12, 1) != 0,
            saturating,
        });
    }
    let permutation = match word & 0xbf20_bc00 {
        0x0e00_1800 => Some(Permutation::Unzip),
        0x0e00_2800 => Some(Permutation::Transpose),
        0x0e00_3800 => Some(Permutation::Zip),
        _ => None,
    };
    if let Some(operation) = permutation
        && elements >= 2
    {
        return Some(Op::Permute {
            dst,
            first,
            second,
            bits,
            elements,
            upper: field(word, 14, 1),
            operation,
        });
    }
    if bits < 64 && word & 0xbf3f_fc00 == 0x0e21_2800 {
        return Some(Op::Narrow {
            dst,
            first,
            bits,
            shift: 0,
            upper: full,
            round: false,
        });
    }
    let saturating_narrow = (word & 0xbf3f_fc00) & !(u32::from(scalar) << 28);
    if bits < 64 && matches!(saturating_narrow, 0x2e21_2800 | 0x0e21_4800 | 0x2e21_4800) {
        return Some(Op::SaturatingNarrow {
            dst,
            source: first,
            bits,
            elements: if scalar { 1 } else { 64 / bits },
            upper: full && !scalar,
            signed_input: saturating_narrow != 0x2e21_4800,
            signed_output: saturating_narrow == 0x0e21_4800,
            shift: 0,
            round: false,
        });
    }
    if bits < 64 && matches!(word & 0x9f20_fc00, 0x0e20_4000 | 0x0e20_6000) {
        return Some(Op::NarrowArithmetic {
            dst,
            first,
            second,
            bits,
            sub: field(word, 13, 1) != 0,
            round: field(word, 29, 1) != 0,
            upper: full,
        });
    }
    let unary = match encoding & 0xbf3f_fc00 {
        0x0e20_3800 | 0x2e20_3800 => Some(LaneOperation::Saturating {
            signed: !unsigned,
            operation: Saturating::MixedAdd,
        }),
        0x0e20_7800 | 0x2e20_7800 => Some(LaneOperation::Saturating {
            signed: true,
            operation: if unsigned {
                Saturating::Negate
            } else {
                Saturating::Absolute
            },
        }),
        _ if scalar && bits != 64 => None,
        0x0e20_9800 => Some(LaneOperation::Equal),
        0x2e20_8800 => Some(LaneOperation::SignedAtLeast),
        0x0e20_8800 => Some(LaneOperation::SignedHigher),
        0x2e20_9800 => Some(LaneOperation::SignedAtMost),
        0x0e20_a800 => Some(LaneOperation::SignedLess),
        0x2e20_b800 => Some(LaneOperation::Negate),
        0x0e20_b800 => Some(LaneOperation::Absolute),
        _ => None,
    };
    if let Some(operation) = unary
        && (bits != 64 || full)
    {
        return Some(Op::Lanes {
            dst,
            first,
            second: None,
            bits,
            elements: if scalar { 1 } else { elements },
            operation,
        });
    }
    // Scalar saturating add/subtract accepts B, H, S and D. Other
    // scalar operations in this group have only the D form.
    let scalar_lane = matches!(
        word & 0xdfe0_fc00,
        0x5ee0_3400 | 0x5ee0_3c00 | 0x5ee0_8400 | 0x5ee0_8c00
    ) || matches!(word & 0xdf20_fc00, 0x5e20_0c00 | 0x5e20_2c00);
    let lane_encoding = word & 0xbf20_fc00;
    let operation = match if scalar_lane {
        lane_encoding & !(1 << 28)
    } else {
        lane_encoding
    } {
        0x0e20_8400 => Some(LaneOperation::Add),
        0x2e20_8400 => Some(LaneOperation::Subtract),
        kind @ (0x0e20_0400 | 0x2e20_0400 | 0x0e20_1400 | 0x2e20_1400 | 0x0e20_2400
        | 0x2e20_2400)
            if bits < 64 =>
        {
            Some(LaneOperation::Halving {
                signed: field(kind, 29, 1) == 0,
                subtract: field(kind, 13, 1) != 0,
                round: field(kind, 12, 1) != 0,
            })
        }
        kind @ (0x0e20_9c00 | 0x0e20_9400 | 0x2e20_9400) if bits < 64 => {
            let operation = match kind {
                0x0e20_9c00 => MultiplyResult::Product,
                0x0e20_9400 => MultiplyResult::Add,
                _ => MultiplyResult::Subtract,
            };
            Some(LaneOperation::Multiply {
                operation,
                element: None,
            })
        }
        0x0e20_0c00 | 0x2e20_0c00 | 0x0e20_2c00 | 0x2e20_2c00 => Some(LaneOperation::Saturating {
            signed: field(word, 29, 1) == 0,
            operation: if field(word, 13, 1) != 0 {
                Saturating::Subtract
            } else {
                Saturating::Add
            },
        }),
        0x2e20_8c00 => Some(LaneOperation::Equal),
        0x0e20_8c00 => Some(LaneOperation::TestBits),
        0x2e20_3c00 => Some(LaneOperation::UnsignedAtLeast),
        0x2e20_3400 => Some(LaneOperation::UnsignedHigher),
        0x0e20_3c00 => Some(LaneOperation::SignedAtLeast),
        0x0e20_3400 => Some(LaneOperation::SignedHigher),
        kind @ (0x0e20_7400 | 0x2e20_7400 | 0x0e20_7c00 | 0x2e20_7c00) if bits < 64 => {
            Some(LaneOperation::AbsoluteDifference {
                signed: field(kind, 29, 1) == 0,
                accumulate: field(kind, 11, 1) != 0,
            })
        }
        0x0e20_6400 | 0x2e20_6400 | 0x0e20_6c00 | 0x2e20_6c00 if bits < 64 => {
            Some(LaneOperation::Extremum {
                signed: field(word, 29, 1) == 0,
                minimum: field(word, 11, 1) != 0,
            })
        }
        0x0e20_a400 | 0x0e20_ac00 | 0x2e20_a400 | 0x2e20_ac00 if bits < 64 => {
            Some(LaneOperation::PairwiseExtremum {
                signed: !unsigned,
                minimum: field(word, 11, 1) != 0,
            })
        }
        0x0e20_bc00 => Some(LaneOperation::PairwiseAdd),
        _ => None,
    };
    if let Some(operation) = operation
        && (bits != 64 || full)
    {
        return Some(Op::Lanes {
            dst,
            first,
            second: Some(second as u8),
            bits,
            elements: if scalar_lane { 1 } else { elements },
            operation,
        });
    }
    let to_vector = word & 0xffff_fc00;
    if matches!(
        to_vector,
        0x1e26_0000 | 0x1e27_0000 | 0x9e66_0000 | 0x9e67_0000 | 0x9eae_0000 | 0x9eaf_0000
    ) {
        return Some(Op::MoveScalar {
            dst,
            first,
            to_vector: field(word, 16, 1) != 0,
            full: word >> 31 != 0,
            upper: field(word, 23, 1) != 0,
        });
    }
    let operation = match word & 0xbfe0_fc00 {
        0x0e20_1c00 => Some(Operation::And),
        0x0e60_1c00 => Some(Operation::AndNot),
        0x0ea0_1c00 => Some(Operation::Or),
        0x0ee0_1c00 => Some(Operation::OrNot),
        0x2e20_1c00 => Some(Operation::Xor),
        0x2e20_5800 if second == 0 => Some(Operation::Not),
        0x2e60_5800 if second == 0 => Some(Operation::ReverseBits),
        0x2e60_1c00 => Some(Operation::Select),
        0x2ea0_1c00 => Some(Operation::InsertOne),
        0x2ee0_1c00 => Some(Operation::InsertZero),
        _ => None,
    };
    if let Some(operation) = operation {
        return Some(Op::Logic {
            dst,
            first,
            second,
            operation,
            full,
        });
    }
    let code = field(word, 16, 31);
    let size = code.trailing_zeros();
    if size > 3 {
        return None;
    }
    let bits = 8 << size;
    let element = code >> (size + 1);
    if word & 0xffe0_fc00 == 0x5e00_0400 {
        return Some(Op::MoveLane {
            dst,
            first,
            element,
            bits,
        });
    }
    if word & 0xffe0_8400 == 0x6e00_0400 {
        // INS takes only the high bits of imm4 for wider source lanes.
        let of = field(word, 11, 15);
        return Some(Op::Insert {
            dst,
            first,
            element,
            bits,
            from_lane: Some(of >> size),
        });
    }
    match word & 0xbfe0_fc00 {
        // DUP from a GPR uses only the lowest set bit of imm5 for size.
        0x0e00_0c00 if bits < 64 || full => Some(Op::Duplicate {
            dst,
            first,
            element: None,
            bits,
            full,
        }),
        0x0e00_0400 if bits < 64 || full => Some(Op::Duplicate {
            dst,
            first,
            element: Some(element),
            bits,
            full,
        }),
        0x0e00_3c00 if (bits == 64) == full => Some(Op::Extract {
            dst,
            first,
            element,
            bits,
            signed: false,
            full,
        }),
        0x0e00_2c00 if bits < if full { 64 } else { 32 } => Some(Op::Extract {
            dst,
            first,
            element,
            bits,
            signed: true,
            full,
        }),
        0x0e00_1c00 if full => Some(Op::Insert {
            dst,
            first,
            element,
            bits,
            from_lane: None,
        }),
        _ => None,
    }
}

pub(super) fn lane(value: [u64; 2], element: u32, bits: u32) -> u64 {
    let shift = element * bits;
    value[(shift / 64) as usize] >> (shift % 64) & (u64::MAX >> (64 - bits))
}

pub(super) fn put_lane(value: &mut [u64; 2], index: u32, bits: u32, data: u64) {
    let offset = index * bits;
    let mask = u64::MAX >> (64 - bits);
    value[(offset / 64) as usize] |= (data & mask) << (offset % 64);
}

fn logic(operation: Operation, old: u64, left: u64, right: u64) -> u64 {
    match operation {
        Operation::And => left & right,
        Operation::AndNot => left & !right,
        Operation::Or => left | right,
        Operation::OrNot => left | !right,
        Operation::Xor => left ^ right,
        Operation::Not => !left,
        Operation::ReverseBits => left.reverse_bits().swap_bytes(),
        Operation::Select => (old & left) | (!old & right),
        Operation::InsertOne => (right & left) | (!right & old),
        Operation::InsertZero => (!right & left) | (right & old),
    }
}

fn saturating_lane(
    left: u64,
    right: u64,
    previous: u64,
    bits: u32,
    signed: bool,
    op: Saturating,
) -> (u64, bool) {
    let exact = match op {
        Saturating::Add => extend_lane(left, bits, signed) + extend_lane(right, bits, signed),
        Saturating::Subtract => extend_lane(left, bits, signed) - extend_lane(right, bits, signed),
        Saturating::MixedAdd => {
            extend_lane(previous, bits, signed) + extend_lane(left, bits, !signed)
        }
        Saturating::Absolute => extend_lane(left, bits, true).abs(),
        Saturating::Negate => -extend_lane(left, bits, true),
    };
    saturate(exact, bits, signed)
}

fn saturate(exact: i128, bits: u32, signed: bool) -> (u64, bool) {
    let (lower, upper) = if signed {
        let boundary = 1i128 << (bits - 1);
        (-boundary, boundary - 1)
    } else {
        (0, (1i128 << bits) - 1)
    };
    let result = exact.clamp(lower, upper);
    (result as u64, exact != result)
}

fn extend_lane(value: u64, bits: u32, signed: bool) -> i128 {
    if signed {
        i128::from(sign_extend(value, bits))
    } else {
        i128::from(value)
    }
}

fn saturating_left(
    value: u64,
    bits: u32,
    shift: u32,
    signed_input: bool,
    signed_output: bool,
    fpsr: &mut u32,
) -> u64 {
    let value = extend_lane(value, bits, signed_input);
    // For shifts of a lane width or more, any nonzero input saturates.
    // Keep its sign without shifting the full magnitude out of i128.
    let shifted = if shift >= bits {
        value.signum() << bits
    } else {
        value << shift
    };
    let (result, saturated) = saturate(shifted, bits, signed_output);
    if saturated {
        *fpsr |= 1 << 27;
    }
    result
}

fn rounded_right(value: u64, bits: u32, shift: u32, signed: bool) -> u64 {
    if shift > bits {
        return 0;
    }
    // A shift by the lane width can still round an unsigned value to 1.
    let extended = extend_lane(value, bits, signed);
    ((extended + (1i128 << (shift - 1))) >> shift) as u64
}

fn lane_extremum(left: u64, right: u64, bits: u32, signed: bool, minimum: bool) -> u64 {
    let lower = if signed {
        sign_extend(left, bits) < sign_extend(right, bits)
    } else {
        left < right
    };
    if lower == minimum { left } else { right }
}

fn doubled_product(
    product: i64,
    accumulator: u64,
    bits: u32,
    operation: MultiplyResult,
) -> (u64, bool) {
    // SQDMLAL and SQDMLSL saturate twice. MIN * MIN * 2 saturates
    // before it can cancel with a negative accumulator.
    let (product, overflow) = saturate(i128::from(product) * 2, bits, true);
    let product = i128::from(product as i64);
    let accumulator = i128::from(sign_extend(accumulator, bits));
    let exact = match operation {
        MultiplyResult::Product => return (product as u64, overflow),
        MultiplyResult::Add => accumulator + product,
        MultiplyResult::Subtract => accumulator - product,
    };
    let (value, saturated) = saturate(exact, bits, true);
    (value, overflow || saturated)
}

fn multiply_result(product: u64, accumulator: u64, operation: MultiplyResult) -> u64 {
    match operation {
        MultiplyResult::Product => product,
        MultiplyResult::Add => accumulator.wrapping_add(product),
        MultiplyResult::Subtract => accumulator.wrapping_sub(product),
    }
}

pub(super) fn step(regs: &mut Registers, op: Op) {
    match op {
        Op::Sha {
            dst,
            first,
            second,
            operation,
        } => {
            regs.simd[dst] = operation.apply(regs.simd[dst], regs.simd[first], regs.simd[second]);
        }
        Op::CountBits { dst, source, full } => {
            let [low, high] = regs.simd[source].map(|half| {
                u64::from_le_bytes(half.to_le_bytes().map(|byte| byte.count_ones() as u8))
            });
            regs.simd[dst] = [low, if full { high } else { 0 }];
        }
        Op::UnsignedEstimate {
            dst,
            source,
            full,
            root,
        } => {
            let mut result = [0; 2];
            for i in 0..if full { 4 } else { 2 } {
                let value = lane(regs.simd[source], i, 32);
                put_lane(
                    &mut result,
                    i,
                    32,
                    super::float::unsigned_estimate(value, root),
                );
            }
            regs.simd[dst] = result;
        }
        Op::CountLeading {
            dst,
            source,
            bits,
            elements,
            signed,
        } => {
            let source = regs.simd[source];
            let mut result = [0; 2];
            for index in 0..elements {
                let value = lane(source, index, bits);
                let leading = if signed {
                    let value = sign_extend(value, bits);
                    (value ^ (value >> 63)).leading_zeros() - 1
                } else {
                    value.leading_zeros()
                };
                put_lane(&mut result, index, bits, u64::from(leading - (64 - bits)));
            }
            regs.simd[dst] = result;
        }
        Op::SumLanes {
            dst,
            source,
            bits,
            output_bits,
            elements,
            signed,
        } => {
            let source = regs.simd[source];
            let total = (0..elements).fold(0u64, |total, index| {
                let value = lane(source, index, bits);
                let value = if signed {
                    sign_extend(value, bits) as u64
                } else {
                    value
                };
                total.wrapping_add(value)
            });
            regs.simd[dst] = [total & (u64::MAX >> (64 - output_bits)), 0];
        }
        Op::LaneExtremum {
            dst,
            source,
            bits,
            elements,
            signed,
            minimum,
        } => {
            let source = regs.simd[source];
            let first = lane(source, 0, bits);
            let result = (1..elements).fold(first, |best, index| {
                let next = lane(source, index, bits);
                lane_extremum(best, next, bits, signed, minimum)
            });
            regs.simd[dst] = [result, 0];
        }
        Op::ReverseLanes {
            dst,
            source,
            bits,
            elements,
            group,
        } => {
            let source = regs.simd[source];
            let mut result = [0; 2];
            for index in 0..elements {
                let value = lane(source, index ^ (group - 1), bits);
                put_lane(&mut result, index, bits, value);
            }
            regs.simd[dst] = result;
        }
        Op::FloatSign {
            dst,
            source,
            mask,
            negate,
            full,
        } => {
            let [low, high] =
                regs.simd[source].map(|half| if negate { half ^ mask } else { half & !mask });
            regs.simd[dst] = [low, if full { high } else { 0 }];
        }
        Op::ShiftImmediate {
            dst,
            first,
            bits,
            elements,
            shift,
            operation,
            accumulate,
        } => {
            let mut result = [0; 2];
            let source = regs.simd[first];
            let previous = regs.simd[dst];
            for index in 0..elements {
                let value = lane(source, index, bits);
                let value = match operation {
                    ImmediateShift::Left => value << shift,
                    ImmediateShift::SaturatingLeft {
                        signed_input,
                        signed_output,
                    } => saturating_left(
                        value,
                        bits,
                        shift,
                        signed_input,
                        signed_output,
                        &mut regs.fpsr,
                    ),
                    ImmediateShift::InsertLeft => {
                        let kept = lane(previous, index, bits) & ((1 << shift) - 1);
                        (value << shift) | kept
                    }
                    ImmediateShift::Right => value.checked_shr(shift).unwrap_or(0),
                    ImmediateShift::InsertRight => {
                        let mask = (u64::MAX >> (64 - bits)).checked_shr(shift).unwrap_or(0);
                        let kept = lane(previous, index, bits) & !mask;
                        value.checked_shr(shift).unwrap_or(0) | kept
                    }
                    ImmediateShift::SignedRight => {
                        (sign_extend(value, bits) >> shift.min(63)) as u64
                    }
                    ImmediateShift::RoundedRight { signed } => {
                        rounded_right(value, bits, shift, signed)
                    }
                };
                let value = if accumulate {
                    lane(previous, index, bits).wrapping_add(value)
                } else {
                    value
                };
                put_lane(&mut result, index, bits, value);
            }
            regs.simd[dst] = result;
        }
        Op::NarrowArithmetic {
            dst,
            first,
            second,
            bits,
            sub,
            round,
            upper,
        } => {
            let first = regs.simd[first];
            let second = regs.simd[second];
            let rounding = if round { 1 << (bits - 1) } else { 0 };
            let mut result = [0; 2];
            for index in 0..64 / bits {
                let a = lane(first, index, bits * 2);
                let b = lane(second, index, bits * 2);
                let value = if sub {
                    a.wrapping_sub(b)
                } else {
                    a.wrapping_add(b)
                };
                put_lane(
                    &mut result,
                    index,
                    bits,
                    value.wrapping_add(rounding) >> bits,
                );
            }
            if upper {
                regs.simd[dst][1] = result[0];
            } else {
                regs.simd[dst] = result;
            }
        }
        Op::MoveLane {
            dst,
            first,
            element,
            bits,
        } => {
            regs.simd[dst] = [lane(regs.simd[first], element, bits), 0];
        }
        Op::ExtractBytes {
            dst,
            first,
            second,
            shift,
            full,
        } => {
            let first = regs.simd[first];
            let second = regs.simd[second];
            regs.simd[dst] = if full {
                let left = u128::from(first[0]) | u128::from(first[1]) << 64;
                let right = u128::from(second[0]) | u128::from(second[1]) << 64;
                let result = if shift == 0 {
                    left
                } else {
                    left >> shift | right << (128 - shift)
                };
                [result as u64, (result >> 64) as u64]
            } else {
                let result = if shift == 0 {
                    first[0]
                } else {
                    first[0] >> shift | second[0] << (64 - shift)
                };
                [result, 0]
            };
        }
        Op::MoveScalar {
            dst,
            first,
            to_vector,
            full,
            upper,
        } => {
            let mask = if full { u64::MAX } else { u64::from(u32::MAX) };
            if to_vector {
                let value = regs.x.get(first).copied().unwrap_or(0) & mask;
                if upper {
                    regs.simd[dst][1] = value;
                } else {
                    regs.simd[dst] = [value, 0];
                }
            } else if let Some(target) = regs.x.get_mut(dst) {
                *target = regs.simd[first][usize::from(upper)] & mask;
            }
        }
        Op::TableLookup {
            dst,
            table,
            indexes,
            tables,
            elements,
            keep,
        } => {
            let indexes = regs.simd[indexes];
            let mut result = [0; 2];
            for element in 0..elements {
                let index = lane(indexes, element, 8) as u32;
                let value = if index < tables * 16 {
                    lane(
                        regs.simd[(table + (index / 16) as usize) & 31],
                        index % 16,
                        8,
                    )
                } else if keep {
                    lane(regs.simd[dst], element, 8)
                } else {
                    0
                };
                put_lane(&mut result, element, 8, value);
            }
            regs.simd[dst] = result;
        }
        Op::Lanes {
            dst,
            first,
            second,
            bits,
            elements,
            operation,
        } => {
            let first = regs.simd[first];
            let second = second.map_or([0; 2], |reg| regs.simd[usize::from(reg)]);
            let mut result = [0; 2];
            for index in 0..elements {
                let left = lane(first, index, bits);
                let right = lane(second, index, bits);
                let select = match operation {
                    LaneOperation::Add | LaneOperation::Subtract => {
                        let value = if matches!(operation, LaneOperation::Add) {
                            left.wrapping_add(right)
                        } else {
                            left.wrapping_sub(right)
                        };
                        put_lane(&mut result, index, bits, value);
                        continue;
                    }
                    LaneOperation::Multiply { operation, element } => {
                        let rhs = element.map_or(right, |element| lane(second, element, bits));
                        let accumulator = lane(regs.simd[dst], index, bits);
                        let value = multiply_result(left.wrapping_mul(rhs), accumulator, operation);
                        put_lane(&mut result, index, bits, value);
                        continue;
                    }
                    LaneOperation::Negate => {
                        put_lane(&mut result, index, bits, left.wrapping_neg());
                        continue;
                    }
                    LaneOperation::Absolute => {
                        let magnitude = sign_extend(left, bits).unsigned_abs();
                        put_lane(&mut result, index, bits, magnitude);
                        continue;
                    }
                    LaneOperation::Halving {
                        signed,
                        subtract,
                        round,
                    } => {
                        let (left, right) = if signed {
                            (sign_extend(left, bits), sign_extend(right, bits))
                        } else {
                            (left as i64, right as i64)
                        };
                        let value = if subtract { left - right } else { left + right };
                        let result_lane = (value + i64::from(round)) >> 1;
                        put_lane(&mut result, index, bits, result_lane as u64);
                        continue;
                    }
                    LaneOperation::AbsoluteDifference { signed, accumulate } => {
                        let difference = if signed {
                            sign_extend(left, bits).abs_diff(sign_extend(right, bits))
                        } else {
                            left.abs_diff(right)
                        };
                        let value = if accumulate {
                            lane(regs.simd[dst], index, bits).wrapping_add(difference)
                        } else {
                            difference
                        };
                        put_lane(&mut result, index, bits, value);
                        continue;
                    }
                    LaneOperation::Equal => left == right,
                    LaneOperation::TestBits => left & right != 0,
                    LaneOperation::UnsignedAtLeast => left >= right,
                    LaneOperation::UnsignedHigher => left > right,
                    LaneOperation::SignedAtLeast => {
                        sign_extend(left, bits) >= sign_extend(right, bits)
                    }
                    LaneOperation::SignedHigher => {
                        sign_extend(left, bits) > sign_extend(right, bits)
                    }
                    LaneOperation::SignedAtMost => {
                        sign_extend(left, bits) <= sign_extend(right, bits)
                    }
                    LaneOperation::SignedLess => sign_extend(left, bits) < sign_extend(right, bits),
                    LaneOperation::Extremum { signed, minimum } => {
                        let value = lane_extremum(left, right, bits, signed, minimum);
                        put_lane(&mut result, index, bits, value);
                        continue;
                    }
                    LaneOperation::Saturating { signed, operation } => {
                        let previous = lane(regs.simd[dst], index, bits);
                        let (value, saturated) =
                            saturating_lane(left, right, previous, bits, signed, operation);
                        if saturated {
                            regs.fpsr |= 1 << 27;
                        }
                        put_lane(&mut result, index, bits, value);
                        continue;
                    }
                    LaneOperation::PairwiseExtremum { .. } | LaneOperation::PairwiseAdd => {
                        let operand = if index < elements / 2 { first } else { second };
                        let position = (index * 2) % elements;
                        let a = lane(operand, position, bits);
                        let b = lane(operand, position + 1, bits);
                        let value = if let LaneOperation::PairwiseExtremum { signed, minimum } =
                            operation
                        {
                            lane_extremum(a, b, bits, signed, minimum)
                        } else {
                            a.wrapping_add(b)
                        };
                        put_lane(&mut result, index, bits, value);
                        continue;
                    }
                };
                if select {
                    put_lane(&mut result, index, bits, u64::MAX);
                }
            }
            regs.simd[dst] = result;
        }
        Op::Permute {
            dst,
            first,
            second,
            bits,
            elements,
            upper,
            operation,
        } => {
            let operands = [regs.simd[first], regs.simd[second]];
            let half = elements / 2;
            let mut result = [0; 2];
            for index in 0..elements {
                let (source, position) = match operation {
                    Permutation::Unzip => (index / half, (index % half) * 2 + upper),
                    Permutation::Transpose => (index % 2, index / 2 * 2 + upper),
                    Permutation::Zip => (index % 2, index / 2 + upper * half),
                };
                put_lane(
                    &mut result,
                    index,
                    bits,
                    lane(operands[source as usize], position, bits),
                );
            }
            regs.simd[dst] = result;
        }
        Op::ShiftVariable {
            dst,
            first,
            second,
            bits,
            elements,
            signed,
            round,
            saturating,
        } => {
            let source = regs.simd[first];
            let shifts = regs.simd[second];
            let mut result = [0; 2];
            for index in 0..elements {
                let value = lane(source, index, bits);
                let amount = i32::from(lane(shifts, index, bits) as i8);
                let value = if amount >= 0 && saturating {
                    saturating_left(value, bits, amount as u32, signed, signed, &mut regs.fpsr)
                } else if amount >= 0 {
                    value.checked_shl(amount as u32).unwrap_or(0)
                } else if round {
                    rounded_right(value, bits, amount.unsigned_abs(), signed)
                } else if signed {
                    (sign_extend(value, bits) >> (-amount).min(63)) as u64
                } else {
                    value.checked_shr(amount.unsigned_abs()).unwrap_or(0)
                };
                put_lane(&mut result, index, bits, value);
            }
            regs.simd[dst] = result;
        }
        Op::Widen {
            dst,
            first,
            bits,
            shift,
            upper,
            signed,
        } => {
            let source = regs.simd[first];
            let count = 64 / bits;
            let mut result = [0; 2];
            for index in 0..count {
                let value = lane(source, index + if upper { count } else { 0 }, bits);
                let value = if signed {
                    sign_extend(value, bits) as u64
                } else {
                    value
                };
                put_lane(&mut result, index, bits * 2, value << shift);
            }
            regs.simd[dst] = result;
        }
        Op::WidenPairs {
            dst,
            source,
            bits,
            pairs,
            signed,
            accumulate,
        } => {
            let source = regs.simd[source];
            let previous = regs.simd[dst];
            let widen = |value| {
                if signed {
                    sign_extend(value, bits) as u64
                } else {
                    value
                }
            };
            let mut result = [0; 2];
            for index in 0..pairs {
                let first = widen(lane(source, index * 2, bits));
                let second = widen(lane(source, index * 2 + 1, bits));
                let mut total = first.wrapping_add(second);
                if accumulate {
                    total = total.wrapping_add(lane(previous, index, bits * 2));
                }
                put_lane(&mut result, index, bits * 2, total);
            }
            regs.simd[dst] = result;
        }
        Op::WidenArithmetic {
            dst,
            first,
            second,
            bits,
            upper,
            signed,
            wide_first,
            subtract,
        } => {
            let first = regs.simd[first];
            let second = regs.simd[second];
            let elements = 64 / bits;
            let offset = if upper { elements } else { 0 };
            let wide_bits = bits * 2;
            let narrow = |vector, index| {
                let value = lane(vector, index + offset, bits);
                if signed {
                    sign_extend(value, bits) as u64
                } else {
                    value
                }
            };
            let mut result = [0; 2];
            for index in 0..elements {
                let lhs = if wide_first {
                    lane(first, index, wide_bits)
                } else {
                    narrow(first, index)
                };
                let rhs = narrow(second, index);
                let value = if subtract {
                    lhs.wrapping_sub(rhs)
                } else {
                    lhs.wrapping_add(rhs)
                };
                put_lane(&mut result, index, wide_bits, value);
            }
            regs.simd[dst] = result;
        }
        Op::WidenDifference {
            dst,
            first,
            second,
            bits,
            upper,
            signed,
            accumulate,
        } => {
            let first = regs.simd[first];
            let second = regs.simd[second];
            let previous = regs.simd[dst];
            let elements = 64 / bits;
            let offset = if upper { elements } else { 0 };
            let wide_bits = bits * 2;
            let mut result = [0; 2];
            for index in 0..elements {
                let lhs = lane(first, index + offset, bits);
                let rhs = lane(second, index + offset, bits);
                let difference = if signed {
                    sign_extend(lhs, bits).abs_diff(sign_extend(rhs, bits))
                } else {
                    lhs.abs_diff(rhs)
                };
                let value = if accumulate {
                    difference.wrapping_add(lane(previous, index, wide_bits))
                } else {
                    difference
                };
                put_lane(&mut result, index, wide_bits, value);
            }
            regs.simd[dst] = result;
        }
        Op::DoublingMultiplyHigh {
            dst,
            first,
            second,
            element,
            bits,
            elements,
            round,
        } => {
            let first = regs.simd[first];
            let second = regs.simd[second];
            let mut result = [0; 2];
            // Shift by one less to avoid overflowing i64 on MIN * MIN * 2.
            let rounding = if round { 1i64 << (bits - 2) } else { 0 };
            for index in 0..elements {
                let lhs = sign_extend(lane(first, index, bits), bits);
                let rhs = sign_extend(lane(second, element.unwrap_or(index), bits), bits);
                let value = (lhs * rhs + rounding) >> (bits - 1);
                let (value, saturated) = saturate(i128::from(value), bits, true);
                if saturated {
                    regs.fpsr |= 1 << 27;
                }
                put_lane(&mut result, index, bits, value);
            }
            regs.simd[dst] = result;
        }
        Op::PolynomialBytes {
            dst,
            first,
            second,
            full,
            widen,
        } => {
            // PMUL keeps the low byte. PMULL and PMULL2 widen the
            // products of the lower and upper eight lanes respectively.
            let start = if widen && full { 8 } else { 0 };
            let elements = if full && !widen { 16 } else { 8 };
            let mut result = [0; 2];
            for i in 0..elements {
                let left = lane(regs.simd[first], start + i, 8);
                let right = lane(regs.simd[second], start + i, 8);
                let mut product = 0;
                for bit in 0..8 {
                    if right & (1 << bit) != 0 {
                        product ^= left << bit;
                    }
                }
                put_lane(&mut result, i, if widen { 16 } else { 8 }, product);
            }
            regs.simd[dst] = result;
        }
        Op::WidenMultiply {
            dst,
            first,
            second,
            element,
            bits,
            upper,
            kind,
            operation,
        } => {
            let first = regs.simd[first];
            let second = regs.simd[second];
            let previous = regs.simd[dst];
            let (signed, elements) = match kind {
                WideningProduct::Regular { signed } => (signed, 64 / bits),
                WideningProduct::SaturatingDouble { scalar } => {
                    (true, if scalar { 1 } else { 64 / bits })
                }
            };
            let offset = if upper { elements } else { 0 };
            let narrow = |vector, index| {
                let value = lane(vector, index, bits);
                if signed {
                    sign_extend(value, bits) as u64
                } else {
                    value
                }
            };
            let mut result = [0; 2];
            for index in 0..elements {
                let lane_index = index + offset;
                let product = narrow(first, lane_index)
                    .wrapping_mul(narrow(second, element.unwrap_or(lane_index)));
                let accumulator = lane(previous, index, bits * 2);
                let value = match kind {
                    WideningProduct::Regular { .. } => {
                        multiply_result(product, accumulator, operation)
                    }
                    WideningProduct::SaturatingDouble { .. } => {
                        let (value, saturated) =
                            doubled_product(product as i64, accumulator, bits * 2, operation);
                        if saturated {
                            regs.fpsr |= 1 << 27;
                        }
                        value
                    }
                };
                put_lane(&mut result, index, bits * 2, value);
            }
            regs.simd[dst] = result;
        }
        Op::Narrow {
            dst,
            first,
            bits,
            shift,
            upper,
            round,
        } => {
            let source = regs.simd[first];
            let mut result = [0; 2];
            let rounding = if round { 1 << (shift - 1) } else { 0 };
            for index in 0..64 / bits {
                put_lane(
                    &mut result,
                    index,
                    bits,
                    lane(source, index, bits * 2).wrapping_add(rounding) >> shift,
                );
            }
            if upper {
                regs.simd[dst][1] = result[0];
            } else {
                regs.simd[dst] = result;
            }
        }
        Op::SaturatingNarrow {
            dst,
            source,
            bits,
            elements,
            upper,
            signed_input,
            signed_output,
            shift,
            round,
        } => {
            let input = regs.simd[source];
            let mut result = [0; 2];
            // Rounding a 64-bit lane may produce a carry that affects saturation.
            let rounding = if round { 1i128 << (shift - 1) } else { 0 };
            for index in 0..elements {
                let value = lane(input, index, bits * 2);
                let value = if signed_input {
                    i128::from(sign_extend(value, bits * 2))
                } else {
                    i128::from(value)
                };
                let (narrowed, saturated) =
                    saturate((value + rounding) >> shift, bits, signed_output);
                if saturated {
                    regs.fpsr |= 1 << 27;
                }
                put_lane(&mut result, index, bits, narrowed);
            }
            if upper {
                regs.simd[dst][1] = result[0];
            } else {
                regs.simd[dst] = result;
            }
        }
        Op::Duplicate {
            dst,
            first,
            element,
            bits,
            full,
        } => {
            let value = match element {
                Some(element) => lane(regs.simd[first], element, bits),
                None => regs.x.get(first).copied().unwrap_or(0),
            };
            let low = repeat(value, bits);
            regs.simd[dst] = [low, if full { low } else { 0 }];
        }
        Op::Extract {
            dst,
            first,
            element,
            bits,
            signed,
            full,
        } => {
            let mut value = lane(regs.simd[first], element, bits);
            if signed {
                value = sign_extend(value, bits) as u64;
            }
            if !full {
                value &= u64::from(u32::MAX);
            }
            if let Some(register) = regs.x.get_mut(dst) {
                *register = value;
            }
        }
        Op::Insert {
            dst,
            first,
            element,
            bits,
            from_lane,
        } => {
            let value = match from_lane {
                Some(source) => lane(regs.simd[first], source, bits),
                None => regs.x.get(first).copied().unwrap_or(0),
            };
            let shift = element * bits;
            let mask = u64::MAX >> (64 - bits);
            let word = &mut regs.simd[dst][(shift / 64) as usize];
            *word = (*word & !(mask << (shift % 64))) | ((value & mask) << (shift % 64));
        }
        Op::Logic {
            dst,
            first,
            second,
            operation,
            full,
        } => {
            let old = regs.simd[dst];
            let a = regs.simd[first];
            let b = regs.simd[second];
            regs.simd[dst] = [
                logic(operation, old[0], a[0], b[0]),
                if full {
                    logic(operation, old[1], a[1], b[1])
                } else {
                    0
                },
            ];
        }
        Op::Immediate {
            dst,
            pattern,
            operation,
            full,
        } => {
            let old = regs.simd[dst];
            let value = |value| operation.map_or(pattern, |op| logic(op, 0, value, pattern));
            regs.simd[dst] = [value(old[0]), if full { value(old[1]) } else { 0 }];
        }
    }
}

#[cfg(test)]
#[path = "vector/test/mod.rs"]
mod test;
