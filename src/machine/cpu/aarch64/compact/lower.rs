//! Select the compact representation only for supported operand combinations.
//! A miss leaves the entire operation available to the full interpreter.
use super::super::super::decode::{Binary, Shift, SystemReg};
use super::super::super::vector::{LaneOperation, Op as Vector};
use super::super::{
    Address, Branch, DataReg, Logic, Move, Op, Operand, PAGE_MASK, Reg, Transfer, Width,
    condition_holds,
};
use super::{Extension, Index, Step};

// Bit n is set if the branch is taken when NZCV equals n.
const CONDITION_MASKS: [u16; 16] = {
    let mut masks = [0; 16];
    let mut condition = 0;
    while condition < 16 {
        let mut flags = 0;
        while flags < 16 {
            if condition_holds(flags << 28, condition as u8) {
                masks[condition] |= 1 << flags;
            }
            flags += 1;
        }
        condition += 1;
    }
    masks
};

pub(super) fn lower(op: Op, pc: u64) -> Option<Step> {
    use Reg::X;
    use Width::Double;
    Some(match op {
        Op::Hint => Step::Hint,
        Op::System {
            gpr: X(dst),
            system: SystemReg::Tls,
            read: true,
        } => Step::ReadTls(dst),
        Op::Vector(Vector::MoveScalar {
            dst,
            first,
            to_vector: false,
            full: true,
            upper: false,
        }) if dst < 31 => Step::VectorLow(dst as u8, first as u8),
        Op::Vector(Vector::Lanes {
            dst,
            first,
            second: None,
            bits: 8,
            full,
            operation: LaneOperation::Equal,
        }) => Step::BytesEqualZero(dst as u8, first as u8, full),
        Op::Vector(Vector::Lanes {
            dst,
            first,
            second: Some(second),
            bits: 8,
            full: true,
            operation: kind @ (LaneOperation::PairwiseMax | LaneOperation::PairwiseMin),
        }) => Step::PairBytes(
            dst as u8,
            first as u8,
            second,
            matches!(kind, LaneOperation::PairwiseMin),
        ),
        Op::Copy {
            dst: X(dst),
            source: X(src),
            width: Double,
        } => Step::Copy64(dst, src),
        Op::Copy {
            dst: X(dst),
            source: X(src),
            ..
        } => Step::Copy32(dst, src),
        Op::Copy {
            dst: X(dst),
            source: Reg::Zero,
            ..
        } => Step::Constant(dst, 0),
        Op::Move {
            dst: X(dst),
            value,
            shift,
            width,
            kind: Move::Zero,
        } => Step::Constant(dst, u32::try_from((value << shift) & width.mask()).ok()?),
        Op::Copy {
            dst: X(dst),
            source: Reg::Sp,
            width: Double,
        } => Step::FromSp(dst),
        Op::Copy {
            dst: Reg::Sp,
            source: X(src),
            width: Double,
        } => Step::ToSp(src),
        Op::Address {
            dst: X(dst),
            offset,
            page,
        } => {
            let offset = if page {
                offset - (pc & PAGE_MASK) as i64
            } else {
                offset
            };
            Step::Relative(dst, i32::try_from(offset).ok()?)
        }
        Op::Add {
            dst: X(dst),
            lhs: X(src),
            rhs: Operand::Immediate(imm),
            width,
            sub,
            flags: false,
            carry: false,
        } => {
            let imm = i32::try_from(imm).ok()?;
            let offset = if sub { -imm } else { imm };
            match width {
                Double => Step::Increment64(dst, src, offset),
                Width::Word => Step::Increment32(dst, src, offset),
            }
        }
        Op::Add {
            dst: X(d),
            lhs: X(a),
            rhs: Operand::Register(X(b)),
            width,
            sub,
            flags: false,
            carry: false,
        } => match (width, sub) {
            (Double, true) => Step::Sub64(d, a, b),
            (Double, false) => Step::Add64(d, a, b),
            (Width::Word, false) => Step::Add32(d, a, b),
            (Width::Word, true) => Step::Sub32(d, a, b),
        },
        Op::Add {
            dst,
            lhs: Reg::Sp,
            rhs: Operand::Immediate(n),
            width: Double,
            sub,
            flags: false,
            carry: false,
        } => {
            let n = i32::try_from(n).ok()?;
            let n = if sub { -n } else { n };
            match dst {
                Reg::Sp => Step::StackAdjust(n),
                X(d) => Step::StackOffset(d, n),
                _ => return None,
            }
        }
        Op::Logic {
            dst: X(d),
            lhs: X(a),
            rhs: Operand::Register(X(b)),
            width,
            kind: Logic::Xor,
            invert: false,
        } => match width {
            Double => Step::Xor64(d, a, b),
            Width::Word => Step::Xor32(d, a, b),
        },
        Op::Logic {
            dst: X(d),
            lhs: X(a),
            rhs: Operand::Immediate(n),
            kind: Logic::And,
            invert: false,
            ..
        } => match u32::try_from(n) {
            Ok(mask) => Step::And(d, a, mask),
            Err(_) => Step::Clear(d, a, u32::try_from(!n).ok()?),
        },
        Op::Multiply {
            dst: X(d),
            first: X(a),
            second: X(b),
            add: Reg::Zero,
            width: Width::Word,
            sub: false,
            long: None,
        } => Step::Multiply32(d, a, b),
        Op::Add {
            dst: Reg::Zero,
            lhs: X(a),
            rhs,
            width,
            sub: true,
            flags: true,
            carry: false,
        } => match (width, rhs) {
            (Double, Operand::Register(X(b))) => Step::Compare64(a, b),
            (Width::Word, Operand::Register(X(b))) => Step::Compare32(a, b),
            (Double, Operand::Immediate(imm)) => {
                Step::CompareImmediate64(a, u32::try_from(imm).ok()?)
            }
            (Width::Word, Operand::Immediate(imm)) => {
                Step::CompareImmediate32(a, u32::try_from(imm).ok()?)
            }
            _ => return None,
        },
        Op::Bitfield {
            dst: X(dst),
            source: X(src),
            width,
            rotate,
            sign,
            keep: false,
            top_mask,
            ..
        } => {
            // Align the source field's high bit with bit 63 before shifting it
            // to the top of the destination field. Wrapping forms insert zeros
            // below the result. Word operations discard bits above bit 31.
            let bits = width.bits();
            let right = top_mask.leading_zeros();
            let left = (right.wrapping_sub(rotate) & (bits - 1)) + (64 - bits);
            Step::Bitfield(dst, src, left as u8, right as u8, sign.map(|_| width))
        }
        Op::Add {
            dst: X(d),
            lhs: X(a),
            rhs: Operand::Shifted(X(b), Shift::Left, n),
            width,
            sub: false,
            flags: false,
            carry: false,
        } => Step::AddShift(d, a, b, width, n as u8),
        Op::Add {
            dst: X(d),
            lhs: X(a),
            rhs: Operand::Extended(X(b), 32, signed, n),
            width: Double,
            sub: false,
            flags: false,
            carry: false,
        } => Step::AddExtended(d, a, b, signed, n as u8),
        Op::Logic {
            dst: X(d),
            lhs: X(a),
            rhs,
            kind,
            width,
            invert: false,
        } => {
            let (b, shift, n) = match rhs {
                Operand::Register(X(b)) => (b, Shift::Left, 0),
                Operand::Shifted(X(b), shift, n) => (b, shift, n as u8),
                _ => return None,
            };
            Step::Logic(d, a, b, kind, width, shift, n)
        }
        Op::Logic {
            dst: Reg::Zero,
            lhs: X(a),
            rhs: Operand::Immediate(n),
            kind: Logic::Test,
            width,
            invert: false,
        } => Step::TestImmediate(a, width, u32::try_from(n).ok()?),
        // CMN with a positive, small immediate has the same NZCV as
        // subtraction of the negated immediate. Zero would differ on carry.
        Op::Add {
            dst: Reg::Zero,
            lhs: X(a),
            rhs: Operand::Immediate(n),
            width,
            sub: false,
            flags: true,
            carry: false,
        } if n > 0 && n <= 0xfff000 => match width {
            Width::Word => Step::CompareImmediate32(a, (n as u32).wrapping_neg()),
            Double => Step::CompareNegative64(a, n as u32),
        },
        Op::Add {
            dst: X(d),
            lhs: X(a),
            rhs: Operand::Immediate(n),
            width,
            sub,
            flags: true,
            carry: false,
        } if sub || n != 0 => {
            // For nonzero add immediates, subtraction of the negated value
            // produces the same carry and signed overflow. ADDS #0 is special.
            let n = i32::try_from(n).ok()?;
            Step::SubtractFlags(d, a, width, if sub { n } else { -n })
        }
        Op::Move {
            dst: X(d),
            value,
            shift,
            width,
            kind: Move::Negate,
        } => match width {
            Width::Word => Step::Constant(d, !((value << shift) as u32)),
            Double => Step::Negative(d, u32::try_from(value << shift).ok()?),
        },
        Op::Logic {
            dst: X(d),
            lhs: Reg::Zero,
            rhs: Operand::Immediate(n),
            kind: Logic::Or,
            invert: false,
            ..
        } => Step::Constant(d, u32::try_from(n).ok()?),
        Op::Multiply {
            dst: X(d),
            first: X(a),
            second: X(b),
            add: X(c),
            width,
            sub: false,
            long: None,
        } => Step::MultiplyAdd(d, a, b, c, width),
        Op::Binary {
            dst: X(d),
            first: X(a),
            second: X(b),
            width,
            kind: Binary::Shift(shift),
        } => Step::ShiftRegister(d, a, b, width, shift),
        Op::Transfer(transfer) => return lower_transfer(transfer),
        Op::Branch(branch) => match branch {
            Branch::Direct(offset, false) => Step::Jump(offset as i32),
            Branch::Direct(offset, true) => Step::Call(offset as i32),
            Branch::Register(X(reg), call) => Step::Register(reg, call),
            Branch::Condition(condition, offset) => {
                Step::Conditional(CONDITION_MASKS[condition as usize], offset as i32)
            }
            Branch::Compare(X(reg), Double, ne, offset) => Step::Test64(reg, ne, offset as i32),
            Branch::Compare(X(reg), Width::Word, ne, offset) => {
                Step::Test32(reg, ne, offset as i32)
            }
            Branch::Bit(X(reg), bit, ne, offset) => Step::Bit(reg, bit as u8, ne, offset as i32),
            _ => return None,
        },
        _ => return None,
    })
}

fn lower_transfer(transfer: Transfer) -> Option<Step> {
    use Reg::X;
    use Width::Double;
    Some(match transfer {
        Transfer {
            address: Address::Offset(base, Operand::Immediate(imm)),
            first: DataReg::General(X(a)),
            second: Some(DataReg::General(X(b))),
            sign: None,
            bytes,
            load,
        } => {
            let offset = i16::try_from(imm as i64).ok()?;
            match (load, bytes) {
                (true, 8) => Step::LoadPair(a, b, base, offset),
                (false, 8) => Step::StorePair(a, b, base, offset),
                (true, 4) => Step::LoadPair32(a, b, base, offset),
                (false, 4) => Step::StorePair32(a, b, base, offset),
                _ => return None,
            }
        }
        Transfer {
            address: Address::PreIndex(Reg::Sp, n),
            first: DataReg::General(X(a)),
            second: Some(DataReg::General(X(b))),
            sign: None,
            bytes: 8,
            load: false,
        } => Step::PushPair(a, b, i16::try_from(n).ok()?),
        Transfer {
            address: Address::PostIndex(Reg::Sp, n),
            first: DataReg::General(X(a)),
            second: Some(DataReg::General(X(b))),
            sign: None,
            bytes: 8,
            load: true,
        } => Step::PopPair(a, b, i16::try_from(n).ok()?),
        Transfer {
            address: Address::Offset(base, Operand::Extended(X(reg), bits, signed, shift)),
            first: DataReg::General(X(a)),
            second: None,
            sign,
            bytes,
            load,
        } => {
            let extension = match (bits, signed) {
                (64, _) => Extension::None,
                (32, true) => Extension::Signed,
                (32, false) => Extension::Unsigned,
                _ => return None,
            };
            let index = Index {
                reg,
                extension,
                shift: shift as u8,
            };
            match (load, sign) {
                (true, None) => Step::LoadIndex(a, base, index, bytes),
                (true, Some(Double)) => Step::LoadSignedIndex(a, base, index, bytes),
                (false, None) => Step::StoreIndex(a, base, index, bytes),
                _ => return None,
            }
        }
        Transfer {
            address: Address::Offset(base, Operand::Immediate(imm)),
            first: DataReg::General(reg),
            second: None,
            sign: None,
            bytes: 2,
            load: false,
        } => Step::Store16(reg, base, i16::try_from(imm as i64).ok()?),
        Transfer {
            address: Address::Offset(base, Operand::Immediate(imm)),
            first: DataReg::General(X(reg)),
            second: None,
            sign: None,
            bytes,
            load,
        } => {
            let offset = i32::try_from(imm as i64).ok()?;
            match (load, bytes) {
                (true, 8) => Step::Load64(reg, base, offset),
                (true, 4) => Step::Load32(reg, base, offset),
                (false, 1) => Step::Store8(reg, base, offset),
                (true, 2) => Step::Load16(reg, base, offset),
                (true, 1) => Step::Load8(reg, base, offset),
                (false, 8) => Step::Store64(reg, base, offset),
                (false, 4) => Step::Store32(reg, base, offset),
                _ => return None,
            }
        }
        _ => return None,
    })
}
