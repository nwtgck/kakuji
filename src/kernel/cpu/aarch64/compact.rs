//! Store common decoded instructions in a fixed-size slot. Everything else
//! refers to the original operation in the same line. Neither form contains
//! host addresses, and both use the same checked memory accessors.

mod lower;
#[cfg(test)]
mod tests;

use super::super::decode::Shift;
use super::{
    C, Interpreter, LINE_MASK, LINE_WORDS, Logic, N, Op, Reg, Registers, Stop, V, Width, Z,
    sign_extend, word_index,
};
use lower::lower;

#[derive(Clone, Copy)]
enum Step {
    // Reach a new branch target without consuming its instruction budget.
    Missing,
    Hint,
    Extended(u16),
    Load64(u8, Reg, i32),
    Load32(u8, Reg, i32),
    Load8(u8, Reg, i32),
    Store64(u8, Reg, i32),
    Store32(u8, Reg, i32),
    Store8(u8, Reg, i32),
    Load16(u8, Reg, i32),
    LoadPair(u8, u8, Reg, i16),
    StorePair(u8, u8, Reg, i16),
    LoadIndex(u8, Reg, Index, u8),
    StoreIndex(u8, Reg, Index, u8),
    LoadSignedIndex(u8, Reg, Index, u8),
    PopPair(u8, u8, i16),
    PushPair(u8, u8, i16),
    LoadPair32(u8, u8, Reg, i16),
    StorePair32(u8, u8, Reg, i16),
    Sub64(u8, u8, u8),
    Add32(u8, u8, u8),
    Sub32(u8, u8, u8),
    Xor32(u8, u8, u8),
    Xor64(u8, u8, u8),
    And(u8, u8, u32),
    Clear(u8, u8, u32),
    Multiply32(u8, u8, u8),
    FromSp(u8),
    ToSp(u8),
    StackAdjust(i32),
    StackOffset(u8, i32),
    Copy64(u8, u8),
    Copy32(u8, u8),
    Constant(u8, u32),
    Relative(u8, i32),
    Increment64(u8, u8, i32),
    Increment32(u8, u8, i32),
    Add64(u8, u8, u8),
    Compare64(u8, u8),
    Compare32(u8, u8),
    CompareImmediate64(u8, u32),
    CompareImmediate32(u8, u32),
    Jump(i32),
    Call(i32),
    Register(u8, bool),
    Conditional(u16, i32),
    Test64(u8, bool, i32),
    Test32(u8, bool, i32),
    Bit(u8, u8, bool, i32),
    ShiftRegister(u8, u8, u8, Width, Shift),
    MultiplyAdd(u8, u8, u8, u8, Width),
    Bitfield(u8, u8, u8, u8, Option<Width>),
    AddShift(u8, u8, u8, Width, u8),
    AddExtended(u8, u8, u8, bool, u8),
    Logic(u8, u8, u8, Logic, Width, Shift, u8),
    TestImmediate(u8, Width, u32),
    CompareNegative64(u8, u32),
    SubtractFlags(u8, u8, Width, i32),
    Negative(u8, u32),
}

#[derive(Clone, Copy)]
enum Extension {
    None,
    Signed,
    Unsigned,
}

#[derive(Clone, Copy)]
struct Index {
    reg: u8,
    extension: Extension,
    shift: u8,
}

impl Index {
    fn offset(self, regs: &Registers) -> u64 {
        let value = regs.x[self.reg as usize];
        let value = match self.extension {
            Extension::None => value,
            Extension::Signed => value as i32 as i64 as u64,
            Extension::Unsigned => value as u32 as u64,
        };
        value << self.shift
    }
}

const _: () = assert!(size_of::<Step>() == 8);

// Each address maps to exactly one step. Displacements are relative to
// that address, even when execution enters midway through the line.
pub(super) struct Instructions {
    steps: [Step; LINE_WORDS],
    extra: Vec<Op>,
}

impl Instructions {
    pub(super) fn clear(&mut self) {
        self.steps.fill(Step::Missing);
        self.extra.clear();
    }

    pub(super) fn empty() -> Self {
        Self {
            steps: [Step::Missing; LINE_WORDS],
            extra: Vec::new(),
        }
    }

    pub(super) fn ready(&self, pc: u64) -> bool {
        !matches!(self.steps[word_index(pc)], Step::Missing)
    }

    pub(super) fn insert(&mut self, pc: u64, op: Op) {
        debug_assert!(!self.ready(pc));
        let step = if let Some(step) = lower(op, pc) {
            step
        } else {
            let index = u16::try_from(self.extra.len()).expect("at most one operation per slot");
            self.extra.push(op);
            Step::Extended(index)
        };
        self.steps[word_index(pc)] = step;
    }
}

// Align the sign bit of a W or X register with bit 63. A single subtraction
// then yields the sign, zero, no-borrow and signed overflow flags for either width.
fn comparison<const SHIFT: u32>(a: u64, b: u64) -> u32 {
    let left = a << SHIFT;
    let right = b << SHIFT;
    let result = left.wrapping_sub(right);
    let overflow = (left ^ right) & (left ^ result);
    ((result >> 32) as u32 & N)
        | if left == right { Z } else { 0 }
        | if left >= right { C } else { 0 }
        | ((overflow >> 35) as u32 & V)
}

// Only a successfully fetched guest PC enters the loop. It fits in
// 48 bits and is word-aligned. Shifting it by eight leaves room below it
// for ten counter bits and above it for signed PC-relative displacements.
// A direct AArch64 branch reaches at most 128 MiB in either direction.
#[derive(Clone, Copy)]
pub(super) struct Cursor(u64);

impl Cursor {
    const SHIFT: u32 = 8;
    const COUNT_BITS: u32 = Self::SHIFT + 2;
    pub(super) const LIMIT: u64 = 1 << (Self::COUNT_BITS - 1);
    const COUNT_MASK: u64 = 2 * Self::LIMIT - 1;
    const BASE_MASK: u64 = !LINE_MASK << Self::SHIFT;

    pub(super) fn new(pc: u64, count: u64) -> Self {
        debug_assert!(pc < super::USER_END && (pc & 3) == 0);
        debug_assert!(count <= Self::LIMIT);
        Self((pc << Self::SHIFT) | count)
    }

    pub(super) fn count(self) -> u64 {
        self.0 & Self::COUNT_MASK
    }

    pub(super) fn pc(self) -> u64 {
        (self.0 >> Self::COUNT_BITS) << 2
    }

    // Adding one tick cannot carry into the PC. The loop stops as soon
    // as LIMIT is reached, while there is still one bit for that tick.
    fn advance(self, displacement: i32) -> Self {
        Self(
            self.0
                .wrapping_add(((displacement as u64) << Self::SHIFT) | 1),
        )
    }

    fn line(self) -> u64 {
        self.0 & Self::BASE_MASK
    }

    fn leaves(self, line: u64) -> bool {
        self.0 & (Self::BASE_MASK | Self::LIMIT) != line
    }

    fn signed_pc(self) -> u64 {
        ((self.0 as i64 >> Self::COUNT_BITS) << 2) as u64
    }
}

const _: () = assert!(super::USER_END <= (1u64 << 48));

impl Interpreter {
    #[cfg(test)]
    pub(super) fn run_compact<const TRACK_WRITES: bool>(
        &mut self,
        line: &Instructions,
        pc: &mut u64,
        retired: &mut u64,
        remaining: &mut u64,
    ) -> Result<(), Stop> {
        let initial = Cursor::LIMIT - (*remaining).min(Cursor::LIMIT);
        let mut cursor = Cursor::new(*pc, initial);
        let result =
            self.dispatch::<TRACK_WRITES>(line, retired.wrapping_sub(initial), &mut cursor);
        let done = cursor.count() - initial;
        *retired += done;
        *remaining -= done;
        match result {
            Ok(target) => {
                *pc = target;
                Ok(())
            }
            Err(stop) => {
                *pc = cursor.pc();
                Err(stop)
            }
        }
    }

    #[inline(always)]
    pub(super) fn dispatch<const TRACK_WRITES: bool>(
        &mut self,
        line: &Instructions,
        retired: u64,
        ip: &mut Cursor,
    ) -> Result<u64, Stop> {
        let generation = self.code_generation;
        let start = ip.line();
        let mut cursor = *ip;
        loop {
            let step = &line.steps[word_index(cursor.0 >> Cursor::SHIFT)];
            let here = cursor.pc();
            let mut next = cursor.advance(4);
            // A fault leaves the PC and count on the interrupted instruction.
            let fault = |_: &Stop| *ip = cursor;
            let x = &mut self.regs.x;
            match *step {
                Step::Copy64(dst, src) => x[dst as usize] = x[src as usize],
                Step::Copy32(dst, src) => x[dst as usize] = x[src as usize] as u32 as u64,
                Step::Constant(dst, value) => x[dst as usize] = value as u64,
                Step::Relative(dst, offset) => {
                    x[dst as usize] = here.wrapping_add_signed(offset as i64)
                }
                Step::Increment64(dst, src, n) => {
                    x[dst as usize] = x[src as usize].wrapping_add_signed(n as i64)
                }
                Step::Increment32(dst, src, n) => {
                    x[dst as usize] = (x[src as usize] as u32).wrapping_add_signed(n) as u64
                }
                Step::Add64(dst, a, b) => {
                    x[dst as usize] = x[a as usize].wrapping_add(x[b as usize])
                }
                Step::Sub64(d, a, b) => x[d as usize] = x[a as usize].wrapping_sub(x[b as usize]),
                Step::Sub32(d, a, b) => {
                    x[d as usize] = (x[a as usize] as u32).wrapping_sub(x[b as usize] as u32) as u64
                }
                Step::Add32(d, a, b) => {
                    x[d as usize] = (x[a as usize] as u32).wrapping_add(x[b as usize] as u32) as u64
                }
                Step::Xor64(d, a, b) => x[d as usize] = x[a as usize] ^ x[b as usize],
                Step::Xor32(d, a, b) => {
                    x[d as usize] = (x[a as usize] ^ x[b as usize]) as u32 as u64
                }
                Step::Clear(d, a, n) => x[d as usize] = x[a as usize] & !u64::from(n),
                Step::And(d, a, n) => x[d as usize] = x[a as usize] & n as u64,
                Step::Multiply32(d, a, b) => {
                    x[d as usize] = (x[a as usize] as u32).wrapping_mul(x[b as usize] as u32) as u64
                }
                Step::FromSp(d) => x[d as usize] = self.regs.sp,
                Step::ToSp(s) => self.regs.sp = x[s as usize],
                Step::StackAdjust(n) => self.regs.sp = self.regs.sp.wrapping_add_signed(n as i64),
                Step::StackOffset(d, n) => {
                    x[d as usize] = self.regs.sp.wrapping_add_signed(n as i64)
                }
                Step::LoadPair(a, b, base, n) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add_signed(n as i64);
                    let pair = u128::from_le_bytes(self.load_bytes(address).inspect_err(fault)?);
                    self.regs.x[a as usize] = pair as u64;
                    self.regs.x[b as usize] = (pair >> 64) as u64;
                }
                Step::StorePair(a, b, base, n) => {
                    let pair = (x[a as usize] as u128) | ((x[b as usize] as u128) << 64);
                    self.store(
                        self.value(base, Width::Double)
                            .wrapping_add_signed(n as i64),
                        &pair.to_le_bytes(),
                    )
                    .inspect_err(fault)?;
                }
                Step::PushPair(a, b, n) => {
                    let address = self.regs.sp.wrapping_add_signed(n as i64);
                    let pair = (x[a as usize] as u128) | ((x[b as usize] as u128) << 64);
                    self.store(address, &pair.to_le_bytes())
                        .inspect_err(fault)?;
                    self.regs.sp = address;
                }
                Step::PopPair(a, b, n) => {
                    let pair =
                        u128::from_le_bytes(self.load_bytes(self.regs.sp).inspect_err(fault)?);
                    self.regs.x[a as usize] = pair as u64;
                    self.regs.x[b as usize] = (pair >> 64) as u64;
                    self.regs.sp = self.regs.sp.wrapping_add_signed(n as i64);
                }
                Step::StorePair32(a, b, base, n) => {
                    let value = (x[a as usize] as u32 as u64) | (x[b as usize] << 32);
                    self.store(
                        self.value(base, Width::Double)
                            .wrapping_add_signed(n as i64),
                        &value.to_le_bytes(),
                    )
                    .inspect_err(fault)?;
                }
                Step::LoadPair32(a, b, base, n) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add_signed(n as i64);
                    let pair = u64::from_le_bytes(self.load_bytes(address).inspect_err(fault)?);
                    self.regs.x[a as usize] = pair as u32 as u64;
                    self.regs.x[b as usize] = pair >> 32;
                }
                Step::LoadIndex(d, base, index, len) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add(index.offset(&self.regs));
                    self.regs.x[d as usize] =
                        self.load_scalar(address, len as usize).inspect_err(fault)?;
                }
                Step::LoadSignedIndex(d, base, index, len) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add(index.offset(&self.regs));
                    let value = self.load_scalar(address, len as usize).inspect_err(fault)?;
                    self.regs.x[d as usize] = sign_extend(value, u32::from(len) * 8) as u64;
                }
                Step::StoreIndex(d, base, index, len) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add(index.offset(&self.regs));
                    self.store(
                        address,
                        &self.regs.x[d as usize].to_le_bytes()[..len as usize],
                    )
                    .inspect_err(fault)?;
                }
                Step::Load16(reg, base, n) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add_signed(n as i64);
                    self.regs.x[reg as usize] =
                        u16::from_le_bytes(self.load_bytes(address).inspect_err(fault)?) as u64;
                }
                Step::Store8(reg, base, n) => {
                    let bytes = [x[reg as usize] as u8];
                    self.store(
                        self.value(base, Width::Double)
                            .wrapping_add_signed(n as i64),
                        &bytes,
                    )
                    .inspect_err(fault)?;
                }
                Step::Load64(reg, base, n) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add_signed(n as i64);
                    self.regs.x[reg as usize] =
                        u64::from_le_bytes(self.load_bytes(address).inspect_err(fault)?);
                }
                Step::Load32(reg, base, n) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add_signed(n as i64);
                    self.regs.x[reg as usize] =
                        u32::from_le_bytes(self.load_bytes(address).inspect_err(fault)?) as u64;
                }
                Step::Load8(reg, base, n) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add_signed(n as i64);
                    self.regs.x[reg as usize] =
                        self.load_bytes::<1>(address).inspect_err(fault)?[0] as u64;
                }
                Step::Store64(reg, base, n) => {
                    let bytes = x[reg as usize].to_le_bytes();
                    self.store(
                        self.value(base, Width::Double)
                            .wrapping_add_signed(n as i64),
                        &bytes,
                    )
                    .inspect_err(fault)?;
                }
                Step::Store32(reg, base, n) => {
                    let bytes = (x[reg as usize] as u32).to_le_bytes();
                    self.store(
                        self.value(base, Width::Double)
                            .wrapping_add_signed(n as i64),
                        &bytes,
                    )
                    .inspect_err(fault)?;
                }
                Step::Compare64(a, b) => {
                    self.regs.nzcv = comparison::<0>(x[a as usize], x[b as usize])
                }
                Step::Compare32(a, b) => {
                    self.regs.nzcv = comparison::<32>(x[a as usize], x[b as usize])
                }
                Step::CompareImmediate64(a, b) => {
                    self.regs.nzcv = comparison::<0>(x[a as usize], b as u64)
                }
                Step::CompareImmediate32(a, b) => {
                    self.regs.nzcv = comparison::<32>(x[a as usize], b as u64)
                }
                Step::Conditional(mask, n) => {
                    if mask & (1 << (self.regs.nzcv >> 28)) != 0 {
                        next = cursor.advance(n);
                    }
                }
                Step::Jump(n) => next = cursor.advance(n),
                Step::Call(n) => {
                    x[30] = here.wrapping_add(4);
                    next = cursor.advance(n);
                }
                Step::Register(reg, call) => {
                    let target = x[reg as usize];
                    if call {
                        x[30] = here.wrapping_add(4);
                    }
                    if target >= super::USER_END || target & 3 != 0 {
                        // Preserve the full target for the next fetch, even if
                        // the current instruction exhausted the budget.
                        *ip = cursor.advance(0);
                        return Ok(target);
                    }
                    next = Cursor::new(target, cursor.count() + 1);
                }
                Step::Test64(reg, ne, n) => {
                    if (x[reg as usize] != 0) == ne {
                        next = cursor.advance(n);
                    }
                }
                Step::Test32(reg, ne, n) => {
                    if (x[reg as usize] as u32 != 0) == ne {
                        next = cursor.advance(n);
                    }
                }
                Step::Bit(reg, bit, ne, n) => {
                    if (x[reg as usize] & (1 << bit) != 0) == ne {
                        next = cursor.advance(n);
                    }
                }
                Step::Missing => {
                    *ip = cursor;
                    return Ok(here);
                }
                Step::Bitfield(dst, src, left, right, signed) => {
                    let value = x[src as usize] << left;
                    x[dst as usize] = match signed {
                        None => value >> right,
                        Some(width) => ((value as i64 >> right) as u64) & width.mask(),
                    };
                }
                Step::AddShift(d, a, b, width, n) => {
                    x[d as usize] = x[a as usize].wrapping_add(x[b as usize] << n) & width.mask();
                }
                Step::AddExtended(d, a, b, signed, n) => {
                    let operand = x[b as usize] as u32;
                    let extended = if signed {
                        operand as i32 as u64
                    } else {
                        operand as u64
                    };
                    x[d as usize] = x[a as usize].wrapping_add(extended << n);
                }
                Step::Logic(d, a, b, kind, width, shift, n) => {
                    let lhs = x[a as usize];
                    let rhs = shift.apply(x[b as usize], width, u32::from(n));
                    let result = match kind {
                        Logic::And | Logic::Test => lhs & rhs,
                        Logic::Or => lhs | rhs,
                        Logic::Xor => lhs ^ rhs,
                    } & width.mask();
                    if matches!(kind, Logic::Test) {
                        self.regs.nzcv = Self::nz_flags(result, width);
                    }
                    x[d as usize] = result;
                }
                Step::TestImmediate(a, width, n) => {
                    self.regs.nzcv = Self::nz_flags(x[a as usize] & u64::from(n), width)
                }
                Step::CompareNegative64(a, n) => {
                    self.regs.nzcv = comparison::<0>(x[a as usize], u64::from(n).wrapping_neg())
                }
                Step::SubtractFlags(d, a, width, n) => {
                    let lhs = x[a as usize];
                    let rhs = n as u64;
                    self.regs.nzcv = match width {
                        Width::Word => comparison::<32>(lhs, rhs),
                        Width::Double => comparison::<0>(lhs, rhs),
                    };
                    x[d as usize] = lhs.wrapping_sub(rhs) & width.mask();
                }
                Step::Negative(d, n) => x[d as usize] = !u64::from(n),
                Step::MultiplyAdd(d, a, b, c, width) => {
                    x[d as usize] = x[a as usize]
                        .wrapping_mul(x[b as usize])
                        .wrapping_add(x[c as usize])
                        & width.mask();
                }
                Step::ShiftRegister(d, a, b, width, shift) => {
                    let n = x[b as usize] as u32 & (width.bits() - 1);
                    x[d as usize] = shift.apply(x[a as usize], width, n);
                }
                Step::Hint => {}
                Step::Extended(index) => {
                    let elapsed = cursor.count();
                    let target = self
                        .step(
                            &line.extra[index as usize],
                            here,
                            retired.wrapping_add(elapsed),
                        )
                        .inspect_err(fault)?;
                    if target >= super::USER_END || target & 3 != 0 {
                        // Preserve the full target for the next fetch, even if
                        // the current instruction exhausted the budget.
                        *ip = cursor.advance(0);
                        return Ok(target);
                    }
                    next = Cursor::new(target, cursor.count() + 1);
                }
            }

            cursor = next;
            if next.leaves(start) || (TRACK_WRITES && self.code_generation != generation) {
                *ip = next;
                return Ok(next.signed_pc());
            }
        }
    }
}
