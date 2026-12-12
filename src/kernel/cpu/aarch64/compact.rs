//! Store common decoded instructions in a fixed-size slot. Everything else
//! refers to the original operation in the same line. Neither form contains
//! host addresses, and both use the same checked memory accessors.

mod lower;
#[cfg(test)]
mod tests;

use super::super::decode::Shift;
use super::{
    C, Interpreter, LINE_MASK, LINE_WORDS, Logic, N, Op, Reg, Registers, Stop, V, Width, Z,
    line_start, sign_extend, word_index,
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

impl Interpreter {
    #[inline(always)]
    pub(super) fn run_compact<const TRACK_WRITES: bool>(
        &mut self,
        line: &Instructions,
        pc: &mut u64,
        retired: &mut u64,
        remaining: &mut u64,
    ) -> Result<(), Stop> {
        let start = line_start(*pc);
        let generation = self.code_generation;
        loop {
            let step = &line.steps[word_index(*pc)];
            let mut next = pc.wrapping_add(4);
            let x = &mut self.regs.x;
            match *step {
                Step::Copy64(dst, src) => x[dst as usize] = x[src as usize],
                Step::Copy32(dst, src) => x[dst as usize] = x[src as usize] as u32 as u64,
                Step::Constant(dst, value) => x[dst as usize] = value as u64,
                Step::Relative(dst, offset) => {
                    x[dst as usize] = pc.wrapping_add_signed(offset as i64)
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
                    let pair = u128::from_le_bytes(self.load_bytes(address)?);
                    self.regs.x[a as usize] = pair as u64;
                    self.regs.x[b as usize] = (pair >> 64) as u64;
                }
                Step::StorePair(a, b, base, n) => {
                    let pair = (x[a as usize] as u128) | ((x[b as usize] as u128) << 64);
                    self.store(
                        self.value(base, Width::Double)
                            .wrapping_add_signed(n as i64),
                        &pair.to_le_bytes(),
                    )?;
                }
                Step::PushPair(a, b, n) => {
                    let address = self.regs.sp.wrapping_add_signed(n as i64);
                    let pair = (x[a as usize] as u128) | ((x[b as usize] as u128) << 64);
                    self.store(address, &pair.to_le_bytes())?;
                    self.regs.sp = address;
                }
                Step::PopPair(a, b, n) => {
                    let pair = u128::from_le_bytes(self.load_bytes(self.regs.sp)?);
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
                    )?;
                }
                Step::LoadPair32(a, b, base, n) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add_signed(n as i64);
                    let pair = u64::from_le_bytes(self.load_bytes(address)?);
                    self.regs.x[a as usize] = pair as u32 as u64;
                    self.regs.x[b as usize] = pair >> 32;
                }
                Step::LoadIndex(d, base, index, len) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add(index.offset(&self.regs));
                    self.regs.x[d as usize] = self.load_scalar(address, len as usize)?;
                }
                Step::LoadSignedIndex(d, base, index, len) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add(index.offset(&self.regs));
                    let value = self.load_scalar(address, len as usize)?;
                    self.regs.x[d as usize] = sign_extend(value, u32::from(len) * 8) as u64;
                }
                Step::StoreIndex(d, base, index, len) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add(index.offset(&self.regs));
                    self.store(
                        address,
                        &self.regs.x[d as usize].to_le_bytes()[..len as usize],
                    )?;
                }
                Step::Load16(reg, base, n) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add_signed(n as i64);
                    self.regs.x[reg as usize] =
                        u16::from_le_bytes(self.load_bytes(address)?) as u64;
                }
                Step::Store8(reg, base, n) => {
                    let bytes = [x[reg as usize] as u8];
                    self.store(
                        self.value(base, Width::Double)
                            .wrapping_add_signed(n as i64),
                        &bytes,
                    )?;
                }
                Step::Load64(reg, base, n) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add_signed(n as i64);
                    self.regs.x[reg as usize] = u64::from_le_bytes(self.load_bytes(address)?);
                }
                Step::Load32(reg, base, n) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add_signed(n as i64);
                    self.regs.x[reg as usize] =
                        u32::from_le_bytes(self.load_bytes(address)?) as u64;
                }
                Step::Load8(reg, base, n) => {
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add_signed(n as i64);
                    self.regs.x[reg as usize] = self.load_bytes::<1>(address)?[0] as u64;
                }
                Step::Store64(reg, base, n) => {
                    let bytes = x[reg as usize].to_le_bytes();
                    self.store(
                        self.value(base, Width::Double)
                            .wrapping_add_signed(n as i64),
                        &bytes,
                    )?;
                }
                Step::Store32(reg, base, n) => {
                    let bytes = (x[reg as usize] as u32).to_le_bytes();
                    self.store(
                        self.value(base, Width::Double)
                            .wrapping_add_signed(n as i64),
                        &bytes,
                    )?;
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
                        next = pc.wrapping_add_signed(n as i64);
                    }
                }
                Step::Jump(n) => next = pc.wrapping_add_signed(n as i64),
                Step::Call(n) => {
                    x[30] = next;
                    next = pc.wrapping_add_signed(n as i64);
                }
                Step::Register(reg, call) => {
                    let target = x[reg as usize];
                    if call {
                        x[30] = next;
                    }
                    next = target;
                }
                Step::Test64(reg, ne, n) => {
                    if (x[reg as usize] != 0) == ne {
                        next = pc.wrapping_add_signed(n as i64);
                    }
                }
                Step::Test32(reg, ne, n) => {
                    if (x[reg as usize] as u32 != 0) == ne {
                        next = pc.wrapping_add_signed(n as i64);
                    }
                }
                Step::Bit(reg, bit, ne, n) => {
                    if (x[reg as usize] & (1 << bit) != 0) == ne {
                        next = pc.wrapping_add_signed(n as i64);
                    }
                }
                Step::Missing => return Ok(()),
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
                    next = self.step(&line.extra[index as usize], *pc, *retired)?
                }
            }
            *pc = next;
            *remaining -= 1;
            *retired += 1;
            if TRACK_WRITES && self.code_generation != generation {
                return Ok(());
            }
            // Leave a misaligned branch for fetch_line to report at the
            // exact target address instead of rounding it to a word index.
            if *pc & (!LINE_MASK | 3) != start || *remaining == 0 {
                return Ok(());
            }
        }
    }
}
