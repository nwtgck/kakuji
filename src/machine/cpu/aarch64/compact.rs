//! Store common decoded instructions in a fixed-size slot. Everything else
//! refers to the original operation in the same line. Neither form contains
//! host addresses, and both use the same checked memory accessors.

#[path = "compact/lower.rs"]
mod lower;
#[cfg(test)]
#[path = "compact/tests.rs"]
mod tests;

use super::super::decode::Shift;
use super::{
    C, Interpreter, LINE_MASK, LINE_WORDS, Logic, N, Op, Reg, Registers, Stop, V, Width, Z,
    sign_extend, vector_bytes, vector_words, word_index,
};
use lower::lower;

#[derive(Clone, Copy)]
enum Step {
    // Reach a new branch target without consuming its instruction budget.
    Missing,
    // Enter the exception path with the exact original encoding.
    Trap,
    Hint,
    // These forms replace only the first slot. All register numbers and
    // displacements still fit the same eight bytes as a single operation.
    HintPush(u8, u8, i16),
    PopHint(u8, u8, i16),
    CopyTwo(u8, u8, u8, u8),
    LoadTest(u8, u8, i16, i16, bool),
    SaveCopy(u8, u8, i16, u8, u8),
    LoadAdd32(u8, u8, i16, u8, i16),
    ReadTls(u8),
    ReadKernel(u8, KernelRegister),
    KernelState(u32),
    Store16(Reg, Reg, i16),
    BytesEqualZero(u8, u8, bool),
    PairBytes(u8, u8, u8, bool),
    VectorLow(u8, u8),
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
    LoopBranch(u16, i32),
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
enum KernelRegister {
    SpEl0,
    TpidrEl1,
    TcrEl1,
    ElrEl1,
    SpsrEl1,
    EsrEl1,
    FarEl1,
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

impl Step {
    // Leave the second instruction intact for jumps, timer interrupts and
    // retries. Never look past a line or speculate about an undecoded slot.
    fn followed_by(self, second: Self) -> Self {
        use Step::*;
        match (self, second) {
            (Hint, PushPair(a, b, offset)) => HintPush(a, b, offset),
            (PopPair(a, b, offset), Hint) => PopHint(a, b, offset),
            (Copy64(a, b), Copy64(c, d)) => CopyTwo(a, b, c, d),
            (StorePair(a, b, Reg::Sp, offset), Copy64(d, s)) => SaveCopy(a, b, offset, d, s),
            (Load64(r, Reg::X(base), offset), Test64(test, ne, delta))
                if r == test
                    && let (Ok(n), Ok(branch)) = (i16::try_from(offset), i16::try_from(delta)) =>
            {
                LoadTest(r, base, n, branch, ne)
            }
            (Load32(r, Reg::X(base), offset), Increment32(d, src, add))
                if r == src
                    && let (Ok(n), Ok(m)) = (i16::try_from(offset), i16::try_from(add)) =>
            {
                LoadAdd32(r, base, n, d, m)
            }
            _ => self,
        }
    }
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

    // Only linked Linux instructions in an EL1 line can reach this point.
    // These reads have no side effects. Keep writes, timer accesses and
    // interrupt mask changes on the single-step path.
    pub(super) fn insert_kernel_read(&mut self, pc: u64, word: u32) -> bool {
        let dst = (word & 31) as u8;
        if dst == 31 {
            return false;
        }
        let source = match word & !31 {
            0xd538_4100 => KernelRegister::SpEl0,
            0xd538_d080 => KernelRegister::TpidrEl1,
            0xd538_2040 => KernelRegister::TcrEl1,
            0xd538_4020 => KernelRegister::ElrEl1,
            0xd538_4000 => KernelRegister::SpsrEl1,
            0xd538_5200 => KernelRegister::EsrEl1,
            0xd538_6000 => KernelRegister::FarEl1,
            _ => return false,
        };
        self.steps[word_index(pc)] = Step::ReadKernel(dst, source);
        true
    }

    pub(super) fn kernel_state(&mut self, pc: u64, word: u32) {
        self.steps[word_index(pc)] = Step::KernelState(word);
    }

    pub(super) fn trap(&mut self, pc: u64) {
        self.steps[word_index(pc)] = Step::Trap;
    }

    pub(super) fn mark_loop_branch(&mut self, pc: u64) {
        let step = &mut self.steps[word_index(pc)];
        if let Step::Conditional(mask, delta) = *step {
            *step = Step::LoopBranch(mask, delta);
        }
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
        let index = word_index(pc);
        self.steps[index] = step;
        if index != 0 {
            self.steps[index - 1] = self.steps[index - 1].followed_by(step);
        }
    }
}

// Align the sign bit of a W or X register with bit 63. A single subtraction
// then yields the sign, zero, no-borrow and signed overflow flags for either width.
pub(super) fn comparison<const SHIFT: u32>(a: u64, b: u64) -> u32 {
    let left = a << SHIFT;
    let right = b << SHIFT;
    let result = left.wrapping_sub(right);
    let overflow = (left ^ right) & (left ^ result);
    ((result >> 32) as u32 & N)
        | if left == right { Z } else { 0 }
        | if left >= right { C } else { 0 }
        | ((overflow >> 35) as u32 & V)
}

// Only aligned PCs in the lower or upper 48-bit address range enter the
// loop. Shifting the PC by eight leaves room below it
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

    pub(super) fn accepts(pc: u64, kernel: bool) -> bool {
        (pc < super::USER_END || (kernel && pc >= !(super::USER_END - 1))) && pc & 3 == 0
    }

    pub(super) fn new(pc: u64, count: u64) -> Self {
        debug_assert!(Self::accepts(pc, true));
        debug_assert!(count <= Self::LIMIT);
        Self((pc << Self::SHIFT) | count)
    }

    pub(super) fn count(self) -> u64 {
        self.0 & Self::COUNT_MASK
    }

    pub(super) fn pc(self) -> u64 {
        // Sign extension restores a high Linux PC, including the fault PC
        // and the return address saved by a branch with link.
        ((self.0 as i64 >> Self::COUNT_BITS) << 2) as u64
    }

    // Adding one tick cannot carry into the PC. The loop stops as soon
    // as LIMIT is reached, while there is still one bit for that tick.
    fn advance(self, displacement: i32) -> Self {
        Self(
            self.0
                .wrapping_add(((displacement as u64) << Self::SHIFT) | 1),
        )
    }

    fn branch(self, mask: u16, displacement: i32, nzcv: u32) -> Self {
        let taken = mask & (1 << (nzcv >> 28)) != 0;
        self.advance(if taken { displacement } else { 4 })
    }

    // The comparison has already retired. Only consume the following
    // branch if it is decoded in this line and has its own time slot.
    // It remains independently executable as a branch target or on resume.
    #[inline(always)]
    fn after_compare(self, line: &Instructions, start: u64, nzcv: u32) -> Self {
        if !self.leaves(start)
            && let Step::Conditional(mask, n) = line.steps[word_index(self.0 >> Self::SHIFT)]
        {
            return self.branch(mask, n, nzcv);
        }
        self
    }

    fn line(self) -> u64 {
        self.0 & Self::BASE_MASK
    }

    fn leaves(self, line: u64) -> bool {
        self.0 & (Self::BASE_MASK | Self::LIMIT) != line
    }
}

const _: () = assert!(super::USER_END <= (1u64 << 48));

impl Interpreter {
    // The second instruction is known to be in this line.
    // A page walk may update an access flag even on a load. Check for a
    // write to the executing frame before retiring any more instructions.
    #[inline(always)]
    fn can_pair(&self, next: Cursor) -> bool {
        next.count() < Cursor::LIMIT && self.executing_frame != super::batch::INVALID
    }

    #[inline(always)]
    fn save_pair(&mut self, address: u64, a: u8, b: u8) -> Result<(), Stop> {
        let pair =
            u128::from(self.regs.x[a as usize]) | (u128::from(self.regs.x[b as usize]) << 64);
        self.store(address, &pair.to_le_bytes())
    }

    #[inline(always)]
    fn pop_pair(&mut self, a: u8, b: u8, n: i16) -> Result<(), Stop> {
        let pair = u128::from_le_bytes(self.load_bytes(self.regs.sp)?);
        self.regs.x[a as usize] = pair as u64;
        self.regs.x[b as usize] = (pair >> 64) as u64;
        self.regs.sp = self.regs.sp.wrapping_add_signed(n as i64);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn run_compact(
        &mut self,
        line: &Instructions,
        pc: &mut u64,
        retired: &mut u64,
        remaining: &mut u64,
    ) -> Result<(), Stop> {
        let initial = Cursor::LIMIT - (*remaining).min(Cursor::LIMIT);
        let mut cursor = Cursor::new(*pc, initial);
        let result = self.dispatch(line, &mut cursor);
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
    pub(super) fn dispatch(&mut self, line: &Instructions, ip: &mut Cursor) -> Result<u64, Stop> {
        #[cfg(test)]
        let origin = self.ticks.wrapping_sub(ip.count());
        let start = ip.line();
        let mut cursor = *ip;
        loop {
            // Only deterministic instruction tests need time at each PC.
            // A booted guest reads the host counter directly.
            #[cfg(test)]
            {
                self.ticks = origin.wrapping_add(cursor.count());
            }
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
                    let address = self
                        .value(base, Width::Double)
                        .wrapping_add_signed(n as i64);
                    self.save_pair(address, a, b).inspect_err(fault)?;
                }
                Step::PushPair(a, b, n) => {
                    let address = self.regs.sp.wrapping_add_signed(n as i64);
                    self.save_pair(address, a, b).inspect_err(fault)?;
                    self.regs.sp = address;
                }
                Step::PopPair(a, b, n) => self.pop_pair(a, b, n).inspect_err(fault)?,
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
                Step::Store16(reg, base, n) => {
                    let bytes = (self.value(reg, Width::Word) as u16).to_le_bytes();
                    self.store(
                        self.value(base, Width::Double)
                            .wrapping_add_signed(n as i64),
                        &bytes,
                    )
                    .inspect_err(fault)?;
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
                    self.regs.nzcv = comparison::<0>(x[a as usize], x[b as usize]);
                    next = next.after_compare(line, start, self.regs.nzcv);
                }
                Step::Compare32(a, b) => {
                    self.regs.nzcv = comparison::<32>(x[a as usize], x[b as usize]);
                    next = next.after_compare(line, start, self.regs.nzcv);
                }
                Step::CompareImmediate64(a, b) => {
                    self.regs.nzcv = comparison::<0>(x[a as usize], b as u64);
                    next = next.after_compare(line, start, self.regs.nzcv);
                }
                Step::CompareImmediate32(a, b) => {
                    self.regs.nzcv = comparison::<32>(x[a as usize], b as u64);
                    next = next.after_compare(line, start, self.regs.nzcv);
                }
                Step::LoopBranch(mask, n) => {
                    next = cursor.branch(mask, n, self.regs.nzcv);
                    if next.pc() != here.wrapping_add(4) {
                        *ip = next;
                        return Ok(next.pc());
                    }
                }
                Step::Conditional(mask, n) => {
                    next = cursor.branch(mask, n, self.regs.nzcv);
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
                // Keep the exact single-step implementation and leave the
                // batch for a new IRQ and translation check, even on ERET.
                Step::KernelState(word) if !self.sys.user => {
                    let target = self.privileged(word, here).inspect_err(fault)?;
                    *ip = cursor.advance(0);
                    return Ok(target);
                }
                Step::Missing | Step::Trap | Step::KernelState(_) => {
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
                Step::ReadTls(d) => x[d as usize] = self.regs.tpidr_el0,
                Step::ReadKernel(dst, reg) => {
                    if self.sys.user {
                        *ip = cursor;
                        return Ok(here);
                    }
                    x[dst as usize] = match reg {
                        KernelRegister::SpEl0 => self.sys.sp_el0,
                        KernelRegister::TpidrEl1 => self.sys.tpidr,
                        KernelRegister::TcrEl1 => self.sys.tcr,
                        KernelRegister::ElrEl1 => self.sys.elr,
                        KernelRegister::SpsrEl1 => self.sys.spsr,
                        KernelRegister::EsrEl1 => self.sys.esr,
                        KernelRegister::FarEl1 => self.sys.far,
                    };
                }
                Step::VectorLow(d, s) => x[d as usize] = self.regs.simd[s as usize][0],
                Step::BytesEqualZero(d, s, full) => {
                    let input = vector_bytes(self.regs.simd[s as usize]);
                    let [lo, hi] = vector_words(equal_zero(&input));
                    self.regs.simd[d as usize] = [lo, if full { hi } else { 0 }];
                }
                Step::PairBytes(d, a, b, min) => {
                    let input =
                        [self.regs.simd[a as usize], self.regs.simd[b as usize]].map(vector_bytes);
                    let result = if min {
                        pair_min(&input)
                    } else {
                        pair_max(&input)
                    };
                    self.regs.simd[d as usize] = vector_words(result);
                }
                Step::Hint => {}
                Step::HintPush(a, b, n) => {
                    if next.count() < Cursor::LIMIT {
                        // The hint retired even if the pre-indexed store faults.
                        #[cfg(test)]
                        {
                            self.ticks = self.ticks.wrapping_add(1);
                        }
                        let address = self.regs.sp.wrapping_add_signed(n as i64);
                        self.save_pair(address, a, b).inspect_err(|_| *ip = next)?;
                        self.regs.sp = address;
                        next = next.advance(4);
                        if !next.leaves(start)
                            && self.executing_frame != super::batch::INVALID
                            && let Step::FromSp(d) = line.steps[word_index(next.pc())]
                        {
                            self.regs.x[d as usize] = address;
                            next = next.advance(4);
                        }
                    }
                }
                Step::PopHint(a, b, n) => {
                    self.pop_pair(a, b, n).inspect_err(fault)?;
                    if self.can_pair(next) {
                        next = next.advance(4);
                        if !next.leaves(start)
                            && let Step::Register(r, false) = line.steps[word_index(next.pc())]
                        {
                            let target = self.regs.x[r as usize];
                            // Leave an unrepresentable target to the full branch path.
                            if target < super::USER_END && target & 3 == 0 {
                                next = Cursor::new(target, next.count() + 1);
                            }
                        }
                    }
                }
                Step::SaveCopy(a, b, n, d, s) => {
                    let address = self.regs.sp.wrapping_add_signed(n as i64);
                    self.save_pair(address, a, b).inspect_err(fault)?;
                    if self.can_pair(next) {
                        self.regs.x[d as usize] = self.regs.x[s as usize];
                        next = next.advance(4);
                    }
                }
                Step::CopyTwo(a, b, c, d) => {
                    x[a as usize] = x[b as usize];
                    if next.count() < Cursor::LIMIT {
                        x[c as usize] = x[d as usize];
                        next = next.advance(4);
                    }
                }
                Step::LoadTest(r, base, n, delta, ne) => {
                    let address = x[base as usize].wrapping_add_signed(n as i64);
                    let value = u64::from_le_bytes(self.load_bytes(address).inspect_err(fault)?);
                    self.regs.x[r as usize] = value;
                    if self.can_pair(next) {
                        next = next.advance(if (value != 0) == ne { delta as i32 } else { 4 });
                    }
                }
                Step::LoadAdd32(r, base, n, d, add) => {
                    let address = x[base as usize].wrapping_add_signed(n as i64);
                    let value = u32::from_le_bytes(self.load_bytes(address).inspect_err(fault)?);
                    self.regs.x[r as usize] = value as u64;
                    if self.can_pair(next) {
                        self.regs.x[d as usize] = value.wrapping_add_signed(add as i32) as u64;
                        next = next.advance(4);
                    }
                }

                Step::Extended(index) => {
                    let target = self
                        .step(&line.extra[index as usize], here)
                        .inspect_err(fault)?;
                    // The normal fallthrough cursor already preserves a high
                    // kernel PC. Only a taken branch needs a new cursor.
                    if target != here.wrapping_add(4) {
                        if target >= super::USER_END || target & 3 != 0 {
                            *ip = cursor.advance(0);
                            return Ok(target);
                        }
                        next = Cursor::new(target, cursor.count() + 1);
                    }
                }
            }

            cursor = next;
            if next.leaves(start) || self.executing_frame == super::batch::INVALID {
                *ip = next;
                return Ok(next.pc());
            }
        }
    }
}

// Preserve the byte-array boundary. Folding extraction and reassembly of
// integer registers into these loops can prevent LLVM from vectorizing them.
#[inline(never)]
fn equal_zero(bytes: &[u8; 16]) -> [u8; 16] {
    bytes.map(|b| if b == 0 { 0xff } else { 0 })
}

#[inline(never)]
fn pair_min(input: &[[u8; 16]; 2]) -> [u8; 16] {
    let bytes = input.as_flattened();
    std::array::from_fn(|i| bytes[2 * i].min(bytes[2 * i + 1]))
}

#[inline(never)]
fn pair_max(input: &[[u8; 16]; 2]) -> [u8; 16] {
    let bytes = input.as_flattened();
    std::array::from_fn(|i| bytes[2 * i].max(bytes[2 * i + 1]))
}
