//! Store common decoded instructions in a fixed-size slot. Everything else
//! refers to the original operation in the same line. Neither form contains
//! host addresses, and both use the same checked memory accessors.

#[path = "compact/lower.rs"]
mod lower;
#[cfg(test)]
#[path = "compact/tests.rs"]
mod tests;

use super::super::decode::{KernelRegister, Shift};
use super::{
    C, Interpreter, LINE_MASK, LINE_WORDS, Logic, N, Op, Reg, Registers, Stop, V, Width, Z,
    sign_extend, vector_bytes, vector_words, word_index,
};
use lower::lower;

// A register number is checked when an instruction is decoded, once per
// cache fill. Index 31 has a different meaning (SP or ZR) and is handled
// by the full operand representation. Keep this bound visible in dispatch.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gpr {
    X0,
    X1,
    X2,
    X3,
    X4,
    X5,
    X6,
    X7,
    X8,
    X9,
    X10,
    X11,
    X12,
    X13,
    X14,
    X15,
    X16,
    X17,
    X18,
    X19,
    X20,
    X21,
    X22,
    X23,
    X24,
    X25,
    X26,
    X27,
    X28,
    X29,
    X30,
}

fn gpr(index: u8) -> Option<Gpr> {
    use Gpr::*;
    const ALL: [Gpr; 31] = [
        X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15, X16, X17, X18, X19,
        X20, X21, X22, X23, X24, X25, X26, X27, X28, X29, X30,
    ];
    ALL.get(index as usize).copied()
}

#[derive(Clone, Copy)]
enum Step {
    // Reach a new branch target without consuming its instruction budget.
    Missing,
    // Enter the exception path with the exact original encoding.
    Trap,
    Hint,
    // These forms replace only the first slot. All register numbers and
    // displacements still fit the same eight bytes as a single operation.
    HintPush(Gpr, Gpr, i16),
    PopHint(Gpr, Gpr, i16),
    CopyTwo(Gpr, Gpr, Gpr, Gpr),
    LoadTest(Gpr, Gpr, i16, i16, bool),
    SaveCopy(Gpr, Gpr, i16, Gpr, Gpr),
    LoadAdd32(Gpr, Gpr, i16, Gpr, i16),
    ReadTls(Gpr),
    ReadKernel(Gpr, KernelRegister),
    KernelState(u32),
    Store16(Reg, Reg, i16),
    BytesEqualZero(u8, u8, bool),
    RepeatByte(u8, Gpr),
    CompareBytes(u8, u8, u8),
    NarrowBytes(u8, u8, u8),
    PairBytes(u8, u8, u8, bool),
    Sha(u8, u8, u8, super::super::vector::Sha),
    VectorLow(Gpr, u8),
    Extended(u16),
    Load64(Gpr, Reg, i32),
    Load32(Gpr, Reg, i32),
    Load8(Gpr, Reg, i32),
    Store64(Gpr, Reg, i32),
    Store32(Gpr, Reg, i32),
    Store8(Gpr, Reg, i32),
    Load16(Gpr, Reg, i32),
    VectorPair(u8, u8, Reg, i16, bool),
    VectorTransfer(u8, Reg, i16, bool),
    LoadPost(Gpr, Reg, i16, u8),
    LoadPair(Gpr, Gpr, Reg, i16),
    StorePair(Gpr, Gpr, Reg, i16),
    LoadIndex(Gpr, Reg, Index, u8),
    StoreIndex(Gpr, Reg, Index, u8),
    LoadSignedIndex(Gpr, Reg, Index, u8),
    PopPair(Gpr, Gpr, i16),
    PushPair(Gpr, Gpr, i16),
    LoadPair32(Gpr, Gpr, Reg, i16),
    StorePair32(Gpr, Gpr, Reg, i16),
    Sub64(Gpr, Gpr, Gpr),
    Add32(Gpr, Gpr, Gpr),
    Sub32(Gpr, Gpr, Gpr),
    Xor32(Gpr, Gpr, Gpr),
    Xor64(Gpr, Gpr, Gpr),
    And(Gpr, Gpr, u32),
    Clear(Gpr, Gpr, u32),
    Multiply32(Gpr, Gpr, Gpr),
    MultiplyLong(Gpr, Gpr, Gpr, Option<Gpr>, bool),
    FromSp(Gpr),
    ToSp(Gpr),
    StackAdjust(i32),
    StackOffset(Gpr, i32),
    Copy64(Gpr, Gpr),
    Copy32(Gpr, Gpr),
    Constant(Gpr, u32),
    Relative(Gpr, i32),
    Increment64(Gpr, Gpr, i32),
    Increment32(Gpr, Gpr, i32),
    Add64(Gpr, Gpr, Gpr),
    Select(Gpr, Option<Gpr>, Option<Gpr>, Width, u16, bool),
    CompareIf(Gpr, u8, Width, u16, u8),
    SubtractRegs(Gpr, Gpr, Gpr, Width),
    Compare64(Gpr, Gpr),
    Compare32(Gpr, Gpr),
    CompareImmediate64(Gpr, u32),
    CompareImmediate32(Gpr, u32),
    Jump(i32),
    Call(i32),
    Register(Gpr, bool),
    Conditional(u16, i32),
    LoopBranch(u16, i32),
    Test64(Gpr, bool, i32),
    Test32(Gpr, bool, i32),
    Bit(Gpr, u8, bool, i32),
    ShiftRegister(Gpr, Gpr, Gpr, Width, Shift),
    MultiplyAdd(Gpr, Gpr, Gpr, Gpr, Width),
    Bitfield(Gpr, Gpr, u8, u8, Option<Width>),
    AddShift(Gpr, Gpr, Gpr, Width, u8),
    AddRight(Gpr, Gpr, Gpr, Width, u8, bool),
    AddExtended(Gpr, Gpr, Gpr, bool, u8),
    Logic(Gpr, Gpr, Gpr, Logic, Width, Shift, u8),
    TestImmediate(Gpr, Width, u32),
    CompareNegative64(Gpr, u32),
    SubtractFlags(Gpr, Gpr, Width, i32),
    Negative(Gpr, u32),
}

impl KernelRegister {
    #[inline]
    pub(super) fn read(self, sys: &super::Sys) -> u64 {
        match self {
            Self::SpEl0 => sys.sp_el0,
            Self::TpidrEl1 => sys.tpidr,
            Self::TcrEl1 => sys.tcr,
            Self::ElrEl1 => sys.elr,
            Self::SpsrEl1 => sys.spsr,
            Self::EsrEl1 => sys.esr,
            Self::FarEl1 => sys.far,
        }
    }
}

#[derive(Clone, Copy)]
enum Extension {
    None,
    Signed,
    Unsigned,
}

#[derive(Clone, Copy)]
struct Index {
    reg: Gpr,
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
                    && let Some(base) = gpr(base)
                    && let (Ok(n), Ok(branch)) = (i16::try_from(offset), i16::try_from(delta)) =>
            {
                LoadTest(r, base, n, branch, ne)
            }
            (Load32(r, Reg::X(base), offset), Increment32(d, src, add))
                if r == src
                    && let Some(base) = gpr(base)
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
        let Some(dst) = gpr((word & 31) as u8) else {
            return false;
        };
        let Some(source) = KernelRegister::decode_read(word) else {
            return false;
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

    fn line(self) -> u64 {
        self.0 & Self::BASE_MASK
    }

    fn leaves(self, line: u64) -> bool {
        self.0 & (Self::BASE_MASK | Self::LIMIT) != line
    }
}

const _: () = assert!(super::USER_END <= (1u64 << 48));

impl Interpreter {
    #[inline(always)]
    fn save_pair(&mut self, address: u64, a: Gpr, b: Gpr) -> Result<(), Stop> {
        let pair =
            u128::from(self.regs.x[a as usize]) | (u128::from(self.regs.x[b as usize]) << 64);
        self.store(address, &pair.to_le_bytes())
    }

    #[inline(always)]
    fn pop_pair(&mut self, a: Gpr, b: Gpr, n: i16) -> Result<(), Stop> {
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
        let mut origin_pc = *ip;
        loop {
            // Include at most the remaining slots in both the line and
            // the instruction budget. A word retires by dropping one step
            // from this slice. Derive its PC and count only where needed.
            let line_tail = &line.steps[word_index(origin_pc.pc())..];
            let length = line_tail
                .len()
                .min((Cursor::LIMIT - origin_pc.count()) as usize);
            let mut remaining = &line_tail[..length];
            const STRIDE: u64 = (4 << Cursor::SHIFT) + 1;
            let end = Cursor(origin_pc.0.wrapping_add(length as u64 * STRIDE));
            let at = |rest: &[Step]| Cursor(end.0.wrapping_sub(rest.len() as u64 * STRIDE));
            let branch = loop {
                let cursor = at(remaining);
                let Some((step, rest)) = remaining.split_first() else {
                    *ip = end;
                    return Ok(end.pc());
                };
                #[cfg(test)]
                {
                    // An unchecked fallthrough must never reach another
                    // instruction after invalidating this frame.
                    if cursor.count() != ip.count() {
                        assert_ne!(self.executing_frame, super::batch::INVALID);
                    }
                    self.ticks = origin.wrapping_add(cursor.count());
                }
                remaining = rest;
                let here = cursor.pc();
                let fault = |_: &Stop| *ip = cursor;
                let x = &mut self.regs.x;
                // Fall through to the frame check by default. Only continue
                // directly after steps that cannot write memory or walk
                // page tables. A taken branch gets its own check below.
                match *step {
                    Step::Copy64(dst, src) => {
                        x[dst as usize] = x[src as usize];
                        continue;
                    }
                    Step::Copy32(dst, src) => {
                        x[dst as usize] = x[src as usize] as u32 as u64;
                        continue;
                    }
                    Step::Constant(dst, value) => {
                        x[dst as usize] = value as u64;
                        continue;
                    }
                    Step::Relative(dst, offset) => {
                        x[dst as usize] = here.wrapping_add_signed(offset as i64);
                        continue;
                    }
                    Step::Increment64(dst, src, n) => {
                        x[dst as usize] = x[src as usize].wrapping_add_signed(n as i64);
                        continue;
                    }
                    Step::Increment32(dst, src, n) => {
                        x[dst as usize] = (x[src as usize] as u32).wrapping_add_signed(n) as u64;
                        continue;
                    }
                    Step::Add64(dst, a, b) => {
                        x[dst as usize] = x[a as usize].wrapping_add(x[b as usize]);
                        continue;
                    }
                    Step::Sub64(d, a, b) => {
                        x[d as usize] = x[a as usize].wrapping_sub(x[b as usize]);
                        continue;
                    }
                    Step::Sub32(d, a, b) => {
                        x[d as usize] =
                            (x[a as usize] as u32).wrapping_sub(x[b as usize] as u32) as u64;
                        continue;
                    }
                    Step::Add32(d, a, b) => {
                        x[d as usize] =
                            (x[a as usize] as u32).wrapping_add(x[b as usize] as u32) as u64;
                        continue;
                    }
                    Step::Xor64(d, a, b) => {
                        x[d as usize] = x[a as usize] ^ x[b as usize];
                        continue;
                    }
                    Step::Xor32(d, a, b) => {
                        x[d as usize] = (x[a as usize] ^ x[b as usize]) as u32 as u64;
                        continue;
                    }
                    Step::Clear(d, a, n) => {
                        x[d as usize] = x[a as usize] & !u64::from(n);
                        continue;
                    }
                    Step::And(d, a, n) => {
                        x[d as usize] = x[a as usize] & n as u64;
                        continue;
                    }
                    Step::Multiply32(d, a, b) => {
                        x[d as usize] =
                            (x[a as usize] as u32).wrapping_mul(x[b as usize] as u32) as u64;
                        continue;
                    }
                    Step::MultiplyLong(d, a, b, add, signed) => {
                        let lhs = x[a as usize] as u32;
                        let rhs = x[b as usize] as u32;
                        let product = if signed {
                            (lhs as i32 as i64 * rhs as i32 as i64) as u64
                        } else {
                            u64::from(lhs) * u64::from(rhs)
                        };
                        x[d as usize] = product.wrapping_add(add.map_or(0, |reg| x[reg as usize]));
                        continue;
                    }
                    Step::FromSp(d) => {
                        x[d as usize] = self.regs.sp;
                        continue;
                    }
                    Step::ToSp(s) => {
                        self.regs.sp = x[s as usize];
                        continue;
                    }
                    Step::StackAdjust(n) => {
                        self.regs.sp = self.regs.sp.wrapping_add_signed(n as i64);
                        continue;
                    }
                    Step::StackOffset(d, n) => {
                        x[d as usize] = self.regs.sp.wrapping_add_signed(n as i64);
                        continue;
                    }
                    Step::VectorPair(a, b, base, n, load) => {
                        let address = self
                            .value(base, Width::Double)
                            .wrapping_add_signed(n as i64);
                        self.transfer_vector_pair(address, a, b, load)
                            .inspect_err(fault)?;
                    }
                    Step::VectorTransfer(reg, base, n, load) => {
                        let address = self
                            .value(base, Width::Double)
                            .wrapping_add_signed(n as i64);
                        self.transfer_vector(address, reg, load)
                            .inspect_err(fault)?;
                    }
                    Step::LoadPost(d, base, n, bytes) => {
                        let address = self.value(base, Width::Double);
                        let value = self
                            .load_scalar(address, bytes as usize)
                            .inspect_err(fault)?;
                        self.regs.x[d as usize] = value;
                        self.set(base, Width::Double, address.wrapping_add_signed(n as i64));
                    }
                    Step::LoadPair(a, b, base, n) => {
                        let address = self
                            .value(base, Width::Double)
                            .wrapping_add_signed(n as i64);
                        let pair =
                            u128::from_le_bytes(self.load_bytes(address).inspect_err(fault)?);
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
                    Step::Select(dst, a, b, width, mask, increment) => {
                        let selected = if mask & (1 << (self.regs.nzcv >> 28)) != 0 {
                            a.map_or(0, |a| x[a as usize])
                        } else {
                            b.map_or(0, |b| x[b as usize])
                                .wrapping_add(u64::from(increment))
                        };
                        x[dst as usize] = selected & width.mask();
                        continue;
                    }
                    Step::CompareIf(a, n, width, mask, flags) => {
                        self.regs.nzcv = if mask & (1 << (self.regs.nzcv >> 28)) != 0 {
                            match width {
                                Width::Word => comparison::<32>(x[a as usize], u64::from(n)),
                                Width::Double => comparison::<0>(x[a as usize], u64::from(n)),
                            }
                        } else {
                            u32::from(flags) << 28
                        };
                        continue;
                    }
                    Step::SubtractRegs(dst, a, b, width) => {
                        let lhs = x[a as usize];
                        let rhs = x[b as usize];
                        self.regs.nzcv = match width {
                            Width::Word => comparison::<32>(lhs, rhs),
                            Width::Double => comparison::<0>(lhs, rhs),
                        };
                        x[dst as usize] = lhs.wrapping_sub(rhs) & width.mask();
                        continue;
                    }
                    Step::Compare64(a, b) => {
                        self.regs.nzcv = comparison::<0>(x[a as usize], x[b as usize]);
                        if !remaining.is_empty()
                            && let Step::Conditional(mask, n) = remaining[0]
                        {
                            if mask & (1 << (self.regs.nzcv >> 28)) != 0 {
                                break at(remaining).advance(n);
                            }
                            remaining = &remaining[1..];
                        }
                        continue;
                    }
                    Step::Compare32(a, b) => {
                        self.regs.nzcv = comparison::<32>(x[a as usize], x[b as usize]);
                        if !remaining.is_empty()
                            && let Step::Conditional(mask, n) = remaining[0]
                        {
                            if mask & (1 << (self.regs.nzcv >> 28)) != 0 {
                                break at(remaining).advance(n);
                            }
                            remaining = &remaining[1..];
                        }
                        continue;
                    }
                    Step::CompareImmediate64(a, b) => {
                        self.regs.nzcv = comparison::<0>(x[a as usize], b as u64);
                        if !remaining.is_empty()
                            && let Step::Conditional(mask, n) = remaining[0]
                        {
                            if mask & (1 << (self.regs.nzcv >> 28)) != 0 {
                                break at(remaining).advance(n);
                            }
                            remaining = &remaining[1..];
                        }
                        continue;
                    }
                    Step::CompareImmediate32(a, b) => {
                        self.regs.nzcv = comparison::<32>(x[a as usize], b as u64);
                        if !remaining.is_empty()
                            && let Step::Conditional(mask, n) = remaining[0]
                        {
                            if mask & (1 << (self.regs.nzcv >> 28)) != 0 {
                                break at(remaining).advance(n);
                            }
                            remaining = &remaining[1..];
                        }
                        continue;
                    }
                    Step::LoopBranch(mask, n) => {
                        if mask & (1 << (self.regs.nzcv >> 28)) != 0 && n != 4 {
                            *ip = cursor.advance(n);
                            return Ok(ip.pc());
                        }
                        continue;
                    }
                    Step::Conditional(mask, n) => {
                        if mask & (1 << (self.regs.nzcv >> 28)) != 0 {
                            break cursor.advance(n);
                        }
                        continue;
                    }
                    Step::Jump(n) => break cursor.advance(n),
                    Step::Call(n) => {
                        x[30] = here.wrapping_add(4);
                        break cursor.advance(n);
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
                        break Cursor::new(target, at(remaining).count());
                    }
                    Step::Test64(reg, ne, n) => {
                        if (x[reg as usize] != 0) == ne {
                            break cursor.advance(n);
                        }
                        continue;
                    }
                    Step::Test32(reg, ne, n) => {
                        if (x[reg as usize] as u32 != 0) == ne {
                            break cursor.advance(n);
                        }
                        continue;
                    }
                    Step::Bit(reg, bit, ne, n) => {
                        if (x[reg as usize] & (1 << bit) != 0) == ne {
                            break cursor.advance(n);
                        }
                        continue;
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
                        continue;
                    }
                    Step::AddShift(d, a, b, width, n) => {
                        x[d as usize] =
                            x[a as usize].wrapping_add(x[b as usize] << n) & width.mask();
                        continue;
                    }
                    Step::AddRight(d, a, b, width, n, sub) => {
                        // Ignore the upper half of an X register before a W-register shift.
                        let rhs = (x[b as usize] & width.mask()) >> n;
                        let lhs = x[a as usize];
                        let result = if sub {
                            lhs.wrapping_sub(rhs)
                        } else {
                            lhs.wrapping_add(rhs)
                        };
                        x[d as usize] = result & width.mask();
                        continue;
                    }
                    Step::AddExtended(d, a, b, signed, n) => {
                        let operand = x[b as usize] as u32;
                        let extended = if signed {
                            operand as i32 as u64
                        } else {
                            operand as u64
                        };
                        x[d as usize] = x[a as usize].wrapping_add(extended << n);
                        continue;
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
                        continue;
                    }
                    Step::TestImmediate(a, width, n) => {
                        self.regs.nzcv = Self::nz_flags(x[a as usize] & u64::from(n), width);
                        continue;
                    }
                    Step::CompareNegative64(a, n) => {
                        self.regs.nzcv =
                            comparison::<0>(x[a as usize], u64::from(n).wrapping_neg());
                        continue;
                    }
                    Step::SubtractFlags(d, a, width, n) => {
                        let lhs = x[a as usize];
                        let rhs = n as u64;
                        self.regs.nzcv = match width {
                            Width::Word => comparison::<32>(lhs, rhs),
                            Width::Double => comparison::<0>(lhs, rhs),
                        };
                        x[d as usize] = lhs.wrapping_sub(rhs) & width.mask();
                        continue;
                    }
                    Step::Negative(d, n) => {
                        x[d as usize] = !u64::from(n);
                        continue;
                    }
                    Step::MultiplyAdd(d, a, b, c, width) => {
                        x[d as usize] = x[a as usize]
                            .wrapping_mul(x[b as usize])
                            .wrapping_add(x[c as usize])
                            & width.mask();
                        continue;
                    }
                    Step::ShiftRegister(d, a, b, width, shift) => {
                        let n = x[b as usize] as u32 & (width.bits() - 1);
                        x[d as usize] = shift.apply(x[a as usize], width, n);
                        continue;
                    }
                    Step::ReadTls(d) => {
                        x[d as usize] = self.regs.tpidr_el0;
                        continue;
                    }
                    Step::ReadKernel(dst, reg) => {
                        if self.sys.user {
                            *ip = cursor;
                            return Ok(here);
                        }
                        x[dst as usize] = reg.read(&self.sys);
                        continue;
                    }
                    Step::Sha(d, n, m, operation) => {
                        let q = &mut self.regs.simd;
                        q[d as usize] =
                            operation.apply(q[d as usize], q[n as usize], q[m as usize]);
                        continue;
                    }
                    Step::VectorLow(d, s) => {
                        x[d as usize] = self.regs.simd[s as usize][0];
                        continue;
                    }
                    Step::BytesEqualZero(d, s, full) => {
                        let input = vector_bytes(self.regs.simd[s as usize]);
                        let [lo, hi] = vector_words(equal_zero(&input));
                        self.regs.simd[d as usize] = [lo, if full { hi } else { 0 }];
                        continue;
                    }
                    Step::RepeatByte(d, s) => {
                        let repeated = u64::from_le_bytes([x[s as usize] as u8; 8]);
                        self.regs.simd[d as usize] = [repeated; 2];
                        continue;
                    }
                    Step::CompareBytes(d, a, b) => {
                        let left = vector_bytes(self.regs.simd[a as usize]);
                        let right = vector_bytes(self.regs.simd[b as usize]);
                        self.regs.simd[d as usize] = vector_words(compare_bytes(&left, &right));
                        continue;
                    }
                    Step::NarrowBytes(d, s, shift) => {
                        let input = vector_bytes(self.regs.simd[s as usize]);
                        self.regs.simd[d as usize] = [narrow_bytes(&input, shift), 0];
                        continue;
                    }
                    Step::PairBytes(d, a, b, min) => {
                        let input = [self.regs.simd[a as usize], self.regs.simd[b as usize]]
                            .map(vector_bytes);
                        let result = if min {
                            pair_min(&input)
                        } else {
                            pair_max(&input)
                        };
                        self.regs.simd[d as usize] = vector_words(result);
                        continue;
                    }
                    Step::Hint => {
                        continue;
                    }
                    Step::HintPush(a, b, n) => {
                        if !remaining.is_empty() {
                            // The hint retired even if the pre-indexed store faults.
                            #[cfg(test)]
                            {
                                self.ticks = self.ticks.wrapping_add(1);
                            }
                            let address = self.regs.sp.wrapping_add_signed(n as i64);
                            self.save_pair(address, a, b)
                                .inspect_err(|_| *ip = at(remaining))?;
                            self.regs.sp = address;
                            remaining = &remaining[1..];
                            if !remaining.is_empty()
                                && self.executing_frame != super::batch::INVALID
                                && let Step::FromSp(d) = remaining[0]
                            {
                                self.regs.x[d as usize] = address;
                                remaining = &remaining[1..];
                            }
                        }
                    }
                    Step::PopHint(a, b, n) => {
                        self.pop_pair(a, b, n).inspect_err(fault)?;
                        if !remaining.is_empty() && self.executing_frame != super::batch::INVALID {
                            remaining = &remaining[1..];
                            if !remaining.is_empty()
                                && let Step::Register(r, false) = remaining[0]
                            {
                                let target = self.regs.x[r as usize];
                                // Leave an unrepresentable target to the full branch path.
                                if target < super::USER_END && target & 3 == 0 {
                                    break Cursor::new(target, at(remaining).count() + 1);
                                }
                            }
                        }
                    }
                    Step::SaveCopy(a, b, n, d, s) => {
                        let address = self.regs.sp.wrapping_add_signed(n as i64);
                        self.save_pair(address, a, b).inspect_err(fault)?;
                        if !remaining.is_empty() && self.executing_frame != super::batch::INVALID {
                            self.regs.x[d as usize] = self.regs.x[s as usize];
                            remaining = &remaining[1..];
                        }
                    }
                    Step::CopyTwo(a, b, c, d) => {
                        x[a as usize] = x[b as usize];
                        if !remaining.is_empty() {
                            x[c as usize] = x[d as usize];
                            remaining = &remaining[1..];
                        }
                        continue;
                    }
                    Step::LoadTest(r, base, n, delta, ne) => {
                        let address = x[base as usize].wrapping_add_signed(n as i64);
                        let value =
                            u64::from_le_bytes(self.load_bytes(address).inspect_err(fault)?);
                        self.regs.x[r as usize] = value;
                        if !remaining.is_empty() && self.executing_frame != super::batch::INVALID {
                            if (value != 0) == ne {
                                break at(remaining).advance(i32::from(delta));
                            }
                            remaining = &remaining[1..];
                        }
                    }
                    Step::LoadAdd32(r, base, n, d, add) => {
                        let address = x[base as usize].wrapping_add_signed(n as i64);
                        let value =
                            u32::from_le_bytes(self.load_bytes(address).inspect_err(fault)?);
                        self.regs.x[r as usize] = value as u64;
                        if !remaining.is_empty() && self.executing_frame != super::batch::INVALID {
                            self.regs.x[d as usize] = value.wrapping_add_signed(add as i32) as u64;
                            remaining = &remaining[1..];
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
                            break Cursor::new(target, at(remaining).count());
                        }
                    }
                }

                // A store or a page walk (even on a load) may have changed
                // executable bytes. Do not enter another slot in this case.
                if self.executing_frame == super::batch::INVALID {
                    *ip = at(remaining);
                    return Ok(ip.pc());
                }
            };
            if branch.leaves(start) || self.executing_frame == super::batch::INVALID {
                *ip = branch;
                return Ok(branch.pc());
            }
            origin_pc = branch;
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
fn compare_bytes(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    core::array::from_fn(|i| if a[i] == b[i] { 0xff } else { 0 })
}

#[inline(never)]
fn narrow_bytes(bytes: &[u8; 16], shift: u8) -> u64 {
    let lanes = bytes.as_chunks::<2>().0;
    u64::from_le_bytes(core::array::from_fn(|i| {
        (u16::from_le_bytes(lanes[i]) >> shift) as u8
    }))
}

#[inline(never)]
fn pair_min(input: &[[u8; 16]; 2]) -> [u8; 16] {
    let bytes = input.as_flattened();
    core::array::from_fn(|i| bytes[2 * i].min(bytes[2 * i + 1]))
}

#[inline(never)]
fn pair_max(input: &[[u8; 16]; 2]) -> [u8; 16] {
    let bytes = input.as_flattened();
    core::array::from_fn(|i| bytes[2 * i].max(bytes[2 * i + 1]))
}
