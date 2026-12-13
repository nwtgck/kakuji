use crate::diagnostic::Required as _;
use crate::diagnostic::ensure;
use crate::kernel::{KernelError, KernelResult};
mod compact;
mod pages;

use std::ops::Range;
use std::rc::Rc;

use compact::{Cursor, Instructions};
use pages::{Contents, Page, Pages};

use crate::guest::memory_budget::Page as ManagedPage;
use crate::guest::shared_memory::{MemoryPage, SharedPage};

use super::super::address_space::USER_END;
#[cfg(test)]
use super::READ;
use super::decode::{
    Address, Atomic, AtomicMode, Binary, Branch, DataReg, LaneTransfer, Logic, Move, Op, Operand,
    Reg, SystemReg, Transfer, Unary, VectorTransfer, Width, decode, rotate, sign_extend,
};
use super::{Access, CpuEvent, EXECUTE, Engine, GuestMonotonic, PAGE, Registers, Stop, WRITE};

const INITIAL_LINE_CACHE_SIZE: usize = 1024;
const MAX_LINE_CACHE_SIZE: usize = 4096;
const LINE_CACHE_GROW_AFTER: usize = 65_536;
// Aligned lines let nearby branch targets share decoded instructions. A
// line must fit entirely in a page so protection changes can invalidate it.
const LINE_WORDS: usize = 64;
const _: () = assert!(LINE_WORDS.is_power_of_two() && LINE_WORDS * 4 <= PAGE);
const LINE_MASK: u64 = 4 * LINE_WORDS as u64 - 1;

const fn line_start(pc: u64) -> u64 {
    pc & !LINE_MASK
}

const fn word_index(pc: u64) -> usize {
    ((pc & LINE_MASK) >> 2) as usize
}

const MAX_RESIDENT_PAGES: usize = 64 * 1024 * 1024 / PAGE;
const PAGE_MASK: u64 = PAGE as u64 - 1;
const MUTABLE_CODE: u64 = 1;

const N: u32 = 1 << 31;
const Z: u32 = 1 << 30;
const C: u32 = 1 << 29;
const V: u32 = 1 << 28;

pub(super) const fn condition_holds(flags: u32, condition: u8) -> bool {
    let negative = flags & N != 0;
    let overflow = flags & V != 0;
    let zero = flags & Z != 0;
    let carry = flags & C != 0;
    let result = match condition >> 1 {
        0 => zero,
        1 => carry,
        2 => negative,
        3 => overflow,
        4 => carry && !zero,
        5 => negative == overflow,
        6 => !zero && negative == overflow,
        _ => return true,
    };
    result != (condition & 1 != 0)
}

struct CachedLine {
    // The low bit of an aligned line address is free to tag writable code.
    base_and_flags: u64,
    ops: Rc<Instructions>,
    // An executable file page may change through a writable alias, even
    // when this mapping is read-only.
    shared: Option<(Rc<MemoryPage>, u64)>,
}

impl CachedLine {
    fn current(&self) -> bool {
        self.shared
            .as_ref()
            .is_none_or(|(page, revision)| page.write_revision() == *revision)
    }

    fn base(&self) -> u64 {
        self.base_and_flags & !MUTABLE_CODE
    }
}

fn line_slot(pc: u64, slots: usize) -> usize {
    let index = pc >> (2 + LINE_WORDS.trailing_zeros());
    (index ^ (index >> 12)) as usize & (slots - 1)
}

fn empty_lines(slots: usize) -> Box<[Option<CachedLine>]> {
    std::iter::repeat_with(|| None).take(slots).collect()
}

struct Reservation {
    address: u64,
    len: u64,
    shared: Option<(Rc<MemoryPage>, u64)>,
}

impl Reservation {
    fn matches(&self, address: u64, len: u64) -> bool {
        self.address == address
            && self.len == len
            && self
                .shared
                .as_ref()
                .is_none_or(|(page, revision)| page.write_revision() == *revision)
    }
}

pub(super) struct Interpreter {
    regs: Registers,
    clock: GuestMonotonic,
    retired: u64,
    awaiting_result: bool,
    reservation: Option<Reservation>,
    pages: Pages,
    mapping_limit: usize,
    lines: Box<[Option<CachedLine>]>,
    line_evictions: usize,
    code_generation: u64,
}

impl Interpreter {
    pub(super) fn swap_memory(&mut self, next: &mut Self) {
        // A context switch clears the exclusive monitor, including when
        // the next process uses the same virtual addresses.
        self.reservation = None;
        next.reservation = None;
        std::mem::swap(&mut self.pages, &mut next.pages);
        std::mem::swap(&mut self.lines, &mut next.lines);
        std::mem::swap(&mut self.line_evictions, &mut next.line_evictions);
        std::mem::swap(&mut self.code_generation, &mut next.code_generation);
    }

    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::with_clock(GuestMonotonic::default())
    }

    pub(super) fn with_clock(clock: GuestMonotonic) -> Self {
        Self {
            regs: Registers::new(0, 0),
            clock,
            retired: 0,
            awaiting_result: false,
            reservation: None,
            pages: Pages::new(),
            mapping_limit: 2 * MAX_RESIDENT_PAGES,
            lines: Box::new([]),
            line_evictions: 0,
            code_generation: 0,
        }
    }

    pub(super) fn with_limit(bytes: u64, clock: GuestMonotonic) -> Self {
        let pages = usize::try_from(bytes / PAGE as u64).unwrap_or(usize::MAX);
        Self {
            mapping_limit: pages.saturating_mul(2),
            ..Self::with_clock(clock)
        }
    }

    fn map(&mut self, base: u64, permissions: u64, contents: Contents) -> KernelResult<()> {
        ensure!(
            base < USER_END && base & PAGE_MASK == 0 && permissions <= 7,
            "Invalid CPU page"
        );
        ensure!(
            self.pages.len() < self.mapping_limit,
            "Guest resident page limit reached"
        );
        ensure!(
            !matches!(contents, Contents::Private(_))
                || self.pages.private_len() < MAX_RESIDENT_PAGES,
            "Guest resident private page limit reached"
        );
        ensure!(self.pages.get(base).is_none(), "Guest page already mapped");
        self.reservation = None;
        self.pages.insert(
            base,
            Page {
                permissions,
                contents,
            },
        );
        Ok(())
    }

    fn event(&mut self, stop: Stop, pc: u64, retired: u64) -> CpuEvent {
        self.regs.pc = pc;
        self.retired = retired;
        CpuEvent {
            stop,
            instructions: retired,
            pc,
            sp: self.regs.sp,
            registers: self.regs.x,
        }
    }

    fn invalidate_code(&mut self, range: Range<u64>) {
        // Memory mappings change in whole pages. No line spans two pages.
        for entry in &mut self.lines {
            if entry
                .as_ref()
                .is_some_and(|line| range.contains(&line.base()))
            {
                *entry = None;
            }
        }
        self.code_generation = self.code_generation.wrapping_add(1);
    }

    fn page(&mut self, address: u64, access: Access) -> Result<&Page, Stop> {
        self.pages
            .get(address & !PAGE_MASK)
            .filter(|page| page.permissions & access.permission() != 0)
            .map(|page| &*page)
            .ok_or(Stop::Fault { address, access })
    }

    #[inline(always)]
    fn fetch_line(&mut self, pc: u64) -> Result<(Rc<Instructions>, bool), Stop> {
        if pc & 3 != 0 {
            return Err(Stop::Misaligned(pc));
        }
        let slot = line_slot(pc, self.lines.len());
        if let Some(line) = &self.lines[slot]
            && line.base() == line_start(pc)
            && line.ops.ready(pc)
            && line.current()
        {
            return Ok((line.ops.clone(), line.base_and_flags & MUTABLE_CODE != 0));
        }
        self.decode_line(pc, slot)
    }

    #[inline(never)]
    fn decode_line(&mut self, pc: u64, mut slot: usize) -> Result<(Rc<Instructions>, bool), Stop> {
        let start = line_start(pc);
        if self.lines.len() == INITIAL_LINE_CACHE_SIZE
            && self.lines[slot].as_ref().is_some_and(|b| b.base() != start)
        {
            self.line_evictions += 1;
            if self.line_evictions == LINE_CACHE_GROW_AFTER {
                let mut lines = empty_lines(MAX_LINE_CACHE_SIZE);
                for line in self.lines.iter_mut().filter_map(Option::take) {
                    let new_slot = line_slot(line.base(), MAX_LINE_CACHE_SIZE);
                    lines[new_slot] = Some(line);
                }
                self.lines = lines;
                slot = line_slot(pc, MAX_LINE_CACHE_SIZE);
            }
        }
        let previous = self.lines[slot].take();
        let page = self.page(pc, Access::Execute)?;
        let shared = match &page.contents {
            Contents::Shared(page) => Some((page.clone(), page.write_revision())),
            _ => None,
        };
        let may_change = shared.is_some() || page.permissions & WRITE != 0;
        // Execution has released its copy before asking for the next line.
        // Reuse the allocation on collision and decode only missing words on a hit.
        let reuse = previous
            .as_ref()
            .is_some_and(|line| line.base() == start && line.current());
        let mut ops = previous.map_or_else(|| Rc::new(Instructions::empty()), |line| line.ops);
        let decoded = Rc::get_mut(&mut ops).expect("execution released the cache line");
        if !reuse {
            decoded.clear();
        }
        let count = LINE_WORDS - word_index(pc);
        page.with_bytes(|data| {
            for (index, bytes) in data[(pc & PAGE_MASK) as usize..]
                .chunks_exact(4)
                .take(count)
                .enumerate()
            {
                let address = pc + (index * 4) as u64;
                if decoded.ready(address) {
                    break;
                }
                let op = decode(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
                decoded.insert(address, op);
                if op.ends_block() {
                    break;
                }
            }
        });
        self.lines[slot] = Some(CachedLine {
            base_and_flags: start | u64::from(may_change),
            ops: ops.clone(),
            shared,
        });
        Ok((ops, may_change))
    }

    #[inline(never)]
    fn run_mutable_line(&mut self, line: &Instructions, cursor: &mut Cursor) -> Result<u64, Stop> {
        self.dispatch::<true>(line, cursor)
    }

    fn value(&self, reg: Reg, width: Width) -> u64 {
        let value = match reg {
            Reg::X(reg) => self.regs.x[usize::from(reg)],
            Reg::Sp => self.regs.sp,
            Reg::Zero => 0,
        };
        value & width.mask()
    }

    fn set(&mut self, reg: Reg, width: Width, value: u64) {
        let value = value & width.mask();
        match reg {
            Reg::X(reg) => self.regs.x[usize::from(reg)] = value,
            Reg::Sp => self.regs.sp = value,
            Reg::Zero => {}
        }
    }

    fn operand(&self, operand: Operand, width: Width) -> u64 {
        match operand {
            Operand::Immediate(value) => value & width.mask(),
            Operand::Register(reg) => self.value(reg, width),
            Operand::Shifted(reg, shift, amount) => {
                shift.apply(self.value(reg, width), width, amount)
            }
            Operand::Extended(reg, bits, signed, amount) => {
                let value = self.value(reg, Width::Double);
                let value = if signed {
                    sign_extend(value, bits) as u64
                } else {
                    value & (u64::MAX >> (64 - bits))
                };
                (value << amount) & width.mask()
            }
        }
    }

    fn nz_flags(result: u64, width: Width) -> u32 {
        match (result, (result >> (width.bits() - 1)) != 0) {
            (0, _) => Z,
            (_, true) => N,
            _ => 0,
        }
    }

    fn add(&mut self, left: u64, right: u64, width: Width, carry: bool, flags: bool) -> u64 {
        let total = left.wrapping_add(right).wrapping_add(u64::from(carry));
        let result = total & width.mask();
        if flags {
            let unsigned = u128::from(left) + u128::from(right) + u128::from(carry);
            let same_sign = (left ^ right) >> (width.bits() - 1) == 0;
            let changed_sign = (left ^ result) >> (width.bits() - 1) != 0;
            self.regs.nzcv = Self::nz_flags(result, width)
                | if unsigned > u128::from(width.mask()) {
                    C
                } else {
                    0
                }
                | if same_sign && changed_sign { V } else { 0 };
        }
        result
    }

    fn branch(&mut self, branch: Branch, pc: u64, next: u64) -> u64 {
        let mut link = false;
        let dest = match branch {
            Branch::Direct(offset, call) => {
                link = call;
                pc.wrapping_add_signed(offset)
            }
            Branch::Condition(cond, offset) if condition_holds(self.regs.nzcv, cond) => {
                pc.wrapping_add_signed(offset)
            }
            Branch::Compare(reg, width, nonzero, offset)
                if (self.value(reg, width) != 0) == nonzero =>
            {
                pc.wrapping_add_signed(offset)
            }
            Branch::Bit(reg, bit, nonzero, offset)
                if (self.value(reg, Width::Double) & (1 << bit) != 0) == nonzero =>
            {
                pc.wrapping_add_signed(offset)
            }
            Branch::Register(reg, call) => {
                link = call;
                self.value(reg, Width::Double)
            }
            _ => next,
        };
        if link {
            self.regs.x[30] = next;
        }
        dest
    }

    fn transfer_address(&self, address: Address, pc: u64) -> (u64, Option<(Reg, u64)>) {
        match address {
            Address::Literal(offset) => (pc.wrapping_add_signed(offset), None),
            Address::Offset(base, Operand::Immediate(offset)) => {
                (self.value(base, Width::Double).wrapping_add(offset), None)
            }
            Address::Offset(base, operand) => (
                self.value(base, Width::Double)
                    .wrapping_add(self.operand(operand, Width::Double)),
                None,
            ),
            Address::PreIndex(base, offset) => {
                let updated = self.value(base, Width::Double).wrapping_add_signed(offset);
                (updated, Some((base, updated)))
            }
            Address::PostIndex(base, offset) => {
                let value = self.value(base, Width::Double);
                (value, Some((base, value.wrapping_add_signed(offset))))
            }
        }
    }

    fn load(&mut self, address: u64, output: &mut [u8]) -> Result<(), Stop> {
        let page = self.page(address, Access::Read)?;
        let offset = (address & PAGE_MASK) as usize;
        let first = output.len().min(PAGE - offset);
        page.with_bytes(|bytes| output[..first].copy_from_slice(&bytes[offset..offset + first]));
        if first != output.len() {
            let page = self.page(address + first as u64, Access::Read)?;
            let rest = &mut output[first..];
            page.with_bytes(|bytes| rest.copy_from_slice(&bytes[..rest.len()]));
        }
        Ok(())
    }

    fn load_scalar(&mut self, address: u64, bytes: usize) -> Result<u64, Stop> {
        let offset = (address & PAGE_MASK) as usize;
        let page = self.page(address, Access::Read)?;
        let result =
            page.with_bytes(|page| page.get(offset..offset + bytes).map(scalar_from_bytes));
        if let Some(result) = result {
            return Ok(result);
        }
        let mut data = [0; 8];
        self.load(address, &mut data[..bytes])?;
        Ok(u64::from_le_bytes(data))
    }

    #[inline(always)]
    fn load_bytes<const LEN: usize>(&mut self, address: u64) -> Result<[u8; LEN], Stop> {
        let offset = (address & PAGE_MASK) as usize;
        if offset <= PAGE - LEN {
            let page = self.page(address, Access::Read)?;
            return Ok(
                page.with_bytes(|page| page[offset..offset + LEN].try_into().expect("page offset"))
            );
        }
        let mut bytes = [0; LEN];
        self.load(address, &mut bytes)?;
        Ok(bytes)
    }

    #[inline(always)]
    fn store(&mut self, address: u64, data: &[u8]) -> Result<(), Stop> {
        // Reservations, executable pages and split writes require the full
        // validation path before modifying any guest bytes.
        let offset = (address & PAGE_MASK) as usize;
        if data.len() <= PAGE - offset
            && self.reservation.is_none()
            && let Some(page) = self.pages.get(address & !PAGE_MASK)
            && page.permissions & (EXECUTE | WRITE) == WRITE
        {
            page.prepare_write().map_err(|_| Stop::OutOfMemory)?;
            page.write(offset, data);
            if matches!(page.contents, Contents::Shared(_)) {
                // A store through a non-executable alias may have replaced
                // the next instruction in the line being executed.
                self.code_generation = self.code_generation.wrapping_add(1);
            }
            return Ok(());
        }
        self.store_slow(address, data)
    }

    #[inline(never)]
    fn store_slow(&mut self, address: u64, data: &[u8]) -> Result<(), Stop> {
        let offset = (address & PAGE_MASK) as usize;
        let first = data.len().min(PAGE - offset);
        let base = address & !PAGE_MASK;
        if first != data.len() {
            // Validate both pages before a store that can be retried on a fault.
            self.page(address, Access::Write)?;
            self.page(address + first as u64, Access::Write)?;
            self.pages
                .get(base + PAGE as u64)
                .expect("validated second page")
                .prepare_write()
                .map_err(|_| Stop::OutOfMemory)?;
        }
        let page = self
            .pages
            .get(base)
            .filter(|page| page.permissions & Access::Write.permission() != 0)
            .ok_or(Stop::Fault {
                address,
                access: Access::Write,
            })?;
        page.prepare_write().map_err(|_| Stop::OutOfMemory)?;
        if self.reservation.as_ref().is_some_and(|reservation| {
            reservation.address < address + data.len() as u64
                && address < reservation.address + reservation.len
        }) {
            self.reservation = None;
        }
        page.write(offset, &data[..first]);
        let mut shared = matches!(page.contents, Contents::Shared(_));
        let mut modified_code = (page.permissions & EXECUTE != 0).then_some(base);
        let mut end = base + PAGE as u64;
        if first != data.len() {
            let page = self
                .pages
                .get(base + PAGE as u64)
                .expect("validated second page");
            page.write(0, &data[first..]);
            shared |= matches!(page.contents, Contents::Shared(_));
            if page.permissions & EXECUTE != 0 {
                modified_code = modified_code.or(Some(end));
                end += PAGE as u64;
            }
        }
        if let Some(start) = modified_code {
            self.invalidate_code(start..end);
        } else if shared {
            self.code_generation = self.code_generation.wrapping_add(1);
        }
        Ok(())
    }

    fn load_register(&mut self, target: DataReg, bytes: &[u8], sign: Option<Width>) {
        let low = scalar_from_bytes(bytes);
        match target {
            DataReg::General(reg) => {
                if let Some(width) = sign {
                    self.set(reg, width, sign_extend(low, bytes.len() as u32 * 8) as u64);
                } else {
                    self.set(reg, Width::Double, low);
                }
            }
            DataReg::Vector(reg) => {
                let high = if bytes.len() == 16 {
                    scalar_from_bytes(&bytes[8..])
                } else {
                    0
                };
                self.regs.simd[usize::from(reg)] = [low, high];
            }
        }
    }

    fn store_register(&self, source: DataReg, bytes: &mut [u8]) {
        match source {
            DataReg::General(reg) => {
                bytes.copy_from_slice(&self.value(reg, Width::Double).to_le_bytes()[..bytes.len()])
            }
            DataReg::Vector(reg) => {
                let [low, high] = self.regs.simd[usize::from(reg)];
                if bytes.len() == 16 {
                    bytes[..8].copy_from_slice(&low.to_le_bytes());
                    bytes[8..].copy_from_slice(&high.to_le_bytes());
                } else {
                    bytes.copy_from_slice(&low.to_le_bytes()[..bytes.len()]);
                }
            }
        }
    }

    fn transfer(&mut self, transfer: Transfer, pc: u64) -> Result<(), Stop> {
        let (address, writeback) = self.transfer_address(transfer.address, pc);
        let bytes = usize::from(transfer.bytes);
        if let (DataReg::General(first), Some(DataReg::General(second)), 8) =
            (transfer.first, transfer.second, bytes)
        {
            if transfer.load {
                let pair = u128::from_le_bytes(self.load_bytes(address)?);
                self.set(first, Width::Double, pair as u64);
                self.set(second, Width::Double, (pair >> 64) as u64);
            } else {
                let low = self.value(first, Width::Double) as u128;
                let high = self.value(second, Width::Double) as u128;
                self.store(address, &(low | (high << 64)).to_le_bytes())?;
            }
        } else if transfer.second.is_none()
            && let DataReg::General(reg) = transfer.first
        {
            if transfer.load {
                let value = self.load_scalar(address, bytes)?;
                if let Some(width) = transfer.sign {
                    self.set(reg, width, sign_extend(value, bytes as u32 * 8) as u64);
                } else {
                    self.set(reg, Width::Double, value);
                }
            } else {
                self.store(
                    address,
                    &self.value(reg, Width::Double).to_le_bytes()[..bytes],
                )?;
            }
        } else {
            self.transfer_other(transfer, address, bytes)?;
        }
        if let Some((reg, value)) = writeback {
            self.set(reg, Width::Double, value);
        }
        Ok(())
    }

    #[inline(never)]
    fn transfer_other(
        &mut self,
        transfer: Transfer,
        address: u64,
        bytes: usize,
    ) -> Result<(), Stop> {
        let mut buffer = [0; 32];
        let buffer = &mut buffer[..if transfer.second.is_some() {
            2 * bytes
        } else {
            bytes
        }];
        if transfer.load {
            self.load(address, buffer)?;
            self.load_register(transfer.first, &buffer[..bytes], transfer.sign);
            if let Some(second) = transfer.second {
                self.load_register(second, &buffer[bytes..], transfer.sign);
            }
        } else {
            self.store_register(transfer.first, &mut buffer[..bytes]);
            if let Some(second) = transfer.second {
                self.store_register(second, &mut buffer[bytes..]);
            }
            self.store(address, buffer)?;
        }
        Ok(())
    }

    fn atomic(&mut self, atomic: Atomic, pc: u64) -> Result<(), Stop> {
        let address = self.value(atomic.base, Width::Double);
        let bytes = u64::from(atomic.bytes) * if atomic.second.is_some() { 2 } else { 1 };
        if address & (bytes - 1) != 0 {
            return Err(Stop::Misaligned(address));
        }
        let load = matches!(atomic.mode, AtomicMode::Read | AtomicMode::LoadExclusive);
        if let AtomicMode::StoreExclusive(status) = atomic.mode
            && !self
                .reservation
                .take()
                .is_some_and(|reservation| reservation.matches(address, bytes))
        {
            self.set(status, Width::Word, 1);
            return Ok(());
        }
        self.transfer(
            Transfer {
                address: Address::Offset(atomic.base, Operand::Immediate(0)),
                first: DataReg::General(atomic.first),
                second: atomic.second.map(DataReg::General),
                bytes: atomic.bytes,
                load,
                sign: None,
            },
            pc,
        )?;
        match atomic.mode {
            AtomicMode::StoreExclusive(status) => self.set(status, Width::Word, 0),
            AtomicMode::LoadExclusive => {
                let page = self.page(address, Access::Read)?;
                let shared = match &page.contents {
                    Contents::Private(_) | Contents::Managed(_) => None,
                    Contents::Shared(page) => Some((page.clone(), page.write_revision())),
                };
                self.reservation = Some(Reservation {
                    address,
                    len: bytes,
                    shared,
                });
            }
            _ => {}
        }
        Ok(())
    }

    fn vector_transfer(&mut self, transfer: VectorTransfer) -> Result<(), Stop> {
        let address = self.value(transfer.base, Width::Double);
        let increment = transfer.post.map(|post| self.operand(post, Width::Double));
        let count = usize::from(transfer.count);
        let register_bytes = usize::from(transfer.register_bytes);
        let element_bytes = usize::from(transfer.element_bytes);
        let mut buffer = [0; 64];
        let buffer = &mut buffer[..count * register_bytes];
        if transfer.load {
            self.load(address, buffer)?;
        }
        let elements = register_bytes / element_bytes;
        for register in 0..transfer.count {
            let reg = DataReg::Vector((transfer.first + register) % 32);
            let register = usize::from(register);
            let mut lane = [0; 16];
            if !transfer.load {
                self.store_register(reg, &mut lane[..register_bytes]);
            }
            for element in 0..elements {
                let index = if transfer.interleaved {
                    element * count + register
                } else {
                    register * elements + element
                };
                let left = index * element_bytes;
                let right = element * element_bytes;
                let source = &mut buffer[left..left + element_bytes];
                let target = &mut lane[right..right + element_bytes];
                if transfer.load {
                    target.copy_from_slice(source);
                } else {
                    source.copy_from_slice(target);
                }
            }
            if transfer.load {
                self.load_register(reg, &lane[..register_bytes], None);
            }
        }
        if !transfer.load {
            self.store(address, buffer)?;
        }
        if let Some(increment) = increment {
            self.set(
                transfer.base,
                Width::Double,
                address.wrapping_add(increment),
            );
        }
        Ok(())
    }

    fn lane_transfer(&mut self, transfer: LaneTransfer) -> Result<(), Stop> {
        let address = self.value(transfer.base, Width::Double);
        let increment = transfer.post.map(|post| self.operand(post, Width::Double));
        let transfer_bytes = usize::from(transfer.bytes);
        let mut buffer = [0; 32];
        let buffer = &mut buffer[..usize::from(transfer.count) * transfer_bytes];
        if transfer.load {
            self.load(address, buffer)?;
        }
        let bits = transfer_bytes * 8;
        for (index, bytes) in buffer.chunks_exact_mut(transfer_bytes).enumerate() {
            let reg = &mut self.regs.simd[(usize::from(transfer.first) + index) % 32];
            if let Some(element) = transfer.element {
                let offset = usize::from(element) * bits;
                let shift = offset % 64;
                let half = &mut reg[offset / 64];
                if transfer.load {
                    let mut temporary = [0; 8];
                    temporary[..bytes.len()].copy_from_slice(bytes);
                    let mask = u64::MAX >> (64 - bits);
                    *half = (*half & !(mask << shift)) | (u64::from_le_bytes(temporary) << shift);
                } else {
                    bytes.copy_from_slice(&(*half >> shift).to_le_bytes()[..transfer_bytes]);
                }
            } else {
                let mut temporary = [0; 8];
                temporary[..bytes.len()].copy_from_slice(bytes);
                let pattern = super::vector::repeat(u64::from_le_bytes(temporary), bits as u32);
                *reg = [pattern, if transfer.full { pattern } else { 0 }];
            }
        }
        if !transfer.load {
            self.store(address, buffer)?;
        }
        if let Some(increment) = increment {
            self.set(
                transfer.base,
                Width::Double,
                address.wrapping_add(increment),
            );
        }
        Ok(())
    }

    fn system(&mut self, gpr: Reg, system: SystemReg, read: bool) {
        if read {
            let value = match system {
                SystemReg::Tls => self.regs.tpidr_el0,
                SystemReg::ReadOnlyTls => 0,
                SystemReg::Flags => u64::from(self.regs.nzcv),
                SystemReg::FpControl => u64::from(self.regs.fpcr),
                SystemReg::FpStatus => u64::from(self.regs.fpsr),
                SystemReg::BlockZeroId => 4,
                SystemReg::CacheType => 0x8444_c004,
                SystemReg::CounterFrequency => GuestMonotonic::HZ,
                SystemReg::VirtualCounter => self.clock.ticks(),
            };
            self.set(gpr, Width::Double, value);
        } else {
            let value = self.value(gpr, Width::Double);
            match system {
                SystemReg::Tls => self.regs.tpidr_el0 = value,
                SystemReg::Flags => self.regs.nzcv = value as u32 & (N | Z | C | V),
                SystemReg::FpControl => self.regs.fpcr = value as u32,
                SystemReg::FpStatus => self.regs.fpsr = value as u32,
                _ => unreachable!("the decoder rejects writes to read-only system registers"),
            }
        }
    }

    #[inline(never)]
    fn step(&mut self, op: &Op, pc: u64) -> Result<u64, Stop> {
        let mut next = pc.wrapping_add(4);
        match *op {
            Op::Hint => {}
            Op::Illegal(word) => return Err(Stop::Illegal(word)),
            Op::Breakpoint(word) => return Err(Stop::Breakpoint(word)),
            Op::Supervisor => return Err(Stop::Syscall),
            Op::Branch(branch) => next = self.branch(branch, pc, next),
            Op::Address { dst, offset, page } => {
                let pc = if page { pc & !PAGE_MASK } else { pc };
                self.set(dst, Width::Double, pc.wrapping_add_signed(offset));
            }
            Op::Copy { dst, source, width } => {
                self.set(dst, width, self.value(source, Width::Double));
            }
            Op::Move {
                dst,
                value,
                shift,
                width,
                kind,
            } => {
                let value = value << shift;
                let result = match kind {
                    Move::Zero => value,
                    Move::Negate => !value,
                    Move::Keep => (self.value(dst, width) & !(0xffff << shift)) | value,
                };
                self.set(dst, width, result);
            }
            Op::Add {
                dst,
                lhs,
                rhs,
                width,
                sub,
                flags,
                carry,
            } => {
                let left = self.value(lhs, width);
                let right = self.operand(rhs, width);
                let carry = if carry { self.regs.nzcv & C != 0 } else { sub };
                let right = if sub { !right & width.mask() } else { right };
                let result = self.add(left, right, width, carry, flags);
                self.set(dst, width, result);
            }
            Op::Logic {
                dst,
                lhs,
                rhs,
                width,
                kind,
                invert,
            } => {
                let left = self.value(lhs, width);
                let right = self.operand(rhs, width);
                let right = if invert { !right } else { right };
                let result = match kind {
                    Logic::And | Logic::Test => left & right,
                    Logic::Or => left | right,
                    Logic::Xor => left ^ right,
                } & width.mask();
                if matches!(kind, Logic::Test) {
                    self.regs.nzcv = Self::nz_flags(result, width);
                }
                self.set(dst, width, result);
            }
            Op::Bitfield {
                dst,
                source,
                width,
                rotate: amount,
                sign,
                keep,
                write_mask,
                top_mask,
            } => {
                let source = self.value(source, width);
                let previous = if keep { self.value(dst, width) } else { 0 };
                let bottom =
                    (previous & !write_mask) | (rotate(source, width.bits(), amount) & write_mask);
                let top = if sign.is_some_and(|bit| (source >> bit) & 1 != 0) {
                    u64::MAX
                } else {
                    previous
                };
                self.set(dst, width, (top & !top_mask) | (bottom & top_mask));
            }
            Op::Extract {
                dst,
                first,
                second,
                lsb,
                width,
            } => {
                let mut result = self.value(second, width) >> lsb;
                if lsb != 0 {
                    result |= self.value(first, width) << (width.bits() - lsb);
                }
                self.set(dst, width, result);
            }
            Op::Transfer(transfer) => self.transfer(transfer, pc)?,
            Op::Float(instruction) => super::float::step(&mut self.regs, instruction)?,
            Op::Vector(op) => super::vector::step(&mut self.regs, op),
            Op::VectorTransfer(transfer) => self.vector_transfer(transfer)?,
            Op::LaneTransfer(transfer) => self.lane_transfer(transfer)?,
            Op::ZeroCacheLine(reg) => self.store(self.value(reg, Width::Double) & !63, &[0; 64])?,
            Op::CleanDataCache(reg) => {
                // Guest data is already coherent. Keep the address translation fault.
                self.page(self.value(reg, Width::Double), Access::Read)?;
            }
            Op::ClearExclusive => self.reservation = None,
            Op::Atomic(atomic) => self.atomic(atomic, pc)?,
            Op::Compare {
                lhs,
                rhs,
                width,
                cond,
                nzcv,
                sub,
            } => {
                if condition_holds(self.regs.nzcv, cond) {
                    let left = self.value(lhs, width);
                    let right = self.operand(rhs, width);
                    let right = if sub { !right & width.mask() } else { right };
                    self.add(left, right, width, sub, true);
                } else {
                    self.regs.nzcv = nzcv;
                }
            }
            Op::Select {
                dst,
                first,
                second,
                width,
                cond,
                invert,
                increment,
            } => {
                let result = if condition_holds(self.regs.nzcv, cond) {
                    self.value(first, width)
                } else {
                    let value = self.value(second, width);
                    (if invert { !value } else { value }).wrapping_add(u64::from(increment))
                };
                self.set(dst, width, result);
            }
            Op::Multiply {
                dst,
                first,
                second,
                add,
                width,
                sub,
                long,
            } => {
                let lhs = self.value(first, if long.is_some() { Width::Word } else { width });
                let rhs = self.value(second, if long.is_some() { Width::Word } else { width });
                let product = match long {
                    Some(true) => (lhs as i32 as i64).wrapping_mul(rhs as i32 as i64) as u64,
                    _ => lhs.wrapping_mul(rhs),
                };
                let addend = self.value(add, width);
                let result = if sub {
                    addend.wrapping_sub(product)
                } else {
                    addend.wrapping_add(product)
                };
                self.set(dst, width, result);
            }
            Op::MultiplyHigh {
                dst,
                first,
                second,
                signed,
            } => {
                let lhs = self.value(first, Width::Double);
                let rhs = self.value(second, Width::Double);
                let value = if signed {
                    ((i128::from(lhs as i64) * i128::from(rhs as i64)) >> 64) as u64
                } else {
                    ((u128::from(lhs) * u128::from(rhs)) >> 64) as u64
                };
                self.set(dst, Width::Double, value);
            }
            Op::Unary {
                dst,
                source,
                width,
                kind,
            } => {
                self.set(dst, width, unary(self.value(source, width), width, kind));
            }
            Op::Binary {
                dst,
                first,
                second,
                width,
                kind,
            } => {
                let left = self.value(first, width);
                let right = self.value(second, width);
                let result = match kind {
                    Binary::Divide(_) if right == 0 => 0,
                    Binary::Divide(false) => left / right,
                    Binary::Divide(true) => sign_extend(left, width.bits())
                        .wrapping_div(sign_extend(right, width.bits()))
                        as u64,
                    Binary::Shift(shift) => {
                        shift.apply(left, width, right as u32 & (width.bits() - 1))
                    }
                    Binary::Crc32 { bytes, castagnoli } => {
                        u64::from(crc32_update(left as u32, right, bytes, castagnoli))
                    }
                };
                self.set(dst, width, result);
            }
            Op::System { gpr, system, read } => self.system(gpr, system, read),
        }
        Ok(next)
    }
}

fn crc32_update(mut accumulator: u32, value: u64, bytes: u8, castagnoli: bool) -> u32 {
    const fn table(polynomial: u32) -> [u32; 256] {
        let mut entries = [0; 256];
        let mut index = 0;
        while index < entries.len() {
            let mut value = index as u32;
            let mut bit = 0;
            while bit < 8 {
                value = (value >> 1) ^ (polynomial & 0u32.wrapping_sub(value & 1));
                bit += 1;
            }
            entries[index] = value;
            index += 1;
        }
        entries
    }

    static CRC32: [u32; 256] = table(0xedb8_8320);
    static CRC32C: [u32; 256] = table(0x82f6_3b78);
    let table = if castagnoli { &CRC32C } else { &CRC32 };
    for &byte in &value.to_le_bytes()[..usize::from(bytes)] {
        let index = usize::from(accumulator as u8 ^ byte);
        accumulator = (accumulator >> 8) ^ table[index];
    }
    accumulator
}

fn unary(value: u64, width: Width, kind: Unary) -> u64 {
    let bits = width.bits();
    match kind {
        Unary::ReverseBits => value.reverse_bits() >> (64 - bits),
        Unary::Reverse16 => {
            const LOW: u64 = 0x00ff_00ff_00ff_00ff;
            ((value & LOW) << 8) | ((value >> 8) & LOW)
        }
        Unary::Reverse32 => {
            u64::from((value as u32).swap_bytes())
                | u64::from(((value >> 32) as u32).swap_bytes()) << 32
        }
        Unary::Reverse64 => value.swap_bytes(),
        Unary::LeadingZeros => u64::from(value.leading_zeros() - (64 - bits)),
        Unary::LeadingSigns => {
            let value = if value >> (bits - 1) != 0 {
                !value & width.mask()
            } else {
                value
            };
            u64::from(value.leading_zeros() - (65 - bits))
        }
    }
}

fn scalar_from_bytes(bytes: &[u8]) -> u64 {
    match bytes {
        [a] => u64::from(*a),
        [a, b] => u64::from(u16::from_le_bytes([*a, *b])),
        [a, b, c, d] => u64::from(u32::from_le_bytes([*a, *b, *c, *d])),
        [a, b, c, d, e, f, g, h, ..] => u64::from_le_bytes([*a, *b, *c, *d, *e, *f, *g, *h]),
        _ => unreachable!("the decoder supplies a valid transfer width"),
    }
}

impl Engine for Interpreter {
    fn interpreter(&mut self) -> Option<&mut Self> {
        Some(self)
    }

    fn slice_start(&self) -> Option<(&Registers, GuestMonotonic)> {
        (!self.awaiting_result && self.reservation.is_none()).then_some((&self.regs, self.clock))
    }

    fn accept_slice(&mut self, registers: Registers, retired: u64) -> KernelResult<()> {
        ensure!(self.slice_start().is_some(), "Unfinished CPU operation");
        self.regs = registers;
        self.retired = retired;
        Ok(())
    }

    fn reset(&mut self, registers: &Registers) -> KernelResult<()> {
        self.regs = registers.clone();
        self.retired = 0;
        self.awaiting_result = false;
        self.reservation = None;
        self.pages.clear();
        self.lines = Box::new([]);
        self.line_evictions = 0;
        Ok(())
    }

    fn run(&mut self, budget: u64) -> KernelResult<CpuEvent> {
        ensure!(
            budget > 0 && !self.awaiting_result,
            "Invalid Rust CPU resume"
        );
        if self.lines.is_empty() {
            self.lines = empty_lines(INITIAL_LINE_CACHE_SIZE);
        }
        let mut pc = self.regs.pc;
        let mut retired = self.retired;
        let mut remaining = budget;
        while remaining > 0 {
            let batch = remaining.min(Cursor::LIMIT);
            // Bias the tick count so the same bit marks a full or partial
            // batch. Restore the retired instruction count modulo 2^64.
            let mut count = Cursor::LIMIT - batch;
            let origin = retired.wrapping_sub(count);
            loop {
                let (line, may_change) = match self.fetch_line(pc) {
                    Ok(line) => line,
                    Err(stop) => return Ok(self.event(stop, pc, origin.wrapping_add(count))),
                };
                let mut ip = Cursor::new(pc, count);
                let result = if may_change {
                    self.run_mutable_line(&line, &mut ip)
                } else {
                    self.dispatch::<false>(&line, &mut ip)
                };
                count = ip.count();
                match result {
                    Ok(target) => pc = target,
                    Err(stop) => {
                        pc = ip.pc();
                        retired = origin.wrapping_add(count);
                        if stop == Stop::Syscall {
                            pc = pc.wrapping_add(4);
                            retired += 1;
                            self.awaiting_result = true;
                        }
                        return Ok(self.event(stop, pc, retired));
                    }
                }
                if count == Cursor::LIMIT {
                    break;
                }
            }
            remaining -= batch;
            retired += batch;
        }
        Ok(self.event(Stop::Budget, pc, retired))
    }

    fn save_registers(&mut self) -> KernelResult<Registers> {
        Ok(self.regs.clone())
    }

    fn restore_registers(
        &mut self,
        registers: &Registers,
        awaiting_result: bool,
    ) -> KernelResult<()> {
        self.regs = registers.clone();
        self.awaiting_result = awaiting_result;
        self.reservation = None;
        Ok(())
    }

    fn map_page(&mut self, base: u64, permissions: u64, bytes: [u8; PAGE]) -> KernelResult<()> {
        self.map(base, permissions, Contents::Private(Box::new(bytes)))
    }

    fn map_managed(
        &mut self,
        base: u64,
        permissions: u64,
        page: Rc<ManagedPage>,
    ) -> KernelResult<()> {
        self.map(base, permissions, Contents::Managed(page))
    }

    fn managed_page(&mut self, base: u64) -> Option<Rc<ManagedPage>> {
        match &self.pages.get(base)?.contents {
            Contents::Managed(page) => Some(page.clone()),
            _ => None,
        }
    }

    fn map_shared(&mut self, base: u64, permissions: u64, page: &SharedPage) -> KernelResult<()> {
        let page = page
            .contents()
            .or_invariant("Rust CPU requires in-memory shared pages")?;
        self.map(base, permissions, Contents::Shared(page.clone()))
    }

    fn read_page(&mut self, base: u64) -> KernelResult<[u8; PAGE]> {
        Ok(self
            .pages
            .get(base)
            .or_invariant("Missing CPU page")?
            .with_bytes(|bytes| *bytes))
    }

    fn write_page(&mut self, base: u64, offset: usize, bytes: &[u8]) -> KernelResult<()> {
        ensure!(
            offset < PAGE && bytes.len() <= PAGE - offset,
            "Invalid CPU page write"
        );
        self.store(base + offset as u64, bytes).map_err(|stop| {
            KernelError::Diagnostic(crate::diagnostic::DiagnosticError::new(format!(
                "Writing CPU page: {stop:?}"
            )))
        })
    }

    fn unmap(&mut self, range: Range<u64>) -> KernelResult<()> {
        self.reservation = None;
        if self.pages.remove_range(range.clone()) {
            self.invalidate_code(range);
        }
        Ok(())
    }

    fn protect(&mut self, range: Range<u64>, permissions: u64) -> KernelResult<()> {
        self.reservation = None;
        if self.pages.protect(range.clone(), permissions) {
            self.invalidate_code(range);
        }
        Ok(())
    }

    fn syscall_result(&mut self, value: u64) -> KernelResult<()> {
        ensure!(self.awaiting_result, "No Rust CPU syscall to resume");
        self.regs.x[0] = value;
        self.awaiting_result = false;
        self.reservation = None;
        Ok(())
    }

    fn finish(&mut self) -> KernelResult<()> {
        Ok(())
    }
}
