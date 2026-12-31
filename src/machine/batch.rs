//! Sample timers and poll the console at bounded intervals. EL1 uses
//! translated Linux sites and EL0 uses the user decoder. The guest-private
//! cache keeps their entries distinct, even at the same virtual address.
//! Revalidate bytes on any possible change to the physical instruction line.
use super::super::ram::Ram;
use super::compact::{Cursor, Instructions};
use super::translated::{self, Site};
use super::*;

pub(super) const USER_END: u64 = 1 << 48;
pub(super) const LINE_WORDS: usize = 64;
const BYTES: usize = LINE_WORDS * 4;
pub(super) const LINE_MASK: u64 = BYTES as u64 - 1;
pub(super) const INVALID: u64 = u64::MAX;
const SLOTS: usize = 4096;
const LARGE_SLOTS: usize = 4 * SLOTS;
// Count replacements, not lookups or refills of the same line. A small
// program can execute many instructions without needing a larger cache.
const SAMPLE_TICKS: u64 = 1 << 24;
const GROW_AT: usize = 4 * SLOTS;
const KEEP_AT: usize = SLOTS / 16;
const _: () = assert!(BYTES.is_power_of_two() && BYTES <= 4096);
const _: () = assert!(SLOTS.is_power_of_two() && LARGE_SLOTS.is_power_of_two());

pub(super) const fn word_index(pc: u64) -> usize {
    ((pc & LINE_MASK) >> 2) as usize
}

fn line_tag(pc: u64, kernel: bool) -> u64 {
    (pc & !LINE_MASK) | u64::from(kernel)
}

fn slot(pc: u64, slots: usize) -> usize {
    let index = pc >> BYTES.trailing_zeros();
    (index ^ (index >> 12)) as usize & (slots - 1)
}

// Keep the three fields checked on every hit together. The byte copy
// is only needed when a mapping or its contents may have changed.
#[repr(C)]
struct Line {
    tag: u64,
    physical: usize,
    version: u64,
    ops: Instructions,
    bytes: [u8; BYTES],
}

impl Line {
    fn empty() -> Self {
        Self {
            tag: INVALID,
            version: u64::MAX,
            physical: usize::MAX,
            bytes: [0; BYTES],
            ops: Instructions::empty(),
        }
    }

    #[inline(never)]
    fn fill(&mut self, pc: u64, bytes: &[u8; BYTES], physical: usize, version: u64, kernel: bool) {
        self.version = version;
        let tag = line_tag(pc, kernel);
        if self.tag != tag || (kernel && self.physical != physical) || self.bytes != *bytes {
            self.tag = tag;
            self.bytes = *bytes;
            self.ops.clear();
        }
        self.physical = physical;
        let offset = (pc & LINE_MASK) as usize;
        for (i, word) in bytes[offset..].as_chunks::<4>().0.iter().enumerate() {
            let address = pc + 4 * i as u64;
            if self.ops.ready(address) {
                break;
            }
            let word = u32::from_le_bytes(*word);
            let op = if kernel {
                let pa = GuestPhysicalAddress::from_raw(RAM + (physical + offset + 4 * i) as u64);
                // Linux patches its own text. The same physical version and
                // byte checks protect both original and replacement words.
                let op = match translated::site(word, pa) {
                    Site::Original(Op::Illegal(_))
                        if self.ops.insert_kernel_read(address, word) =>
                    {
                        continue;
                    }
                    Site::Original(Op::Illegal(_)) if word != WFI => {
                        self.ops.kernel_state(address, word);
                        break;
                    }
                    Site::Original(op) => Some(op),
                    Site::Patched => translated::patched_op(word),
                    Site::Unlinked | Site::Untranslated => None,
                };
                let Some(op) = op.filter(|_| word != WFI) else {
                    self.ops.trap(address);
                    break;
                };
                op
            } else {
                decode(word)
            };
            if matches!(op, Op::Supervisor | Op::Breakpoint(_) | Op::Illegal(_)) {
                self.ops.trap(address);
                break;
            }
            self.ops.insert(address, op);
            // A loop and its back edge can occupy the same decoded line.
            // Return to run_lines after the first pass has populated the TLB.
            if kernel
                && let Op::Branch(Branch::Condition(_, delta)) = op
                && delta < 0
                && address & !LINE_MASK == address.wrapping_add_signed(delta) & !LINE_MASK
            {
                let pa = RAM + (physical + offset + 4 * i) as u64;
                if translated::loop_head(pa.wrapping_add_signed(delta)) {
                    self.ops.mark_loop_branch(address);
                }
            }
            if op.ends_block() {
                break;
            }
        }
    }
}

// One cache belongs to one boot. A region's version is only meaningful
// within that guest. Always perform execute translation before lookup.
pub(super) struct Code {
    lines: Vec<Line>,
    path_versions: [u64; translated::PATH_COUNT],
    user_evictions: usize,
    sampled_at: u64,
    #[cfg(test)]
    pub(super) loop_steps: u64,
}

impl Code {
    pub(super) fn new() -> Self {
        Self {
            lines: core::iter::repeat_with(Line::empty).take(SLOTS).collect(),
            path_versions: [u64::MAX; translated::PATH_COUNT],
            user_evictions: 0,
            sampled_at: 0,
            #[cfg(test)]
            loop_steps: 0,
        }
    }

    // Run between batches, when no decoded instruction is borrowed. Guest
    // ticks include time spent waiting for I/O with the CPU asleep.
    pub(super) fn adjust_capacity(&mut self, now: u64) {
        let elapsed = now.wrapping_sub(self.sampled_at);
        if elapsed < SAMPLE_TICKS {
            return;
        }
        if self.lines.len() == SLOTS {
            if self.user_evictions >= GROW_AT {
                self.grow();
            }
        } else if self.user_evictions < KEEP_AT {
            // A short lull must not repeatedly flush a busy working set.
            if elapsed < TICKS_PER_SECOND {
                return;
            }
            self.lines.truncate(SLOTS);
            self.lines.shrink_to_fit();
        }
        self.sampled_at = now;
        self.user_evictions = 0;
    }

    #[cold]
    fn grow(&mut self) {
        if self.lines.try_reserve_exact(LARGE_SLOTS - SLOTS).is_err() {
            return;
        }
        self.lines.resize_with(LARGE_SLOTS, Line::empty);
        // The old index is the low part of the new index. Each line
        // either stays in place or moves to its own newly added slot.
        for i in 0..SLOTS {
            let tag = self.lines[i].tag;
            if tag != INVALID {
                let target = slot(tag, LARGE_SLOTS);
                self.lines.swap(i, target);
            }
        }
    }

    #[inline]
    fn lookup(
        &mut self,
        pc: u64,
        kernel: bool,
        physical: usize,
        ram: &Ram,
    ) -> Option<&Instructions> {
        let version = ram.version(physical)?;
        let index = slot(pc, self.lines.len());
        let line = &mut self.lines[index];
        let tag = line_tag(pc, kernel);
        // Validate the physical location as well as the version: a Linux
        // remap can exchange two different frames with identical counters.
        if line.tag != tag
            || line.physical != physical
            || line.version != version
            || version == u64::MAX
            || !line.ops.ready(pc)
        {
            if !kernel && line.tag != tag && line.tag != INVALID {
                self.user_evictions += 1;
            }
            line.fill(
                pc,
                ram.window(physical)?.first_chunk()?,
                physical,
                version,
                kernel,
            );
        }
        Some(&line.ops)
    }
}

impl Interpreter {
    pub(super) fn advance(&mut self, code: &mut Code, budget: u64) -> Result<u64, Stop> {
        debug_assert!(budget > 0);
        if self.stage2 {
            return self.execute::<false>().map(|()| 1);
        }
        let mut limit = budget.min(Cursor::LIMIT);
        if self.sys.daif & 0x80 == 0 {
            let now = self.irq_counter();
            if self.gic.pending(now).is_some() {
                return self.execute::<false>().map(|()| 1);
            }
            if self.clock.is_none() {
                for timer in &self.gic.timers {
                    if timer.ctrl & 3 == 1 && timer.deadline() > now {
                        limit = limit.min(timer.deadline().saturating_mul(16) - self.ticks);
                    }
                }
            }
        }
        let steps = self.run_lines(code, limit);
        match steps {
            // Synchronous traps, WFI and failed fetches.
            Ok(0) => self.execute::<false>().map(|()| 1),
            result => result,
        }
    }

    #[inline(never)]
    fn run_lines(&mut self, code: &mut Code, limit: u64) -> Result<u64, Stop> {
        let start = self.ticks;
        let bias = Cursor::LIMIT - limit;
        let mut count = bias;
        let mut pc = self.regs.pc;
        let kernel = !self.sys.user;
        while count < Cursor::LIMIT && Cursor::accepts(pc, kernel) {
            let Ok(pa) = self.page(GuestVirtualAddress::from_raw(pc), Access::Execute) else {
                break;
            };
            if kernel {
                // Each committed iteration ends at the loop head or the
                // fallthrough PC. On a guard miss, retire nothing and let
                // ordinary dispatch take any fault at its precise PC.
                let (retired, delta) =
                    translated::run_loop(self, pa.as_raw(), pc, Cursor::LIMIT - count);
                if retired != 0 {
                    #[cfg(test)]
                    {
                        code.loop_steps += retired;
                    }
                    count += retired;
                    self.ticks = start + (count - bias);
                    pc = pc.wrapping_add(delta);
                    continue;
                }
            }
            // The single CPU can also write code through a different virtual
            // mapping. Watch the physical frame until this dispatch returns.
            let mut cursor = Cursor::new(pc, count);
            let result = if kernel
                && let Some(dispatch) =
                    translated::path(self, &mut code.path_versions, pa, Cursor::LIMIT - count)
            {
                self.executing_frame = pa.frame().as_raw();
                dispatch(self, &mut cursor)
            } else {
                let offset = (pa.as_raw() & !LINE_MASK).wrapping_sub(RAM) as usize;
                let Some(line) = code.lookup(pc, kernel, offset, &self.bytes) else {
                    break;
                };
                self.executing_frame = pa.frame().as_raw();
                self.dispatch(line, &mut cursor)
            };
            self.ticks = start + (cursor.count() - bias);
            match result {
                Ok(target) => pc = target,
                Err(stop) => {
                    self.regs.pc = cursor.pc();
                    return self
                        .finish_instruction(Err(stop))
                        .map(|()| cursor.count() - bias + 1);
                }
            }
            if cursor.count() == count || self.executing_frame == INVALID {
                count = cursor.count();
                break;
            }
            count = cursor.count();
        }
        self.regs.pc = pc;
        Ok(count - bias)
    }
}

#[cfg(test)]
#[path = "test/batch.rs"]
mod tests;
