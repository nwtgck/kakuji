//! This index uses guest physical image offsets. Alternative instructions
//! installed by Linux and pages reused after free_initmem must never run
//! stale code, even if their virtual address is unchanged.
// Keep the generated code's unqualified names local to CPU execution. The
// source checks in test::translation also cover explicit paths and imports.
#![no_implicit_prelude]

use super::super::{LINUX_IMAGE, decode::*};
#[cfg(not(kakuji_probe))]
use super::{
    Access, GuestVirtualAddress, PAGE_MASK, RAM, batch,
    compact::{self, Cursor},
    condition_holds,
};
use super::{ENTRY, GuestPhysicalAddress, Interpreter, Stop};
use ::core::prelude::rust_2024::*;

include!(crate::artifacts::artifact_path!("kernel.rs"));

#[cfg(not(kakuji_probe))]
type Dispatch = fn(&mut Interpreter, &mut Cursor) -> Result<u64, Stop>;

#[cfg(not(kakuji_probe))]
struct KernelPath {
    length: u64,
    chunks: &'static [(u64, usize)],
    dispatch: Dispatch,
}

#[cfg(not(kakuji_probe))]
pub(super) const PATH_COUNT: usize = PATHS.len();

#[cfg(not(kakuji_probe))]
#[inline(always)]
pub(super) fn path(
    cpu: &Interpreter,
    versions: &mut [u64; PATH_COUNT],
    pa: GuestPhysicalAddress,
    budget: u64,
) -> Option<Dispatch> {
    let id = path_id(pa.as_raw().wrapping_sub(ENTRY))?;
    validate(cpu, versions, pa, budget, id)
}

#[cfg(not(kakuji_probe))]
#[inline(never)]
fn validate(
    cpu: &Interpreter,
    versions: &mut [u64; PATH_COUNT],
    pa: GuestPhysicalAddress,
    budget: u64,
    id: usize,
) -> Option<Dispatch> {
    let path = &PATHS[id];
    if budget < path.length {
        return None;
    }
    // An executable translation has already been obtained for this page.
    // Check every visited instruction, including disjoint branch targets.
    let version = cpu.bytes.version((pa.as_raw() - RAM) as usize)?;
    if versions[id] != version || version == u64::MAX {
        for &(offset, size) in path.chunks {
            if !cpu.original_code(ENTRY + offset, size) {
                return None;
            }
        }
        versions[id] = version;
    }
    Some(path.dispatch)
}

#[cfg(not(kakuji_probe))]
impl Interpreter {
    // Generated guards compare the translated address with a raw Linux image address.
    #[inline(always)]
    fn page_hit(&self, va: u64, access: Access) -> Option<u64> {
        self.cached_page_hit(GuestVirtualAddress::from_raw(va), access)
            .map(GuestPhysicalAddress::as_raw)
    }

    // The translator only specializes code contained in one instruction page.
    // The caller has checked execute permission at the entry point.
    fn original_code(&self, pa: u64, len: usize) -> bool {
        let offset = pa.wrapping_sub(ENTRY) as usize;
        self.bytes
            .window(pa.wrapping_sub(RAM) as usize)
            .is_some_and(|bytes| bytes.get(..len) == Some(&LINUX_IMAGE[offset..offset + len]))
    }

    #[inline(always)]
    fn loop_load(&self, va: u64) -> Option<u64> {
        if (va & PAGE_MASK) + 8 > PAGE_MASK + 1 {
            return None;
        }
        let pa = self.cached_page_hit(GuestVirtualAddress::from_raw(va), Access::Read)?;
        let bytes = self.bytes.window(pa.ram_offset())?;
        Some(u64::from_le_bytes(*bytes.first_chunk()?))
    }

    // Never speculate across an address translation or read from a device.
    // Even non-overlapping virtual ranges may share the same physical page.
    #[inline(always)]
    fn loop_copy<const N: usize>(
        &mut self,
        src: u64,
        dst: u64,
        code: u64,
    ) -> Option<([u8; N], &mut [u8; N])> {
        if (src & PAGE_MASK) + N as u64 > PAGE_MASK + 1 {
            return None;
        }
        let from = self.cached_page_hit(GuestVirtualAddress::from_raw(src), Access::Read)?;
        let to = self.cached_page_hit(GuestVirtualAddress::from_raw(dst), Access::Write)?;
        if from.frame() == to.frame() {
            return None;
        }
        let input = *self.bytes.window(from.ram_offset())?.first_chunk()?;
        let out = self.loop_output(dst, code)?;
        Some((input, out))
    }

    // This is the commit point. All arithmetic and reads so far affected
    // only locals. Every store is now known to succeed and at least one
    // executes unconditionally. Reject physical aliases of the running code.
    #[inline(always)]
    fn loop_output<const N: usize>(&mut self, va: u64, code: u64) -> Option<&mut [u8; N]> {
        if (va & PAGE_MASK) + N as u64 > PAGE_MASK + 1 {
            return None;
        }
        let pa = self.cached_page_hit(GuestVirtualAddress::from_raw(va), Access::Write)?;
        if pa.frame() == GuestPhysicalAddress::from_raw(code).frame() {
            return None;
        }
        let out = self.bytes.mapped_mut(pa.ram_offset())?;
        self.reservation = None;
        Some(out)
    }
}

fn reg(index: u8) -> Reg {
    match index {
        31 => Reg::Zero,
        32 => Reg::Sp,
        i => Reg::X(i),
    }
}

fn number(a: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(*a[i..].first_chunk().expect("compiled operand"))
}

impl Interpreter {
    pub(super) fn compiled<const TRACE: bool>(
        &mut self,
        pc: u64,
        word: u32,
        pa: GuestPhysicalAddress,
    ) -> Result<u64, Stop> {
        let op = match site(word, pa) {
            Site::Original(op) => {
                if TRACE {
                    self.counts[0] += 1;
                }
                op
            }
            Site::Patched | Site::Unlinked => self.patched::<TRACE>(word)?,
            Site::Untranslated => return Err(Stop::Untranslated(word)),
        };
        match op {
            Op::Illegal(_) => self.privileged(word, pc),
            _ => self.step(&op, pc),
        }
    }

    #[cold]
    fn patched<const TRACE: bool>(&mut self, word: u32) -> Result<Op, Stop> {
        let (id, args) = if let Some(cached) = self.patches.get(&word) {
            *cached
        } else {
            let Some(entry) = super::super::emit::bind(word, TEMPLATES) else {
                return Err(Stop::Untranslated(word));
            };
            if self.patches.len() >= 1024 {
                self.patches.clear();
            }
            self.patches.insert(word, entry);
            entry
        };
        if TRACE {
            self.counts[3] += 1;
        }
        Ok(translated(word, id, &args))
    }
}

// A Linux run-time patch can use the same translated operation as the
// single-step path. Binding is speculative here: a missing template is
// only an error if execution actually reaches this instruction.
#[cfg(not(kakuji_probe))]
pub(super) fn patched_op(word: u32) -> Option<Op> {
    let (id, args) = super::super::emit::bind(word, TEMPLATES)?;
    Some(translated(word, id, &args))
}

pub(super) enum Site {
    Original(Op),
    Patched,
    Unlinked,
    Untranslated,
}

// Reconstruct the operation at a linked site only while the original Linux
// word is still present. Patched text takes the instruction path.
pub(super) fn site(word: u32, pa: GuestPhysicalAddress) -> Site {
    const SITES: &[u8] = crate::artifacts::bytes!("sites.bin");
    const OPERANDS: &[u8] = crate::artifacts::bytes!("operands.bin");
    let offset = pa.as_raw().wrapping_sub(ENTRY) as usize;
    if let Some(site) = SITES.get(offset..).and_then(|s| s.first_chunk()) {
        let entry = u32::from_le_bytes(*site);
        if LINUX_IMAGE[offset..offset + 4] != word.to_le_bytes() {
            return if entry != 0 {
                Site::Patched
            } else {
                Site::Unlinked
            };
        }
        if entry == 0 {
            return Site::Untranslated;
        }
        let operands = &OPERANDS[(entry & 0x3f_ffff) as usize..];
        return Site::Original(translated(word, entry >> 22, operands));
    }
    Site::Unlinked
}

#[cfg(all(test, not(kakuji_probe), not(no_page_cache)))]
mod test {
    use super::super::test::{mapped_cpu, set_leaf};
    use super::super::{PTE_AF, TCR_HA};
    use super::*;

    #[test]
    fn check_the_entire_loop_for_patches() {
        let mut cpu = Interpreter::new(&LINUX_IMAGE[..64], &[], &[]);
        assert!(cpu.original_code(ENTRY, 64));
        cpu.store(ENTRY + 62, &[!LINUX_IMAGE[62]]).unwrap();
        assert!(!cpu.original_code(ENTRY, 64));
        cpu.store(ENTRY + 62, &LINUX_IMAGE[62..63]).unwrap();
        assert!(cpu.original_code(ENTRY, 64));
    }

    #[test]
    fn speculative_access_respects_permissions_pages_and_physical_aliases() {
        let mut cpu = mapped_cpu();
        cpu.sys.user = false;
        cpu.sys.tcr |= TCR_HA;
        let leaf = set_leaf(&mut cpu, 0);
        assert_eq!(cpu.loop_load(0), None);
        assert!(cpu.loop_output::<16>(0, ENTRY).is_none());
        assert_eq!(
            cpu.table_word(GuestPhysicalAddress::from_raw(RAM + 0x3000))
                .unwrap(),
            leaf
        );

        let frame = cpu
            .page(GuestVirtualAddress::from_raw(0), Access::Read)
            .unwrap();
        assert_eq!(cpu.loop_load(4088), Some(0));
        assert_eq!(cpu.loop_load(4089), None);
        assert!(cpu.loop_output::<16>(0, ENTRY).is_none());
        assert_eq!(
            cpu.page(GuestVirtualAddress::from_raw(0), Access::Write)
                .unwrap(),
            frame
        );
        let version = cpu.bytes.version(0).unwrap();
        cpu.reservation = Some((0, 8));
        assert!(cpu.loop_output::<16>(4081, ENTRY).is_none());
        assert!(cpu.loop_output::<16>(0, frame.as_raw() + 128).is_none());
        assert_eq!(cpu.reservation, Some((0, 8)));
        assert_eq!(cpu.bytes.version(0), Some(version));

        cpu.loop_output::<16>(4080, ENTRY).unwrap().fill(7);
        assert_eq!(cpu.reservation, None);
        assert_eq!(cpu.bytes.version(0), Some(version + 1));
        assert_eq!(cpu.load_bytes::<16>(4080).unwrap(), [7; 16]);

        set_leaf(&mut cpu, PTE_AF | (1 << 7));
        assert!(cpu.loop_output::<16>(4080, ENTRY).is_none());
        assert!(matches!(
            cpu.store(4080, &[1]),
            Err(Stop::Fault(_, Access::Write, 15))
        ));
    }

    #[test]
    fn skip_devices_and_leave_unallocated_ram_to_the_first_store() {
        let mut cpu = Interpreter::new(&[], &[], &[]);
        let device = 0x0800_0000;
        cpu.page(GuestVirtualAddress::from_raw(device), Access::Read)
            .unwrap();
        cpu.page(GuestVirtualAddress::from_raw(device), Access::Write)
            .unwrap();
        assert!(cpu.loop_load(device).is_none());
        assert!(cpu.loop_output::<16>(device, ENTRY).is_none());
        cpu.page(GuestVirtualAddress::from_raw(RAM), Access::Write)
            .unwrap();
        assert!(cpu.loop_output::<16>(RAM, ENTRY).is_none());
        assert_eq!(cpu.bytes.version(0), Some(0));
    }

    #[test]
    fn guarded_words_require_an_aligned_cached_ram_access() {
        let mut cpu = mapped_cpu();
        cpu.sys.user = false;
        cpu.sys.tcr |= TCR_HA;
        let pte = set_leaf(&mut cpu, 0);
        cpu.reservation = Some((0, 8));
        for mode in [Access::Read, Access::Write] {
            assert_eq!(cpu.loop_word(0, mode), None);
        }
        assert_eq!(
            cpu.table_word(GuestPhysicalAddress::from_raw(RAM + 0x3000))
                .unwrap(),
            pte
        );
        assert_eq!(cpu.reservation, Some((0, 8)));

        let frame = cpu
            .page(GuestVirtualAddress::from_raw(0), Access::Read)
            .unwrap();
        let last = frame.ram_offset() + 4088;
        assert_eq!(cpu.loop_word(4088, Access::Read), Some(last));
        assert_eq!(cpu.loop_word(4088, Access::Write), None);
        cpu.page(GuestVirtualAddress::from_raw(0), Access::Write)
            .unwrap();
        for mode in [Access::Read, Access::Write] {
            assert_eq!(cpu.loop_word(4088, mode), Some(last));
            for offset in 1..8 {
                assert_eq!(cpu.loop_word(offset, mode), None);
            }
        }

        // Even a cached device mapping must go through the ordinary I/O path.
        cpu.sys.sctlr = 0;
        cpu.cache.clear_pages();
        for mode in [Access::Read, Access::Write] {
            let device = 0x0800_0000;
            cpu.page(GuestVirtualAddress::from_raw(device), mode)
                .unwrap();
            assert_eq!(cpu.loop_word(device, mode), None);
        }
    }

    #[test]
    fn guarded_commit_does_not_publish_a_prefix_or_allocate_on_a_late_miss() {
        use super::super::super::ram::REGION;

        // Give the loop and its leaf separate physical pages. A write
        // anywhere on either page, even via another VA, prevents commit.
        let code = RAM + 0x5020;
        let leaf = RAM + 0x6040;
        for frame in [code & !PAGE_MASK, leaf & !PAGE_MASK, RAM + REGION as u64] {
            let mut cpu = mapped_cpu();
            cpu.sys.user = false;
            set_leaf(&mut cpu, PTE_AF);
            let alias = frame | PTE_AF | 3;
            cpu.bytes.write(0x3008, &alias.to_le_bytes()).unwrap();
            cpu.store(0, &[0xaa; 16]).unwrap();
            cpu.page(GuestVirtualAddress::from_raw(4096), Access::Write)
                .unwrap();
            let first = cpu.loop_word(0, Access::Write).unwrap();
            let last = cpu.loop_word(4096 + 88, Access::Write).unwrap();
            let before = cpu.bytes.version(REGION);
            cpu.reservation = Some((0, 8));
            assert!(!cpu.loop_commit([(first, 1), (first + 8, 2), (last, 3)], code, leaf));
            assert_eq!(cpu.reservation, Some((0, 8)));
            assert_eq!(cpu.load_bytes::<16>(0).unwrap(), [0xaa; 16]);
            assert_eq!(cpu.loop_read_word(last), Some(0));
            assert_eq!(cpu.bytes.version(REGION), before);
        }
    }

    #[test]
    fn guarded_stores_to_physical_aliases_commit_in_instruction_order() {
        let mut cpu = mapped_cpu();
        cpu.sys.user = false;
        let pte = set_leaf(&mut cpu, PTE_AF);
        cpu.bytes.write(0x3008, &pte.to_le_bytes()).unwrap();
        cpu.page(GuestVirtualAddress::from_raw(0), Access::Write)
            .unwrap();
        cpu.page(GuestVirtualAddress::from_raw(4096), Access::Write)
            .unwrap();
        let a = cpu.loop_word(16, Access::Write).unwrap();
        let alias = cpu.loop_word(4096 + 16, Access::Write).unwrap();
        assert_eq!(a, alias);
        cpu.reservation = Some((16, 8));
        let version = cpu.bytes.version(a).unwrap();
        assert!(cpu.loop_commit([(a, 1), (a + 8, 2), (alias, 3)], ENTRY, ENTRY));
        assert_eq!(cpu.reservation, None);
        assert!(cpu.bytes.version(a).unwrap() > version);
        assert_eq!(cpu.loop_read_word(a), Some(3));
        assert_eq!(cpu.loop_read_word(a + 8), Some(2));
    }

    #[test]
    fn pipelined_copy_does_not_speculate_across_physical_aliases() {
        let mut cpu = mapped_cpu();
        cpu.sys.user = false;
        let leaf = set_leaf(&mut cpu, PTE_AF);
        cpu.bytes.write(0x3008, &leaf.to_le_bytes()).unwrap();
        cpu.page(GuestVirtualAddress::from_raw(0), Access::Read)
            .unwrap();
        cpu.page(GuestVirtualAddress::from_raw(4096), Access::Write)
            .unwrap();
        cpu.reservation = Some((RAM, 8));
        let version = cpu.bytes.version(0);
        assert!(cpu.loop_copy::<64>(0, 4096, ENTRY).is_none());
        assert_eq!(cpu.reservation, Some((RAM, 8)));
        assert_eq!(cpu.bytes.version(0), version);
    }

    #[test]
    fn pipelined_copy_checks_both_ranges_before_committing() {
        let mut cpu = Interpreter::new(&[], &[], &[]);
        let src = RAM;
        let dst = RAM + 4096;
        let device = 0x0800_0000;
        cpu.store(src + 4032, &[0x7a; 64]).unwrap();
        cpu.page(GuestVirtualAddress::from_raw(src), Access::Read)
            .unwrap();
        assert!(cpu.loop_copy::<64>(src, dst, ENTRY).is_none());
        cpu.page(GuestVirtualAddress::from_raw(dst), Access::Write)
            .unwrap();
        cpu.reservation = Some((RAM, 8));
        let version = cpu.bytes.version(0).unwrap();
        cpu.page(GuestVirtualAddress::from_raw(device), Access::Read)
            .unwrap();
        assert!(cpu.loop_copy::<64>(device, dst, ENTRY).is_none());
        // The device can evict the source from the read TLB.
        cpu.page(GuestVirtualAddress::from_raw(src), Access::Read)
            .unwrap();
        assert!(cpu.loop_copy::<64>(src + 4033, dst, ENTRY).is_none());
        assert!(cpu.loop_copy::<64>(src, dst + 4033, ENTRY).is_none());
        assert!(cpu.loop_copy::<64>(src, dst, dst + 128).is_none());
        assert_eq!(cpu.reservation, Some((RAM, 8)));
        assert_eq!(cpu.bytes.version(0), Some(version));

        let (bytes, out) = cpu.loop_copy::<64>(src + 4032, dst + 4032, ENTRY).unwrap();
        assert_eq!(bytes, [0x7a; 64]);
        out.copy_from_slice(&bytes);
        assert_eq!(cpu.reservation, None);
        assert_eq!(cpu.bytes.version(0), Some(version + 1));
        assert_eq!(cpu.load_bytes::<64>(dst + 4032).unwrap(), bytes);
    }
}

// Keep reads and writes aligned and scalar so aliases can be matched
// exactly by guest physical address. Never walk a speculative translation.
#[cfg(not(kakuji_probe))]
impl Interpreter {
    #[inline(always)]
    fn loop_word(&self, address: u64, mode: Access) -> Option<usize> {
        if address & 7 != 0 {
            return None;
        }
        let physical = self.cached_page_hit(GuestVirtualAddress::from_raw(address), mode)?;
        let offset = physical.ram_offset();
        (offset < self.bytes.len()).then_some(offset)
    }

    #[inline(always)]
    fn loop_read_word(&self, offset: usize) -> Option<u64> {
        Some(u64::from_le_bytes(
            *self.bytes.window(offset)?.first_chunk()?,
        ))
    }

    #[inline(always)]
    fn loop_commit<const N: usize>(
        &mut self,
        stores: [(usize, u64); N],
        code: u64,
        leaf: u64,
    ) -> bool {
        for (offset, _) in stores {
            let changed = (RAM + offset as u64) & !PAGE_MASK;
            if changed == code & !PAGE_MASK
                || changed == leaf & !PAGE_MASK
                || self.bytes.mapped_mut::<8>(offset).is_none()
            {
                return false;
            }
        }
        // No guest or device runs between preflight and commit on this CPU.
        // A failed preflight may advance an internal cache generation, never
        // a guest-visible store, reservation or table access bit.
        for (offset, value) in stores {
            let out = self
                .bytes
                .mapped_mut::<8>(offset)
                .expect("preflighted guest store");
            *out = value.to_le_bytes();
        }
        self.reservation = None;
        true
    }
}

#[cfg(all(test, not(kakuji_probe)))]
#[path = "test/paths.rs"]
mod path_tests;
