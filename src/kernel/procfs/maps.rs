//! Guest VMAs only. Build reports on demand so ordinary faults and stores
//! do not have to maintain a second set of memory statistics.
use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{self, Write as _};

use super::super::{read_u64, translated};
use super::{KernelError, Peers, ProcDataError, SyscallContext};
use crate::kernel::address_space::{
    EXECUTE, MappingName, PAGE, READ, VM_GROWSDOWN, VM_LOCKED, VM_MAYSHARE, VM_SHARED, VmArea,
    WRITE,
};
use crate::kernel::cpu::{CpuProbe, ResidentPage};
use crate::kernel::initramfs::Filesystem;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum Report {
    Maps,
    Smaps,
    Rollup,
}

// Bound construction too: many mappings can repeat the same long pathname.
// The completed snapshot is charged to the guest for its entire lifetime.
struct Output {
    bytes: Vec<u8>,
    limit: usize,
}

impl io::Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let size = self.bytes.len() + data.len();
        if size > self.limit {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        if size > self.bytes.capacity() {
            let capacity = size.next_power_of_two().max(1024).min(self.limit);
            self.bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Report {
    pub(super) fn snapshot<'a, 'image>(
        self,
        owner: &SyscallContext<'a, 'image>,
        caller: &SyscallContext<'a, 'image>,
        peers: Peers<'_, 'a, 'image>,
        memory: &[u8],
    ) -> Result<Vec<u8>, ProcDataError> {
        let mut out = Output {
            bytes: Vec::new(),
            limit: owner.task.rootfs.ipc_storage.remaining(),
        };
        let brk = read_u64(memory, owner.task.mm + translated::ANON_12_FIELD_33 as u64)
            .map_err(|e| ProcDataError::Internal(KernelError::Memory(e)))?;
        let mut counts = HashMap::new();
        if self != Self::Maps {
            // Count only resident aliases of pages in the target process.
            // The caller is absent from the scheduler's peer array.
            let offsets = owner.cpu.shared_offsets();
            counts
                .try_reserve(offsets.len())
                .map_err(|_| ProcDataError::Guest(12))?;
            for offset in offsets {
                counts.insert(offset, 0);
            }
            if !counts.is_empty() {
                let others = peers.iter().flatten().map(|p| &*p.kernel.cpu);
                for cpu in std::iter::once(&*caller.cpu).chain(others) {
                    for offset in cpu.shared_offsets() {
                        if let Some(n) = counts.get_mut(&offset) {
                            *n += 1;
                        }
                    }
                }
            }
        }
        self.render(&mut out, owner, brk, &counts)
            .map_err(|_| ProcDataError::Guest(12))?;
        Ok(out.bytes)
    }

    fn render(
        self,
        out: &mut Output,
        owner: &SyscallContext<'_, '_>,
        brk: u64,
        counts: &HashMap<u64, u64>,
    ) -> io::Result<()> {
        let mut stats = Stats::default();
        let vm = &owner.task.user;
        for area in vm.areas() {
            if self != Self::Rollup {
                header(out, owner, &area, brk)?;
            }
            if self == Self::Maps {
                continue;
            }
            stats.add(owner.cpu, &area, counts);
            if self == Self::Smaps {
                field(out, "Size:", (area.range.end - area.range.start) / 1024)?;
                field(out, "KernelPageSize:", PAGE_KB)?;
                field(out, "MMUPageSize:", PAGE_KB)?;
                stats.write(out, false)?;
                vm_flags(out, area.flags)?;
                stats = Stats::default();
            }
        }
        if self == Self::Rollup
            && let (Some(first), Some(last)) = (vm.areas().next(), vm.areas().next_back())
        {
            write!(
                out,
                "{:08x}-{:08x} ---p 00000000 00:00 0 ",
                first.range.start, last.range.end
            )?;
            name(out, 0, b"[rollup]")?;
            stats.write(out, true)?;
        }
        Ok(())
    }
}

fn header(
    out: &mut Output,
    owner: &SyscallContext<'_, '_>,
    area: &VmArea<'_>,
    brk: u64,
) -> io::Result<()> {
    let start = out.bytes.len();
    let flags = area.flags;
    let (device, inode) = area.node.map_or((0, 0), |node| node.lock_key());
    write!(
        out,
        "{:08x}-{:08x} {}{}{}{} {:08x} 00:{device:02x} {inode} ",
        area.range.start,
        area.range.end,
        if flags & READ != 0 { 'r' } else { '-' },
        if flags & WRITE != 0 { 'w' } else { '-' },
        if flags & EXECUTE != 0 { 'x' } else { '-' },
        if flags & VM_MAYSHARE != 0 { 's' } else { 'p' },
        area.offset
    )?;
    let path: Cow<'_, [u8]> = match area.name {
        MappingName::File if let Some(node) = area.node => {
            if let Some(label) = node.memfd_name() {
                Cow::Owned([b"/memfd:", label, b" (deleted)"].concat())
            } else {
                let fs = owner.task.rootfs.temporary.borrow();
                let path = fs.absolute_path(node, true).unwrap_or_default();
                area.binding.visible(Cow::Owned(path))
            }
        }
        MappingName::SharedZero => Cow::Borrowed(b"/dev/zero (deleted)"),
        MappingName::SysV(key) => Cow::Owned(format!("/SYSV{key:08x} (deleted)").into_bytes()),
        MappingName::Anonymous if area.range.contains(&owner.layout.start_stack) => {
            Cow::Borrowed(b"[stack]")
        }
        MappingName::Anonymous
            if area.range.start < brk && area.range.end > owner.layout.start_brk =>
        {
            Cow::Borrowed(b"[heap]")
        }
        MappingName::Anonymous | MappingName::File => Cow::Borrowed(b""),
    };
    name(out, start, &path)
}

fn name(out: &mut Output, start: usize, path: &[u8]) -> io::Result<()> {
    if !path.is_empty() {
        // Linux pads the name column and escapes embedded newlines only.
        let padding = 73usize.saturating_sub(out.bytes.len() - start);
        out.write_all(&[b' '; 73][..padding])?;
        for (i, part) in path.split(|&b| b == b'\n').enumerate() {
            if i != 0 {
                out.write_all(b"\\012")?;
            }
            out.write_all(part)?;
        }
    }
    writeln!(out)
}

const PAGE_KB: u64 = PAGE as u64 / 1024;
const SCALE: u64 = 1 << 22;

#[derive(Default)]
struct Stats {
    rss: u64,
    anonymous: u64,
    private_clean: u64,
    private_dirty: u64,
    shared_clean: u64,
    shared_dirty: u64,
    pss_file: u64,
    pss_shmem: u64,
    pss_anon: u64,
    pss_dirty: u64,
    locked: u64,
}

impl Stats {
    fn add(&mut self, cpu: &CpuProbe, area: &VmArea<'_>, counts: &HashMap<u64, u64>) {
        let shmem = area.node.is_some_and(|node| {
            let (dev, _) = node.lock_key();
            dev == Filesystem::Shared as u32 || dev == Filesystem::Temporary as u32
        });
        for (kind, page) in cpu.resident_in(area.range.clone()) {
            let aliases = page
                .and_then(|page| counts.get(&page.offset()))
                .copied()
                .unwrap_or(1)
                .max(1);
            let share = PAGE_KB * SCALE / aliases;
            // Private snapshots include COW pages even when their VMA
            // still names the original file. No host page counts enter PSS.
            let dirty = match page.and_then(|page| page.contents()) {
                Some(contents) => contents.write_revision() != 0,
                None => matches!(kind, ResidentPage::Shared | ResidentPage::PrivateSnapshot),
            };
            if area.node.is_none() || kind == ResidentPage::PrivateSnapshot {
                self.anonymous += PAGE_KB;
                self.pss_anon += share;
            } else if shmem {
                self.pss_shmem += share;
            } else {
                self.pss_file += share;
            }
            self.rss += PAGE_KB;
            if area.flags & VM_LOCKED != 0 {
                self.locked += share;
            }
            if dirty {
                self.pss_dirty += share;
            }
            match (aliases > 1, dirty) {
                (false, false) => self.private_clean += PAGE_KB,
                (false, true) => self.private_dirty += PAGE_KB,
                (true, false) => self.shared_clean += PAGE_KB,
                (true, true) => self.shared_dirty += PAGE_KB,
            }
        }
    }

    fn write(&self, out: &mut Output, rollup: bool) -> io::Result<()> {
        field(out, "Rss:", self.rss)?;
        field(
            out,
            "Pss:",
            (self.pss_file + self.pss_shmem + self.pss_anon) / SCALE,
        )?;
        field(out, "Pss_Dirty:", self.pss_dirty / SCALE)?;
        if rollup {
            field(out, "Pss_Anon:", self.pss_anon / SCALE)?;
            field(out, "Pss_File:", self.pss_file / SCALE)?;
            field(out, "Pss_Shmem:", self.pss_shmem / SCALE)?;
        }
        field(out, "Shared_Clean:", self.shared_clean)?;
        field(out, "Shared_Dirty:", self.shared_dirty)?;
        field(out, "Private_Clean:", self.private_clean)?;
        field(out, "Private_Dirty:", self.private_dirty)?;
        field(out, "Referenced:", self.rss)?;
        field(out, "Anonymous:", self.anonymous)?;
        // The guest has no huge pages, KSM or swap.
        for key in [
            "KSM:",
            "LazyFree:",
            "AnonHugePages:",
            "ShmemPmdMapped:",
            "FilePmdMapped:",
            "Shared_Hugetlb:",
            "Private_Hugetlb:",
            "Swap:",
            "SwapPss:",
        ] {
            field(out, key, 0)?;
        }
        field(out, "Locked:", self.locked / SCALE)
    }
}

fn field(out: &mut Output, key: &str, kb: u64) -> io::Result<()> {
    writeln!(out, "{key:<16}{kb:8} kB")
}

fn vm_flags(out: &mut Output, flags: u64) -> io::Result<()> {
    write!(out, "THPeligible:    0\nVmFlags: ")?;
    for (mask, name) in [
        (READ, "rd"),
        (WRITE, "wr"),
        (EXECUTE, "ex"),
        (VM_SHARED, "sh"),
        (READ << 4, "mr"),
        (WRITE << 4, "mw"),
        (EXECUTE << 4, "me"),
        (VM_MAYSHARE, "ms"),
        (VM_GROWSDOWN, "gd"),
        (VM_LOCKED, "lo"),
    ] {
        if flags & mask != 0 {
            write!(out, "{name} ")?;
        }
    }
    writeln!(out)
}
