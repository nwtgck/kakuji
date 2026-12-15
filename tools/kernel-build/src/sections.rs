//! The section list defines what can be translated. Symbol hints only
//! select a few paths to specialize within those executable sections.
use crate::diagnostic::Required as _;
use crate::error::{BuildResult, ensure};
use object::{Object, ObjectSection, ObjectSymbol, SectionFlags, SymbolKind, elf};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;

pub(super) fn write(elf: &object::File<'_>, output: &Path) -> BuildResult<()> {
    let base = elf
        .section_by_name(".head.text")
        .or_invariant("Missing kernel header")?
        .address();
    let mut regions = Vec::new();
    for section in elf.sections() {
        let SectionFlags::Elf { sh_flags } = section.flags() else {
            continue;
        };
        let flags = u64::from(elf::SHF_EXECINSTR | elf::SHF_ALLOC);
        if sh_flags & flags == flags && section.size() != 0 {
            ensure!(
                section.address() >= base && (section.address() | section.size()) & 3 == 0,
                "Bad executable kernel section"
            );
            regions.push((section.address() - base, section.size()));
        }
    }
    regions.sort_unstable();
    ensure!(
        regions.first().is_some_and(|s| s.0 == 0),
        "Missing executable entry section"
    );
    let mut out = std::fs::File::create(output)?;
    for (offset, size) in &regions {
        writeln!(&mut out, "{offset:x} {size:x}")?;
    }

    // Specialize recurring page-table work in fork and teardown. Absent,
    // inlined or ambiguous symbols leave the normal translation intact.
    let mut hints = BTreeMap::new();
    for symbol in elf.symbols() {
        if symbol.kind() != SymbolKind::Text || !symbol.is_definition() {
            continue;
        }
        let Ok(name) = symbol.name() else { continue };
        let role = match name {
            "vm_normal_page" | "__tlb_remove_folio_pages" | "folio_remove_rmap_ptes" => "entry",
            "copy_page_range" | "__zap_vma_range" | "free_pages_and_swap_cache" => "caller",
            "__tlb_remove_folio_pages_size" => "inline",
            "free_swap_cache" => "target",
            _ => continue,
        };
        let Some(start) = symbol.address().checked_sub(base) else {
            continue;
        };
        let size = symbol.size();
        if size == 0
            || (start | size) & 3 != 0
            || !regions.iter().any(|&(offset, len)| {
                size <= len && start >= offset && start - offset <= len - size
            })
        {
            continue;
        }
        hints
            .entry(name)
            .and_modify(|hint| *hint = None)
            .or_insert(Some((start, size, role)));
    }
    for (offset, size, role) in hints.into_values().flatten() {
        writeln!(&mut out, "{offset:x} {size:x} {role}")?;
    }
    Ok(())
}
