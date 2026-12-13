use super::BootDataError;
use crate::diagnostic::Required as _;
use crate::diagnostic::{bail, ensure};
use crate::guest::memory::{EarlyKernelError, write_u64};
use object::{Object as _, ObjectSection, ObjectSymbol as _};

use super::memblock;

pub struct MemblockData {
    pub root: u64,
    pub ram: u64,
    pub reserved: u64,
    allocation_frame: u64,
}

pub struct AllocationRequest {
    pub size: u64,
    pub align: u64,
    pub start: u64,
    pub end: u64,
}

fn append_section<'data>(
    memory: &mut Vec<u8>,
    section: &impl ObjectSection<'data>,
) -> Result<u64, BootDataError> {
    let alignment = usize::try_from(section.align().max(1))?;
    let address = memory
        .len()
        .checked_next_multiple_of(alignment)
        .or_invariant("Memblock section alignment overflow")?;
    let size = usize::try_from(section.size())?;
    let end = address
        .checked_add(size)
        .or_invariant("Memblock section size overflow")?;
    memory.try_reserve(end - memory.len())?;
    memory.resize(end, 0);
    let bytes = section.data()?;
    ensure!(
        bytes.len() <= size,
        "Memblock data is larger than its ELF section"
    );
    memory[address..address + bytes.len()].copy_from_slice(bytes);
    Ok(address as u64)
}

impl MemblockData {
    pub fn load(memory: &mut Vec<u8>, object_bytes: &[u8]) -> Result<Self, BootDataError> {
        let object = object::File::parse(object_bytes)?;
        ensure!(
            object.architecture() == object::Architecture::Aarch64
                && object.is_little_endian()
                && object.kind() == object::ObjectKind::Relocatable,
            "Expected a little-endian AArch64 relocatable object"
        );
        let symbol = object
            .symbol_by_name("memblock")
            .or_invariant("Missing upstream memblock initializer")?;
        ensure!(
            symbol.size() == memblock::MEMBLOCK_SIZE as u64,
            "Upstream memblock layout changed"
        );
        let section = object.section_by_index(
            symbol
                .section_index()
                .or_invariant("Missing memblock section")?,
        )?;
        ensure!(
            symbol.address() == section.address() && symbol.size() == section.size(),
            "Expected memblock in its own data section"
        );
        let root = append_section(memory, &section)?;
        let mut sections = Vec::new();
        let mut offsets = vec![
            (memblock::MEMBLOCK_FIELD_2 + memblock::MEMBLOCK_TYPE_FIELD_3) as u64,
            (memblock::MEMBLOCK_FIELD_2 + memblock::MEMBLOCK_TYPE_FIELD_4) as u64,
            (memblock::MEMBLOCK_FIELD_3 + memblock::MEMBLOCK_TYPE_FIELD_3) as u64,
            (memblock::MEMBLOCK_FIELD_3 + memblock::MEMBLOCK_TYPE_FIELD_4) as u64,
        ];
        for (offset, relocation) in section.relocations() {
            let expected = offsets
                .iter()
                .position(|&field| field == offset)
                .or_invariant("Unexpected memblock relocation offset")?;
            offsets.swap_remove(expected);
            ensure!(
                matches!(
                    relocation.flags(),
                    object::RelocationFlags::Elf {
                        r_type: object::elf::R_AARCH64_ABS64
                    }
                ) && !relocation.has_implicit_addend(),
                "Unsupported memblock data relocation"
            );
            let (target_index, symbol_offset) = match relocation.target() {
                object::RelocationTarget::Symbol(index) => {
                    let target = object.symbol_by_index(index)?;
                    (
                        target
                            .section_index()
                            .or_invariant("Undefined memblock relocation target")?,
                        target.address(),
                    )
                }
                object::RelocationTarget::Section(index) => (index, 0),
                _ => bail!("Unsupported memblock relocation target"),
            };
            let target = object.section_by_index(target_index)?;
            ensure!(
                matches!(
                    target.kind(),
                    object::SectionKind::UninitializedData
                        | object::SectionKind::ReadOnlyData
                        | object::SectionKind::ReadOnlyString
                ),
                "Expected memblock relocation to static data"
            );
            let position = symbol_offset
                .checked_add_signed(relocation.addend())
                .or_invariant("Memblock relocation overflow")?;
            ensure!(
                position < target.size(),
                "Memblock relocation target is outside its section"
            );
            let base = if let Some((_, base)) =
                sections.iter().find(|(index, _)| *index == target_index)
            {
                *base
            } else {
                let base = append_section(memory, &target)?;
                sections.push((target_index, base));
                base
            };
            write_u64(memory, root + offset, base + position)?;
        }
        ensure!(
            offsets.is_empty(),
            "Incomplete upstream memblock relocations"
        );
        let frame = memory
            .len()
            .checked_next_multiple_of(8)
            .or_invariant("Allocation frame alignment overflow")?;
        let end = frame
            .checked_add(memblock::MEMBLOCK_FIND_IN_RANGE_NODE_FRAME_BYTES)
            .or_invariant("Allocation frame size overflow")?;
        memory.try_reserve(end - memory.len())?;
        memory.resize(end, 0);
        Ok(Self {
            root,
            ram: root + memblock::MEMBLOCK_FIELD_2 as u64,
            reserved: root + memblock::MEMBLOCK_FIELD_3 as u64,
            allocation_frame: frame as u64,
        })
    }

    pub fn allocate(
        &self,
        memory: &mut [u8],
        request: AllocationRequest,
    ) -> Result<u64, EarlyKernelError> {
        // The early boot configuration has no NUMA requirement or mirrored-memory preference.
        let address = memblock::memblock_find_in_range_node(
            memory,
            self.root,
            self.allocation_frame,
            request.size,
            request.align,
            request.start,
            request.end,
            u64::MAX,
            0,
        )?;
        const MEMBLOCK_RSRV_KERN: u64 = 0x20;
        if address != 0
            && memblock::memblock_add_range(
                memory,
                self.reserved,
                address,
                request.size,
                MEMBLOCK_RSRV_KERN,
            )? == 0
        {
            Ok(address)
        } else {
            Ok(0)
        }
    }
}
