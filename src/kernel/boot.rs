#![forbid(unsafe_code)]

use crate::diagnostic::{DiagnosticError, Required as _};
use crate::diagnostic::{bail, ensure};
use crate::kernel::{KernelError, KernelResult};
use std::collections::BTreeMap;
#[cfg(test)]
use std::io::Read;
use std::ops::Range;

#[cfg(test)]
use crate::guest::memory::read_u32;
use crate::guest::memory::{
    EarlyKernelError, KernelMemoryError, read_byte, read_c_string, read_u64, write_u64,
};
#[cfg(test)]
use anyhow::Context as _;
use object::{Error as ObjectError, Object as _, ObjectSection as _, ObjectSymbol as _};

#[allow(dead_code)]
mod translated {
    crate::artifacts::source!("boot.rs");
}

#[allow(dead_code)]
mod memblock {
    crate::artifacts::source!("memblock.rs");
}

mod memblock_data;
use memblock_data::{AllocationRequest, MemblockData};

// Loading the embedded objects finishes before any guest task can run.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BootDataError {
    #[error(transparent)]
    Object(#[from] object::Error),
    #[error(transparent)]
    Size(#[from] std::num::TryFromIntError),
    #[error(transparent)]
    Allocation(#[from] std::collections::TryReserveError),
    #[error(transparent)]
    Memory(#[from] crate::guest::memory::KernelMemoryError),
    #[error(transparent)]
    Layout(#[from] crate::diagnostic::DiagnosticError),
}

impl BootDataError {
    pub(super) fn abort(self) -> KernelError {
        match self {
            Self::Layout(error) => KernelError::Diagnostic(error),
            Self::Memory(fault) => KernelError::Memory(fault),
            Self::Object(_) | Self::Size(_) | Self::Allocation(_) => KernelError::BootData(self),
        }
    }
}

fn abort_boot(error: EarlyKernelError) -> KernelError {
    match error {
        EarlyKernelError::Memory(fault) => KernelError::Memory(fault),
        EarlyKernelError::Bug | EarlyKernelError::MemblockResizeBeforeEnabled => {
            KernelError::Boot(error)
        }
    }
}

const RESERVED_FLAGS: u64 = 0x20;
const KERNEL_PREFIX_SIZE: u64 = 2 * 1024 * 1024;
const PAGE_SIZE: u64 = 4096;

struct Symbols(BTreeMap<&'static str, u64>);

impl Symbols {
    fn address(&self, name: &str) -> KernelResult<u64> {
        self.0
            .get(name)
            .copied()
            .ok_or_else(|| KernelError::UnresolvedSymbol {
                stage: "boot",
                name: name.to_owned(),
            })
    }
}

struct BootStack {
    next: u64,
    end: u64,
}

impl BootStack {
    fn allocate_pointer(&mut self) -> Result<u64, DiagnosticError> {
        let address = self.next;
        let next = address
            .checked_add(8)
            .or_invariant("Boot stack address overflow")?;
        ensure!(next <= self.end, "Boot stack is full");
        self.next = next;
        Ok(address)
    }
}

trait EarlyPlatform {
    fn smp_setup_processor_id(&mut self);
    fn mask_irq_and_fiq(&mut self);
    fn boot_cpu_init(&mut self, memory: &[u8], symbols: &Symbols) -> KernelResult<()>;
    fn printk(&mut self, memory: &[u8], format: u64, args: &[u64]) -> KernelResult<u64>;
    fn setup_arch(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        command_line: u64,
    ) -> KernelResult<()>;
    fn mm_core_init_early(&mut self, memory: &[u8]) -> KernelResult<()>;
    fn jump_label_init(&mut self);
    fn memblock_alloc_or_panic(
        &mut self,
        memory: &mut [u8],
        size: u64,
        align: u64,
        caller: u64,
    ) -> KernelResult<u64>;
}

struct PlatformProbe {
    events: Vec<&'static str>,
    irq_mask: u8,
    log: Vec<u8>,
    command_line: u64,
    memblock: MemblockData,
    physical_base: u64,
    physical_size: u64,
    initrd: Option<Range<u64>>,
}

impl EarlyPlatform for PlatformProbe {
    fn smp_setup_processor_id(&mut self) {
        self.events.push("smp_setup_processor_id");
    }

    fn mask_irq_and_fiq(&mut self) {
        self.irq_mask |= 0b11;
        self.events.push("mask_irq_and_fiq");
    }

    fn boot_cpu_init(&mut self, memory: &[u8], symbols: &Symbols) -> KernelResult<()> {
        ensure!(
            self.irq_mask == 0b11,
            "CPU initialization ran with unmasked interrupts"
        );
        let flag = symbols.address("early_boot_irqs_disabled")?;
        ensure!(read_byte(memory, flag)? == 1, "Guest IRQ flag was not set");
        self.events.push("boot_cpu_init");
        Ok(())
    }

    fn printk(&mut self, memory: &[u8], format: u64, args: &[u64]) -> KernelResult<u64> {
        let format = read_c_string(memory, format)?;
        let [1, level @ b'0'..=b'7', format @ ..] = format else {
            bail!("Unknown printk level")
        };
        // Retain the guest priority for syslog(2). The prefix does not
        // count toward the number of characters printed by printk.
        self.log.extend_from_slice(&[b'<', *level, b'>']);
        let start = self.log.len();
        match (format, args) {
            (b"%s", &[text]) => self.log.extend_from_slice(read_c_string(memory, text)?),
            (b"bootconfig checksum failed\n", []) => self.log.extend_from_slice(format),
            (b"bootconfig size %u is greater than max size %d\n", &[size, max]) => {
                self.log.extend(
                    format!(
                        "bootconfig size {} is greater than max size {}\n",
                        size as u32, max as i32
                    )
                    .bytes(),
                );
            }
            (b"bootconfig size %u is greater than initrd size %lu\n", &[size, total]) => {
                self.log.extend(
                    format!(
                        "bootconfig size {} is greater than initrd size {total}\n",
                        size as u32
                    )
                    .bytes(),
                );
            }
            _ => bail!("Unsupported early printk format"),
        }
        self.events.push("printk");
        Ok((self.log.len() - start) as u64)
    }

    fn setup_arch(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        command_line: u64,
    ) -> KernelResult<()> {
        ensure!(
            read_u64(memory, command_line)? == 0,
            "Command line output slot was not initialized"
        );
        let base = self.physical_base;
        let size = self.physical_size;
        ensure!(
            memblock::memblock_add_range(memory, self.memblock.ram, base, size, 0)
                .map_err(abort_boot)?
                == 0,
            "memblock refused the boot RAM range"
        );
        ensure!(
            memblock::memblock_add_range(
                memory,
                self.memblock.reserved,
                base,
                KERNEL_PREFIX_SIZE,
                RESERVED_FLAGS
            )
            .map_err(abort_boot)?
                == 0,
            "memblock refused the kernel reservation"
        );
        if let Some(initrd) = &self.initrd {
            let length = initrd.end - initrd.start;
            let reserved = length
                .checked_next_multiple_of(PAGE_SIZE)
                .or_invariant("Initrd reservation overflow")?;
            ensure!(
                memblock::memblock_add_range(
                    memory,
                    self.memblock.reserved,
                    initrd.start,
                    reserved,
                    RESERVED_FLAGS
                )
                .map_err(abort_boot)?
                    == 0,
                "memblock refused the initrd reservation"
            );
            write_u64(memory, symbols.address("initrd_start")?, initrd.start)?;
            write_u64(memory, symbols.address("initrd_end")?, initrd.end)?;
        }
        memblock::memblock_set_current_limit(memory, self.memblock.root, base + size)?;
        write_u64(memory, command_line, self.command_line)?;
        self.events.push("setup_arch");
        Ok(())
    }

    fn mm_core_init_early(&mut self, memory: &[u8]) -> KernelResult<()> {
        ensure!(
            memblock::memblock_is_region_memory(
                memory,
                self.memblock.root,
                self.physical_base,
                self.physical_size
            )? == 1,
            "The architecture adapter did not register guest RAM"
        );
        self.events.push("mm_core_init_early adapter");
        Ok(())
    }

    fn jump_label_init(&mut self) {
        self.events.push("jump_label_init adapter");
    }

    fn memblock_alloc_or_panic(
        &mut self,
        memory: &mut [u8],
        size: u64,
        align: u64,
        caller: u64,
    ) -> KernelResult<u64> {
        let address = self
            .memblock
            .allocate(
                memory,
                AllocationRequest {
                    size,
                    align,
                    start: 0,
                    end: 0,
                },
            )
            .map_err(abort_boot)?;
        if address == 0 {
            let caller = read_c_string(memory, caller)?;
            bail!(
                "Guest memblock allocation of {size} bytes failed for {}",
                String::from_utf8_lossy(caller)
            );
        }
        let dest = usize::try_from(address)
            .ok()
            .and_then(|offset| memory.get_mut(offset..))
            .and_then(|tail| tail.get_mut(..usize::try_from(size).ok()?))
            .or_invariant("Guest memblock allocation fell outside the memory backing")?;
        dest.fill(0);
        self.events.push("memblock allocation");
        Ok(address)
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum KernelObjectError {
    #[error(transparent)]
    Object(#[from] ObjectError),
    #[error(transparent)]
    Layout(#[from] DiagnosticError),
}

fn kernel_object(bytes: &[u8]) -> Result<object::File<'_>, KernelObjectError> {
    let object = object::File::parse(bytes)?;
    ensure!(
        object.architecture() == object::Architecture::Aarch64 && object.is_little_endian(),
        "Expected a little-endian AArch64 object"
    );
    ensure!(
        object.kind() == object::ObjectKind::Relocatable,
        "Expected a relocatable ELF object"
    );
    Ok(object)
}

fn append(
    memory: &mut Vec<u8>,
    bytes: &[u8],
    alignment: usize,
) -> Result<u64, crate::diagnostic::DiagnosticError> {
    let address = memory
        .len()
        .checked_next_multiple_of(alignment)
        .or_invariant("Guest memory layout overflow")?;
    memory.resize(address, 0);
    memory.extend_from_slice(bytes);
    Ok(address as u64)
}

#[derive(Debug, thiserror::Error)]
enum InitTaskError {
    #[error(transparent)]
    Object(#[from] ObjectError),
    #[error(transparent)]
    Layout(#[from] DiagnosticError),
    #[error(transparent)]
    Memory(#[from] KernelMemoryError),
}

fn load_init_task(memory: &mut Vec<u8>, init_stack: u64) -> Result<u64, InitTaskError> {
    let object = match kernel_object(crate::artifacts::bytes!("init_task.o")) {
        Ok(object) => object,
        Err(KernelObjectError::Object(error)) => return Err(InitTaskError::Object(error)),
        Err(KernelObjectError::Layout(error)) => {
            return Err(InitTaskError::Layout(error));
        }
    };
    let symbol = object
        .symbol_by_name("init_task")
        .or_invariant("Missing init_task data")?;
    let section = object.section_by_index(
        symbol
            .section_index()
            .or_invariant("Missing init_task section")?,
    )?;
    let initial = section
        .data_range(symbol.address(), symbol.size())?
        .or_invariant("Truncated init_task initializer")?;
    ensure!(
        initial.len() == translated::TASK_STRUCT_SIZE,
        "init_task layout differs from fork IR"
    );
    let field = translated::TASK_STRUCT_FIELD_3 as u64;
    let relocation_address = symbol
        .address()
        .checked_add(field)
        .or_invariant("init_task stack field overflow")?;
    let (_, relocation) = section
        .relocations()
        .find(|(address, _)| *address == relocation_address)
        .or_invariant("Missing stack relocation for init_task")?;
    let object::RelocationTarget::Symbol(target) = relocation.target() else {
        bail!("Unexpected init_task stack relocation target");
    };
    ensure!(
        object.symbol_by_index(target)?.name()? == "init_stack",
        "Wrong stack relocation symbol"
    );
    ensure!(
        matches!(
            relocation.flags(),
            object::RelocationFlags::Elf {
                r_type: object::elf::R_AARCH64_ABS64
            }
        ) && relocation.addend() == 0
            && !relocation.has_implicit_addend(),
        "Wrong stack relocation format"
    );
    let address = append(memory, initial, 64)?;
    write_u64(memory, address + field, init_stack)?;
    Ok(address)
}

#[cfg(test)]
fn linked_banner() -> anyhow::Result<&'static [u8]> {
    let object = kernel_object(crate::artifacts::bytes!("version.o"))?;
    let symbol = object
        .symbol_by_name(translated::LINUX_BANNER_NAME)
        .context("Missing Linux banner in version object")?;
    let section =
        object.section_by_index(symbol.section_index().context("Missing banner section")?)?;
    section
        .data_range(symbol.address(), symbol.size())?
        .context("Truncated version banner")
}

pub(in crate::kernel) fn version_banner() -> &'static [u8] {
    translated::LINUX_BANNER
        .strip_suffix(&[0])
        .unwrap_or(translated::LINUX_BANNER)
}

pub(in crate::kernel) const UTS_FIELD_BYTES: usize = 65;
pub(in crate::kernel) const UTS_NAME_BYTES: usize = 6 * UTS_FIELD_BYTES;

pub(super) fn initial_uts_name() -> Result<[u8; UTS_NAME_BYTES], KernelObjectError> {
    let object = kernel_object(crate::artifacts::bytes!("version.o"))?;
    let symbol = object
        .symbol_by_name("init_uts_ns")
        .or_invariant("Missing initial UTS namespace")?;
    ensure!(
        symbol.size() >= UTS_NAME_BYTES as u64,
        "Invalid initial UTS namespace size"
    );
    let section = object.section_by_index(
        symbol
            .section_index()
            .or_invariant("Missing UTS namespace section")?,
    )?;
    let mut name: [u8; UTS_NAME_BYTES] = section
        .data_range(symbol.address(), UTS_NAME_BYTES as u64)?
        .and_then(|data| data.first_chunk())
        .copied()
        .or_invariant("Truncated initial UTS name")?;
    let nodename = &mut name[UTS_FIELD_BYTES..2 * UTS_FIELD_BYTES];
    nodename.fill(0);
    let hostname = crate::kernel::DEFAULT_HOSTNAME.as_bytes();
    nodename[..hostname.len()].copy_from_slice(hostname);
    Ok(name)
}

struct BootProbe {
    memory: Vec<u8>,
    symbols: Symbols,
    stack: BootStack,
    platform: PlatformProbe,
    #[cfg(test)]
    init_stack: u64,
    #[cfg(test)]
    stack_start: u64,
}

impl BootProbe {
    fn new(
        padding: usize,
        boot_command_line: &[u8],
        arch_command_line: &[u8],
        minimum_ram: u64,
    ) -> KernelResult<Self> {
        let mut memory = vec![0; 8 + padding];
        let init_stack = append(&mut memory, &[0; 16 * 1024], 16 * 1024)?;
        let task = match load_init_task(&mut memory, init_stack) {
            Ok(task) => task,
            Err(InitTaskError::Object(error)) => {
                return Err(KernelError::BootData(BootDataError::Object(error)));
            }
            Err(InitTaskError::Layout(error)) => {
                return Err(KernelError::Diagnostic(error));
            }
            Err(InitTaskError::Memory(fault)) => {
                return Err(KernelError::Memory(fault));
            }
        };
        let flag = append(&mut memory, &[translated::EARLY_IRQ_FLAG_INITIALIZER], 1)?;
        let format = append(&mut memory, translated::PRINTK_FORMAT, 1)?;
        let banner = append(&mut memory, translated::LINUX_BANNER, 1)?;
        let command_line = append(&mut memory, arch_command_line, 1)?;
        let mut boot_storage = vec![0; translated::BOOT_COMMAND_LINE_BYTES];
        ensure!(
            boot_command_line.len() < boot_storage.len(),
            "Boot command line too long for upstream storage"
        );
        boot_storage[..boot_command_line.len()].copy_from_slice(boot_command_line);
        let boot_line = append(&mut memory, &boot_storage, 1)?;
        let stack_start = append(&mut memory, &[0xa5; 16], 8)?;
        let mut symbols = BTreeMap::from([
            ("init_task", task),
            ("early_boot_irqs_disabled", flag),
            (translated::PRINTK_FORMAT_NAME, format),
            (translated::LINUX_BANNER_NAME, banner),
            ("boot_command_line", boot_line),
            ("saved_command_line", append(&mut memory, &[0; 8], 8)?),
            ("static_command_line", append(&mut memory, &[0; 8], 8)?),
            ("saved_command_line_len", append(&mut memory, &[0; 4], 4)?),
            ("initrd_start", append(&mut memory, &[0; 8], 8)?),
            ("initrd_end", append(&mut memory, &[0; 8], 8)?),
            ("initrd_mem_end", append(&mut memory, &[0; 8], 8)?),
        ]);
        for (name, bytes) in translated::BOOT_LITERALS {
            symbols.insert(name, append(&mut memory, bytes, 1)?);
        }
        let memblock = MemblockData::load(&mut memory, crate::artifacts::bytes!("memblock.o"))
            .map_err(BootDataError::abort)?;
        let physical_base = memory
            .len()
            .checked_next_multiple_of(PAGE_SIZE as usize)
            .or_invariant("Boot RAM alignment overflow")?;
        // A zeroed allocation lets the host back unused process slots lazily.
        // Extending the boot data vector with resize would touch every page.
        let physical_size = usize::try_from(minimum_ram)
            .ok()
            .or_invariant("Guest RAM size exceeds the host address space")?
            .max(4 * 1024 * 1024);
        let total = physical_base
            .checked_add(physical_size)
            .or_invariant("Boot memory size overflow")?;
        let mut ram = vec![0; total];
        ram[..memory.len()].copy_from_slice(&memory);
        Ok(Self {
            memory: ram,
            symbols: Symbols(symbols),
            stack: BootStack {
                next: stack_start,
                end: stack_start + 16,
            },
            platform: PlatformProbe {
                command_line,
                events: Vec::new(),
                irq_mask: 0,
                log: Vec::new(),
                memblock,
                physical_base: physical_base as u64,
                physical_size: physical_size as u64,
                initrd: None,
            },
            #[cfg(test)]
            init_stack,
            #[cfg(test)]
            stack_start,
        })
    }

    #[cfg(test)]
    fn attach_initrd(
        &mut self,
        mut source: impl Read,
        length: u64,
        workspace: u64,
    ) -> anyhow::Result<Range<u64>> {
        let start = (self.platform.physical_base + KERNEL_PREFIX_SIZE)
            .checked_add(workspace)
            .or_invariant("Initrd start address overflow")?;
        let end = start
            .checked_add(length)
            .or_invariant("Initrd address overflow")?;
        let reserve_end = end
            .checked_next_multiple_of(PAGE_SIZE)
            .or_invariant("Initrd rounding overflow")?;
        let memory_end = reserve_end
            .checked_add(2 * PAGE_SIZE)
            .or_invariant("No address space for boot allocations")?;
        self.platform.physical_size = self
            .platform
            .physical_size
            .max(memory_end - self.platform.physical_base);
        let memory_len =
            usize::try_from(self.platform.physical_base + self.platform.physical_size)?;
        self.memory.try_reserve(memory_len - self.memory.len())?;
        self.memory.resize(memory_len, 0);
        source.read_exact(&mut self.memory[usize::try_from(start)?..usize::try_from(end)?])?;
        self.platform.initrd = Some(start..end);
        Ok(start..end)
    }

    fn run(&mut self) -> KernelResult<()> {
        translated::start_kernel_prefix(
            &mut self.memory,
            &self.symbols,
            &mut self.stack,
            &mut self.platform,
        )
    }

    #[cfg(test)]
    fn global(&self, name: &str) -> KernelResult<u64> {
        Ok(read_u64(&self.memory, self.symbols.address(name)?)?)
    }

    #[cfg(test)]
    fn check(&self, expected_banner: &[u8], boot_cmd: &[u8], arch_cmd: &[u8]) -> KernelResult<()> {
        assert_eq!(
            self.platform.events,
            [
                "smp_setup_processor_id",
                "mask_irq_and_fiq",
                "boot_cpu_init",
                "printk",
                "setup_arch",
                "mm_core_init_early adapter",
                "jump_label_init adapter",
                "memblock allocation",
                "memblock allocation"
            ]
        );
        assert_eq!(
            self.platform.log.strip_prefix(b"<5>"),
            Some(expected_banner)
        );
        assert_eq!(read_u64(&self.memory, self.init_stack)?, 0x57ac6e9d);
        let command_line_pointer = read_u64(&self.memory, self.stack_start)?;
        assert_eq!(read_c_string(&self.memory, command_line_pointer)?, arch_cmd);
        assert_eq!(
            read_u64(&self.memory, self.stack_start + 8)?,
            0xa5a5a5a5a5a5a5a5
        );
        assert_eq!(
            read_byte(
                &self.memory,
                self.symbols.address("early_boot_irqs_disabled")?
            )?,
            1
        );
        let data = &self.platform.memblock;
        let base = self.platform.physical_base;
        let size = self.platform.physical_size;
        let saved = self.global("saved_command_line")?;
        let mutable = self.global("static_command_line")?;
        assert_ne!(saved, mutable);
        assert_eq!(saved % 64, 0);
        assert_eq!(mutable % 64, 0);
        assert_eq!(read_c_string(&self.memory, saved)?, boot_cmd);
        assert_eq!(read_c_string(&self.memory, mutable)?, arch_cmd);
        assert_eq!(
            read_u32(
                &self.memory,
                self.symbols.address("saved_command_line_len")?
            )?,
            boot_cmd.len() as u64
        );
        assert_eq!(
            memblock::memblock_is_region_memory(&self.memory, data.root, base, size)?,
            1
        );
        assert_eq!(
            read_u64(&self.memory, data.root + memblock::MEMBLOCK_FIELD_1 as u64)?,
            base + size
        );
        assert_eq!(
            read_u64(
                &self.memory,
                data.reserved + memblock::MEMBLOCK_TYPE_FIELD_0 as u64
            )?,
            3
        );
        let reserved = read_u64(
            &self.memory,
            data.reserved + memblock::MEMBLOCK_TYPE_FIELD_3 as u64,
        )?;
        assert_eq!(
            read_u64(
                &self.memory,
                reserved + memblock::MEMBLOCK_REGION_FIELD_0 as u64
            )?,
            base
        );
        assert_eq!(
            read_u64(
                &self.memory,
                reserved + memblock::MEMBLOCK_REGION_FIELD_1 as u64
            )?,
            KERNEL_PREFIX_SIZE
        );
        assert_eq!(
            read_u32(
                &self.memory,
                reserved + memblock::MEMBLOCK_REGION_FIELD_2 as u64
            )?,
            RESERVED_FLAGS
        );
        for (index, (address, bytes)) in [(mutable, arch_cmd), (saved, boot_cmd)]
            .into_iter()
            .enumerate()
        {
            let region = reserved + ((index + 1) * memblock::MEMBLOCK_REGION_SIZE) as u64;
            assert_eq!(
                read_u64(
                    &self.memory,
                    region + memblock::MEMBLOCK_REGION_FIELD_0 as u64
                )?,
                address
            );
            assert_eq!(
                read_u64(
                    &self.memory,
                    region + memblock::MEMBLOCK_REGION_FIELD_1 as u64
                )?,
                (bytes.len() + 1) as u64
            );
            assert_eq!(
                read_u32(
                    &self.memory,
                    region + memblock::MEMBLOCK_REGION_FIELD_2 as u64
                )?,
                RESERVED_FLAGS
            );
        }
        Ok(())
    }
}

#[test]
fn boot_stack_keeps_its_cursor_when_allocation_fails() -> anyhow::Result<()> {
    let mut stack = BootStack { next: 8, end: 16 };
    assert_eq!(stack.allocate_pointer()?, 8);
    assert!(stack.allocate_pointer().is_err());
    assert_eq!(stack.next, 16);
    stack.end = 24;
    assert_eq!(stack.allocate_pointer()?, 16);
    stack.next = u64::MAX - 7;
    stack.end = u64::MAX;
    assert!(stack.allocate_pointer().is_err());
    assert_eq!(stack.next, u64::MAX - 7);
    Ok(())
}

#[test]
fn generated_kernel_saves_two_independent_command_lines() -> anyhow::Result<()> {
    let expected_banner = linked_banner()?
        .strip_suffix(&[0])
        .context("Missing banner terminator")?;
    assert_eq!(
        translated::LINUX_BANNER.strip_suffix(&[0]),
        Some(expected_banner)
    );

    let first_boot = b"console=ttyAMA0";
    let first_arch = b"console=ttyAMA0 ro\0";
    let second_boot = b"console=ttyAMA1";
    let second_arch = b"console=ttyAMA1 rw quiet\0";
    let mut first = BootProbe::new(0, first_boot, first_arch, 0)?;
    let mut second = BootProbe::new(16 * 1024, second_boot, second_arch, 0)?;
    assert_ne!(first.init_stack, second.init_stack);
    let second_before = second.memory.clone();
    first.run()?;
    first.check(
        expected_banner,
        first_boot,
        &first_arch[..first_arch.len() - 1],
    )?;
    assert_eq!(second.memory, second_before);
    assert!(second.platform.events.is_empty());

    let first_after = first.memory.clone();
    second.run()?;
    second.check(
        expected_banner,
        second_boot,
        &second_arch[..second_arch.len() - 1],
    )?;
    assert_ne!(
        first.global("saved_command_line")?,
        second.global("saved_command_line")?
    );
    assert_eq!(first.memory, first_after);

    print!("{}", std::str::from_utf8(expected_banner)?);
    println!(
        "Two independent guests saved both command lines through converted setup_command_line."
    );
    Ok(())
}

#[test]
fn converted_bootconfig_reader_trims_only_valid_trailers() -> anyhow::Result<()> {
    let archive = b"sample initrd payload";
    let config = b"kernel.panic=1\n";
    let checksum: u32 = config.iter().map(|&byte| u32::from(byte)).sum();
    for valid in [true, false] {
        let mut bytes = archive.to_vec();
        bytes.extend_from_slice(config);
        bytes.extend_from_slice(&(config.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(checksum + u32::from(!valid)).to_le_bytes());
        bytes.extend_from_slice(b"#BOOTCONFIG\n\0\0");
        let mut guest = BootProbe::new(0, b"quiet", b"quiet\0", 0)?;
        let initrd = guest.attach_initrd(bytes.as_slice(), bytes.len() as u64, 0)?;
        guest.run()?;
        assert_eq!(guest.global("initrd_start")?, initrd.start);
        if valid {
            assert_eq!(
                guest.global("initrd_end")?,
                initrd.start + archive.len() as u64
            );
            assert_eq!(guest.global("initrd_mem_end")?, initrd.end);
        } else {
            assert_eq!(guest.global("initrd_end")?, initrd.end);
            assert_eq!(guest.global("initrd_mem_end")?, 0);
            assert!(
                guest
                    .platform
                    .log
                    .ends_with(b"bootconfig checksum failed\n")
            );
        }
    }
    Ok(())
}

#[test]
fn gzip_initrd_survives_bootconfig_inspection() -> anyhow::Result<()> {
    use std::io::Write as _;

    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(crate::artifacts::bytes!("guest-init"))?;
    let archive = gzip.finish()?;
    let (guest, range) = boot_initrd(archive.as_slice(), archive.len() as u64)?;
    assert_eq!(&guest.memory[range], archive);
    Ok(())
}

#[cfg(test)]
fn boot_initrd(source: impl Read, length: u64) -> anyhow::Result<(BootProbe, Range<usize>)> {
    ensure!(length >= 2, "Empty or truncated initrd");
    let mut guest = BootProbe::new(0, b"console=ttyAMA0", b"console=ttyAMA0\0", 0)?;
    let initrd = guest.attach_initrd(source, length, 0)?;
    guest.run()?;
    let retained = usize::try_from(initrd.start)?..usize::try_from(initrd.end)?;
    ensure!(
        guest.memory[retained.clone()].starts_with(&[0x1f, 0x8b]),
        "Expected a gzip initrd"
    );
    ensure!(
        guest.global("initrd_start")? == initrd.start
            && guest.global("initrd_end")? == initrd.end
            && guest.global("initrd_mem_end")? == 0,
        "Linux changed the expected gzip initrd bounds"
    );
    let reserved = guest.platform.memblock.reserved;
    let regions = read_u64(
        &guest.memory,
        reserved + memblock::MEMBLOCK_TYPE_FIELD_3 as u64,
    )?;
    let count = read_u64(
        &guest.memory,
        reserved + memblock::MEMBLOCK_TYPE_FIELD_0 as u64,
    )?;
    let mut initrd_reserved = false;
    for index in 0..count {
        let region = regions + index * memblock::MEMBLOCK_REGION_SIZE as u64;
        let base = read_u64(
            &guest.memory,
            region + memblock::MEMBLOCK_REGION_FIELD_0 as u64,
        )?;
        let size = read_u64(
            &guest.memory,
            region + memblock::MEMBLOCK_REGION_FIELD_1 as u64,
        )?;
        initrd_reserved |= base <= initrd.start && base + size >= initrd.end;
    }
    ensure!(initrd_reserved, "Linux did not reserve the full initrd");
    Ok((guest, retained))
}

pub(crate) struct BootMemory {
    pub log: Vec<u8>,
    pub memory: Vec<u8>,
    pub workspace: Range<usize>,
    pub init_task: u64,
}

pub(crate) fn boot_with_workspace(work_bytes: usize) -> KernelResult<BootMemory> {
    let size = (work_bytes as u64)
        .checked_next_multiple_of(PAGE_SIZE)
        .or_invariant("Boot workspace size overflow")?;
    let required = KERNEL_PREFIX_SIZE
        .checked_add(size)
        .and_then(|size| size.checked_add(PAGE_SIZE * 32))
        .or_invariant("Boot memory size overflow")?;
    let mut guest = BootProbe::new(0, b"console=ttyAMA0", b"console=ttyAMA0\0", required)?;
    guest.run()?;
    let ram_end = guest.platform.physical_base + guest.platform.physical_size;
    let start = guest
        .platform
        .memblock
        .allocate(
            &mut guest.memory,
            AllocationRequest {
                size,
                align: PAGE_SIZE,
                start: guest.platform.physical_base + KERNEL_PREFIX_SIZE,
                end: ram_end,
            },
        )
        .map_err(abort_boot)?;
    let end = start
        .checked_add(size)
        .or_invariant("Boot workspace end address overflow")?;
    ensure!(
        start != 0 && end <= ram_end,
        "Linux memblock did not allocate the guest workspace"
    );
    ensure!(
        end <= guest.memory.len() as u64,
        "Boot workspace outside the memory backing"
    );
    let init_task = guest.symbols.address("init_task")?;
    Ok(BootMemory {
        log: guest.platform.log,
        memory: guest.memory,
        workspace: start as usize..end as usize,
        init_task,
    })
}
