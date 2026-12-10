#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use anyhow::{Context as _, bail, ensure};

mod boot_translate;
mod elf_translate;
mod initramfs_translate;
mod ir;
mod layout;
mod syscall_translate;

use ir::{
    Address, Call, Comparison, Expression, Function, FunctionMode, Instruction, Operand,
    QuadBinary, Terminator, Width,
};
use layout::{Layout, MEMBLOCK_STRUCTURES, TASK_STRUCTURES};

struct FunctionSpec {
    name: &'static str,
    returns: &'static str,
    params: &'static [&'static str],
    takes_memblock: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Emission {
    Plain,
    Boot,
    Initramfs,
    Elf,
    Syscall,
}

impl Emission {
    fn arm64(self) -> bool {
        matches!(self, Self::Elf | Self::Syscall)
    }

    fn arm64_task(self) -> &'static str {
        if self == Self::Syscall {
            "loader.task"
        } else {
            "loader"
        }
    }
}

const STRING: &[FunctionSpec] = &[
    FunctionSpec {
        name: "strnchr",
        returns: "ptr",
        params: &["ptr", "i64", "i32"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "memscan",
        returns: "ptr",
        params: &["ptr", "i32", "i64"],
        takes_memblock: false,
    },
];

const MEMBLOCK: &[FunctionSpec] = &[
    FunctionSpec {
        name: "memblock_search",
        returns: "i32",
        params: &["ptr", "i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "memblock_is_memory",
        returns: "i1",
        params: &["i64"],
        takes_memblock: true,
    },
    FunctionSpec {
        name: "memblock_is_map_memory",
        returns: "i1",
        params: &["i64"],
        takes_memblock: true,
    },
    FunctionSpec {
        name: "memblock_is_region_memory",
        returns: "i1",
        params: &["i64", "i64"],
        takes_memblock: true,
    },
    FunctionSpec {
        name: "memblock_set_current_limit",
        returns: "void",
        params: &["i64"],
        takes_memblock: true,
    },
    FunctionSpec {
        name: "memblock_add_range",
        returns: "i32",
        params: &["ptr", "i64", "i64", "i32"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "memblock_insert_region",
        returns: "void",
        params: &["ptr", "i32", "i64", "i64", "i32"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "memblock_merge_regions",
        returns: "void",
        params: &["ptr", "i64", "i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__next_mem_range",
        returns: "void",
        params: &["ptr", "i32", "i32", "ptr", "ptr", "ptr", "ptr", "ptr"],
        takes_memblock: true,
    },
    FunctionSpec {
        name: "__next_mem_range_rev",
        returns: "void",
        params: &["ptr", "i32", "i32", "ptr", "ptr", "ptr", "ptr", "ptr"],
        takes_memblock: true,
    },
    FunctionSpec {
        name: "should_skip_region",
        returns: "i1",
        params: &["ptr", "ptr", "i32"],
        takes_memblock: true,
    },
    FunctionSpec {
        name: "memblock_find_in_range_node",
        returns: "i64",
        params: &["i64", "i64", "i64", "i64", "i32", "i32"],
        takes_memblock: true,
    },
];

const TASK: &[FunctionSpec] = &[FunctionSpec {
    name: "set_task_stack_end_magic",
    returns: "void",
    params: &["ptr"],
    takes_memblock: false,
}];
const BOOT_STRINGS: &[FunctionSpec] = &[FunctionSpec {
    name: "strcpy",
    returns: "ptr",
    params: &["ptr", "ptr"],
    takes_memblock: false,
}];

fn emit_address(address: &Address) -> String {
    match address {
        Address::Direct(pointer) => pointer.to_string(),
        Address::Indexed {
            base,
            index,
            stride,
            offset,
        } => {
            let mut pointer = base.to_string();
            if *index != Operand::Bits(0) {
                let index = if *stride == 1 {
                    index.to_string()
                } else {
                    format!("{index}.wrapping_mul({stride})")
                };
                pointer = format!("{pointer}.wrapping_add({index})");
            }
            if *offset != 0 {
                pointer = format!("{pointer}.wrapping_add({offset})");
            }
            pointer
        }
    }
}

fn emit_expression(expression: &Expression) -> String {
    match expression {
        Expression::Truncate(value, width @ (Width::Bit | Width::ThreeBits)) => {
            format!("{value} & {}", (1u8 << width.bits()) - 1)
        }
        Expression::Truncate(value, width) => format!("u64::from({value} as u{})", width.bits()),
        Expression::SignExtend32(value) => format!("({value} as i32 as i64) as u64"),
        Expression::SignExtendBit(value) => format!("0u64.wrapping_sub({value})"),
        Expression::ZeroExtend32(value) => format!("u64::from({value} as u32)"),
        Expression::Value(value) => value.to_string(),
        Expression::WordMin(left, right) => {
            format!("u64::from(({left} as u32).min({right} as u32))")
        }
        Expression::Compare(comparison, width, left, right) => {
            let (operator, signedness) = match comparison {
                Comparison::Equal => ("==", 'u'),
                Comparison::Different => ("!=", 'u'),
                Comparison::SignedGreater => (">", 'i'),
                Comparison::SignedLess => ("<", 'i'),
                Comparison::UnsignedGreater => (">", 'u'),
                Comparison::UnsignedGreaterOrEqual => (">=", 'u'),
                Comparison::UnsignedLess => ("<", 'u'),
                Comparison::UnsignedLessOrEqual => ("<=", 'u'),
            };
            let ty = format!("{signedness}{}", width.bits().max(8));
            format!("u64::from(({left} as {ty}) {operator} ({right} as {ty}))")
        }
        Expression::AddressCompare(comparison, left, right) => {
            let operator = match comparison {
                Comparison::Equal => "==",
                Comparison::Different => "!=",
                Comparison::UnsignedGreater => ">",
                Comparison::UnsignedLess => "<",
                _ => unreachable!("unsupported pointer comparison"),
            };
            format!(
                "u64::from({} {operator} {})",
                emit_address(left),
                emit_address(right)
            )
        }
        Expression::Add(Width::Quad, left, right) => format!("{left}.wrapping_add({right})"),
        Expression::Add(width, left, right) => {
            let bits = width.bits();
            format!("u64::from(({left} as u{bits}).wrapping_add({right} as u{bits}))")
        }
        Expression::SaturatingAdd(left, right) => format!("{left}.saturating_add({right})"),
        Expression::SaturatingSub(left, right) => format!("{left}.saturating_sub({right})"),
        Expression::BoundsMask(index, bound) => {
            format!("0u64.wrapping_sub(u64::from({index} < {bound}))")
        }
        Expression::SignedHalf32(value) => format!("u64::from((({value} as i32) / 2) as u32)"),
        Expression::SignedDiv64(value, divisor) => {
            format!("(({value} as i64) / {divisor}) as u64")
        }
        Expression::And32(left, right) => format!("u64::from(({left} as u32) & ({right} as u32))"),
        Expression::Select(condition, yes, no) => {
            format!("if {condition} != 0 {{ {yes} }} else {{ {no} }}")
        }
        Expression::SelectAddress(condition, yes, no) => format!(
            "if {condition} != 0 {{ {} }} else {{ {} }}",
            emit_address(yes),
            emit_address(no),
        ),
        Expression::SignedWordMax(left, right) => {
            format!("u64::from(({left} as i32).max({right} as i32) as u32)")
        }
        Expression::Load(width, address) => {
            let read = match width {
                Width::Bit | Width::ThreeBits => {
                    return format!(
                        "read_byte(memory, {})? & {}",
                        emit_address(address),
                        (1u8 << width.bits()) - 1
                    );
                }
                Width::Byte => "read_byte",
                Width::Half => "read_u16",
                Width::Word => "read_u32",
                Width::Quad => "read_u64",
            };
            format!("{read}(memory, {})?", emit_address(address))
        }
        Expression::Pointer(address) => emit_address(address),
        Expression::Search(pointer, address) => format!(
            "memblock_search(memory, {}, {address})?",
            emit_address(pointer)
        ),
        Expression::SkipRegion(range_type, region, flags) => format!(
            "should_skip_region(memory, memblock_address, {}, {}, {})?",
            emit_address(range_type),
            emit_address(region),
            emit_address(flags),
        ),
        Expression::QuadBinary(operation, left, right) => match operation {
            QuadBinary::Subtract => format!("{left}.wrapping_sub({right})"),
            QuadBinary::Multiply => format!("{left}.wrapping_mul({right})"),
            QuadBinary::Xor => format!("{left} ^ {right}"),
            QuadBinary::ShiftLeft => format!("{left}.wrapping_shl({right} as u32)"),
            QuadBinary::LogicalShiftRight => format!("{left}.wrapping_shr({right} as u32)"),
            QuadBinary::ArithmeticShiftRight => {
                format!("({left} as i64).wrapping_shr({right} as u32) as u64")
            }
            QuadBinary::BitAnd => format!("{left} & {right}"),
            QuadBinary::BitOr => format!("{left} | {right}"),
            QuadBinary::Min => format!("{left}.min({right})"),
            QuadBinary::Max => format!("{left}.max({right})"),
        },
        Expression::MemblockResizeBeforeEnabled => {
            "Err::<u64, _>(EarlyKernelFault::MemblockResizeBeforeEnabled)?".to_owned()
        }
        Expression::ByteSwapWord(value) => format!("u64::from(({value} as u32).swap_bytes())"),
        Expression::ReverseThreeBits(value) => {
            format!("u64::from(({value} as u8).reverse_bits() >> 5)")
        }
        Expression::NarrowBinary(width, operation, left, right) => {
            let ty = format!("u{}", width.bits());
            let left = format!("({left} as {ty})");
            let value = match operation {
                QuadBinary::BitAnd => format!("{left} & ({right} as {ty})"),
                QuadBinary::BitOr => format!("{left} | ({right} as {ty})"),
                QuadBinary::Xor => format!("{left} ^ ({right} as {ty})"),
                QuadBinary::ShiftLeft => format!("{left}.wrapping_shl({right} as u32)"),
                QuadBinary::LogicalShiftRight => format!("{left}.wrapping_shr({right} as u32)"),
                QuadBinary::Subtract => format!("{left}.wrapping_sub({right} as {ty})"),
                _ => unreachable!("unsupported narrow binary instruction"),
            };
            format!("u64::from({value})")
        }
    }
}

fn emit_store(width: Width, address: &Address, value: &Operand) -> String {
    let address = emit_address(address);
    match width {
        Width::Bit | Width::ThreeBits => {
            format!(
                "write_byte(memory, {address}, ({value} & {}) as u8)?;",
                (1u8 << width.bits()) - 1
            )
        }
        Width::Byte => format!("write_byte(memory, {address}, {value} as u8)?;"),
        Width::Half => format!("write_u16(memory, {address}, {value} as u16)?;"),
        Width::Word => format!("write_u32(memory, {address}, {value} as u32)?;"),
        Width::Quad => format!("write_u64(memory, {address}, {value})?;"),
    }
}

fn emit_call(output: &mut impl Write, call: &Call) -> std::io::Result<()> {
    let (callee, takes_globals, count) = match (
        call.target.as_str(),
        call.arguments.as_slice(),
        &call.result,
    ) {
        (
            "llvm.lifetime.start.p0" | "llvm.lifetime.end.p0",
            [
                Address::Direct(Operand::Bits(8)),
                Address::Direct(Operand::Local(_)),
            ],
            None,
        ) => return Ok(()),
        ("llvm.memmove.p0.p0.i64", [_, _, _, Address::Direct(Operand::Bits(0))], None) => {
            ("move_bytes", false, 3)
        }
        ("memblock_insert_region", [_, _, _, _, _], None) => ("memblock_insert_region", false, 5),
        ("memblock_merge_regions", [_, _, _], None) => ("memblock_merge_regions", false, 3),
        (
            target @ ("__next_mem_range" | "__next_mem_range_rev"),
            [_, _, _, _, _, _, _, _],
            None,
        ) => (target, true, 8),
        _ => {
            return Err(std::io::Error::other(format!(
                "Unsupported call: {}",
                call.target.as_str()
            )));
        }
    };
    write!(output, "                {callee}(memory")?;
    if takes_globals {
        write!(output, ", memblock_address")?;
    }
    for argument in &call.arguments[..count] {
        write!(output, ", {}", emit_address(argument))?;
    }
    writeln!(output, ")?;")
}

fn emit_function(
    output: &mut impl Write,
    spec: &FunctionSpec,
    function: &Function,
    emission: Emission,
) -> anyhow::Result<()> {
    let local_allocations = function.blocks[0]
        .instructions
        .iter()
        .filter_map(|instruction| match instruction {
            Instruction::AllocateWord(name) => Some((name, 8, 8)),
            Instruction::AllocateArray(name, bytes, alignment) => Some((name, *bytes, *alignment)),
            _ => None,
        })
        .collect::<Vec<_>>();
    if function.blocks[1..]
        .iter()
        .flat_map(|block| &block.instructions)
        .any(|instruction| {
            matches!(
                instruction,
                Instruction::AllocateWord(_) | Instruction::AllocateArray(..)
            )
        })
    {
        bail!("Guest stack allocations must be in the entry block");
    }
    let mut frame_bytes = 0usize;
    let mut slots = Vec::new();
    for (name, bytes, alignment) in local_allocations {
        let offset = frame_bytes
            .checked_next_multiple_of(alignment)
            .context("Frame alignment overflow")?;
        frame_bytes = offset.checked_add(bytes).context("Frame size overflow")?;
        slots.push((name, offset));
    }
    let tracks_predecessor = function.blocks.iter().any(|block| !block.phis.is_empty());
    let writes = function
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .any(|instruction| {
            matches!(
                instruction,
                Instruction::Store(..)
                    | Instruction::Call(_)
                    | Instruction::Atomic(..)
                    | Instruction::AtomicFetch(..)
            )
        });
    let can_trap = function.blocks.iter().any(|block| {
        matches!(block.end, Terminator::KernelBug)
            || block.instructions.iter().any(|instruction| {
                matches!(
                    instruction,
                    Instruction::Call(_)
                        | Instruction::Assign(_, Expression::MemblockResizeBeforeEnabled)
                )
            })
    });
    let memory_type = if writes { "&mut [u8]" } else { "&[u8]" };
    let result_type = if spec.returns == "void" { "()" } else { "u64" };
    let error_type = if can_trap {
        "EarlyKernelFault"
    } else {
        "MemoryFault"
    };
    if frame_bytes != 0 {
        writeln!(
            output,
            "pub const {}_FRAME_BYTES: usize = {frame_bytes};",
            spec.name.to_ascii_uppercase()
        )?;
    }
    writeln!(
        output,
        "#[allow(unused_assignments, unused_variables, non_camel_case_types, non_snake_case)]"
    )?;
    write!(output, "pub fn {}(memory: {memory_type}", spec.name)?;
    if spec.takes_memblock {
        write!(output, ", memblock_address: u64")?;
    }
    match emission {
        Emission::Plain => {}
        Emission::Boot => write!(
            output,
            ", symbols: &Symbols, platform: &mut impl EarlyPlatform"
        )?,
        Emission::Initramfs => write!(output, ", symbols: &Symbols, rootfs: &mut Rootfs")?,
        Emission::Elf => write!(output, ", symbols: &Symbols, loader: &mut ElfLoader<'_>")?,
        Emission::Syscall => write!(
            output,
            ", symbols: &Symbols, loader: &mut SyscallContext<'_, '_>"
        )?,
    }
    let linked_frame = matches!(emission, Emission::Initramfs) || emission.arm64();
    if frame_bytes != 0 && !linked_frame {
        write!(output, ", frame_address: u64")?;
    }
    for name in &function.parameters {
        write!(output, ", {name}: u64")?;
    }
    if emission != Emission::Plain {
        writeln!(output, ") -> anyhow::Result<{result_type}> {{")?;
    } else {
        writeln!(output, ") -> Result<{result_type}, {error_type}> {{")?;
    }
    if frame_bytes != 0 {
        if linked_frame {
            writeln!(
                output,
                "    let frame_address = symbols.address(\"{}.frame\")?;",
                spec.name
            )?;
        }
        writeln!(
            output,
            "    check_guest_frame(memory, frame_address, {frame_bytes})?;"
        )?;
        for (name, offset) in slots {
            writeln!(output, "    let {name} = frame_address + {offset};")?;
        }
    }
    writeln!(output, "    #[derive(Clone, Copy)]\n    enum Block {{")?;
    for block in &function.blocks {
        writeln!(output, "        {},", block.name)?;
    }
    let binding = if function.blocks.len() == 1 {
        "block"
    } else {
        "mut block"
    };
    writeln!(
        output,
        "    }}\n    let {binding} = Block::{};",
        function.blocks[0].name
    )?;
    if tracks_predecessor {
        writeln!(output, "    let mut previous = block;")?;
    }
    for block in &function.blocks {
        for phi in &block.phis {
            writeln!(output, "    let mut {}: u64 = 0;", phi.target)?;
        }
        for instruction in &block.instructions {
            let target = match instruction {
                Instruction::Assign(target, _)
                | Instruction::ReadRegister(target, _)
                | Instruction::AtomicFetch(target, ..)
                | Instruction::UntagAddress(target, ..) => Some(target),
                Instruction::Call(call) => call.result.as_ref(),
                _ => None,
            };
            if let Some(target) = target {
                writeln!(output, "    let mut {target}: u64 = 0;")?;
            }
        }
    }
    writeln!(output, "    loop {{\n        match block {{")?;
    for block in &function.blocks {
        writeln!(output, "            Block::{} => {{", block.name)?;
        // Compute all phi values before writing any of the destinations.
        for phi in &block.phis {
            writeln!(
                output,
                "                let next_{} = match previous {{",
                phi.target
            )?;
            for (source, value) in &phi.inputs {
                writeln!(output, "                    Block::{source} => {value},")?;
            }
            writeln!(
                output,
                "                    _ => unreachable!(\"unexpected predecessor\"),\n                }};"
            )?;
        }
        for phi in &block.phis {
            writeln!(
                output,
                "                {} = next_{};",
                phi.target, phi.target
            )?;
        }
        for instruction in &block.instructions {
            match instruction {
                Instruction::Assign(target, expression) => {
                    writeln!(
                        output,
                        "                {target} = {};",
                        emit_expression(expression)
                    )?;
                }
                Instruction::Store(width, address, value) => {
                    writeln!(
                        output,
                        "                {}",
                        emit_store(*width, address, value)
                    )?;
                }
                Instruction::Call(call) => match emission {
                    Emission::Plain => emit_call(output, call)?,
                    Emission::Boot => boot_translate::emit_call(output, call, false)?,
                    Emission::Initramfs => initramfs_translate::emit_call(output, call)?,
                    Emission::Elf => elf_translate::emit_call(output, spec.name, call)?,
                    Emission::Syscall => syscall_translate::emit_call(output, spec.name, call)?,
                },
                Instruction::AllocateWord(_) | Instruction::AllocateArray(..) => {}
                instruction if emission.arm64() => {
                    elf_translate::emit_arch_instruction(
                        output,
                        instruction,
                        emission.arm64_task(),
                    )?;
                }
                _ => bail!("Unsupported instruction for this emitter"),
            }
        }
        if tracks_predecessor
            && !matches!(
                block.end,
                Terminator::Return(_) | Terminator::Unreachable | Terminator::KernelBug
            )
        {
            writeln!(output, "                previous = block;")?;
        }
        match &block.end {
            Terminator::Return(Some(value)) => {
                writeln!(output, "                return Ok({value});")?
            }
            Terminator::Return(None) => writeln!(output, "                return Ok(());")?,
            Terminator::Unreachable => {
                ensure!(
                    emission == Emission::Syscall,
                    "Unexpected unreachable instruction"
                );
                writeln!(
                    output,
                    "                anyhow::bail!(\"Linux reached an unreachable instruction in {}\");",
                    spec.name
                )?;
            }
            Terminator::KernelBug => {
                let conversion = if emission == Emission::Plain {
                    ""
                } else {
                    ".into()"
                };
                writeln!(
                    output,
                    "                return Err(EarlyKernelFault::Bug{conversion});"
                )?;
            }
            Terminator::Jump(target) => {
                writeln!(output, "                block = Block::{target};")?
            }
            Terminator::Branch { condition, yes, no } => writeln!(
                output,
                "                block = if {condition} != 0 {{ Block::{yes} }} else {{ Block::{no} }};"
            )?,
            Terminator::Arm64Alternative {
                capability,
                patched,
                original,
            } => {
                let enabled = elf_translate::capability(*capability);
                let task = emission.arm64_task();
                writeln!(
                    output,
                    "                block = if {task}.{enabled} {{ Block::{patched} }} else {{ Block::{original} }};"
                )?;
            }
            Terminator::StaticBranch {
                key,
                enabled,
                disabled,
            } => {
                ensure!(
                    emission == Emission::Syscall,
                    "Static branch requires a kernel syscall context"
                );
                writeln!(
                    output,
                    "                block = if loader.static_key({key:?})? {{ Block::{enabled} }} else {{ Block::{disabled} }};"
                )?;
            }
            Terminator::StoreToUser {
                width,
                address,
                data,
                success,
                fault,
            } => {
                let bytes = format!("&({data} as u{}).to_le_bytes()", width.bits());
                let remaining = if emission == Emission::Syscall {
                    format!("loader.store_user({address}, {bytes})?")
                } else {
                    format!("loader.user.write({address}, {bytes})")
                };
                writeln!(
                    output,
                    "                block = if {remaining} == 0 {{ Block::{success} }} else {{ Block::{fault} }};"
                )?;
            }
            Terminator::Switch {
                value,
                width,
                default,
                arms,
            } => {
                let bits = width.bits().max(8);
                writeln!(
                    output,
                    "                block = match {value} as u{bits} {{"
                )?;
                for (value, target) in arms {
                    let Operand::Bits(value) = value else {
                        bail!("Switch requires integer cases")
                    };
                    let masked = value & (u64::MAX >> (64 - bits));
                    writeln!(output, "                    {masked} => Block::{target},")?;
                }
                writeln!(
                    output,
                    "                    _ => Block::{default},\n                }};"
                )?;
            }
        }
        writeln!(output, "            }}")?;
    }
    Ok(writeln!(output, "        }}\n    }}\n}}")?)
}

fn translate_module(
    mut reader: impl BufRead,
    output: &mut impl Write,
    specs: &[FunctionSpec],
    layout: Option<&Layout>,
    emission: Emission,
) -> anyhow::Result<()> {
    let mut seen = BTreeSet::new();
    let mut line = String::new();
    while reader.read_line(&mut line)? != 0 {
        if let Some(((prefix, name), tail)) = line
            .strip_prefix("define ")
            .and_then(|header| header.split_once('('))
            .and_then(|(symbol, tail)| Some((symbol.rsplit_once(" @")?, tail)))
        {
            if let Some(spec) = specs.iter().find(|spec| spec.name == name) {
                ensure!(seen.insert(spec.name), "Duplicate definition of {name}");
                ensure!(
                    prefix.split_ascii_whitespace().last() == Some(spec.returns),
                    "Unexpected return type for {name}"
                );
                let (params, _) = tail.split_once(')').context("Unclosed parameter list")?;
                let mode = if emission.arm64() {
                    FunctionMode::Arm64Elf
                } else {
                    FunctionMode::Whole
                };
                let function =
                    Function::parse(&mut reader, params, spec.returns, spec.params, layout, mode)
                        .with_context(|| format!("Reading LLVM function {name}"))?;
                emit_function(output, spec, &function, emission)
                    .with_context(|| format!("Emitting Rust for Linux function {name}"))?;
            }
        }
        line.clear();
    }
    for spec in specs {
        ensure!(
            seen.contains(spec.name),
            "Missing LLVM function {}",
            spec.name
        );
    }
    Ok(())
}

fn open_ir(path: &Path) -> anyhow::Result<BufReader<File>> {
    Ok(BufReader::new(
        File::open(path).with_context(|| format!("Reading {}", path.display()))?,
    ))
}

pub(crate) fn generate(
    mode: &str,
    path: &Path,
    inputs: &[&Path],
    mut output: impl Write,
) -> anyhow::Result<()> {
    let (specs, layout, imports) = match (mode, inputs) {
        (mode @ ("layout-ir" | "task-layout-ir"), []) => {
            let names = if mode == "layout-ir" {
                MEMBLOCK_STRUCTURES
            } else {
                TASK_STRUCTURES
            };
            let (_, source) = Layout::from_ir(open_ir(path)?, names)?;
            output.write_all(source.as_bytes())?;
            return Ok(output.flush()?);
        }
        ("string", []) => (STRING, None, "read_byte"),
        ("memblock", [constants]) => {
            let (mut layout, _) = Layout::from_ir(open_ir(path)?, MEMBLOCK_STRUCTURES)?;
            layout.read_constants(&std::fs::read(constants)?)?;
            (
                MEMBLOCK,
                Some(layout),
                "{EarlyKernelFault, check_guest_frame, move_bytes, read_byte, read_u32, read_u64, write_u32, write_u64}",
            )
        }
        ("boot", [version, fork, strings, constants]) => {
            let fork = Path::new(fork);
            let (mut layout, _) = Layout::from_ir(open_ir(fork)?, TASK_STRUCTURES)?;
            layout.read_constants(&std::fs::read(constants)?)?;
            boot_translate::translate(
                path,
                Path::new(version),
                fork,
                Path::new(strings),
                &layout,
                &mut output,
            )?;
            return Ok(output.flush()?);
        }
        ("initramfs-layout-ir", []) => {
            let (_, source) = Layout::from_ir(open_ir(path)?, initramfs_translate::STRUCTURES)?;
            output.write_all(source.as_bytes())?;
            return Ok(output.flush()?);
        }
        ("initramfs", [constants]) => {
            let (mut layout, _) = Layout::from_ir(open_ir(path)?, initramfs_translate::STRUCTURES)?;
            layout.read_constants(&std::fs::read(constants)?)?;
            initramfs_translate::translate(path, &layout, &mut output)?;
            return Ok(output.flush()?);
        }
        ("elf-layout-ir", []) => {
            let (_, source) = Layout::from_ir(open_ir(path)?, elf_translate::STRUCTURES)?;
            output.write_all(source.as_bytes())?;
            return Ok(output.flush()?);
        }
        ("elf", [constants]) => {
            let (mut layout, _) = Layout::from_ir(open_ir(path)?, elf_translate::STRUCTURES)?;
            layout.read_constants(&std::fs::read(constants)?)?;
            elf_translate::translate(path, &layout, &mut output)?;
            return Ok(output.flush()?);
        }
        ("exec-layout-ir", []) => {
            let (_, source) = Layout::from_ir(open_ir(path)?, elf_translate::EXEC_STRUCTURES)?;
            output.write_all(source.as_bytes())?;
            return Ok(output.flush()?);
        }
        ("exec", [constants, script]) => {
            let (mut layout, _) = Layout::from_ir(open_ir(path)?, elf_translate::EXEC_STRUCTURES)?;
            layout.read_constants(&std::fs::read(constants)?)?;
            elf_translate::translate_exec(path, Path::new(script), &layout, &mut output)?;
            return Ok(output.flush()?);
        }
        ("init-process", []) => {
            elf_translate::translate_init(path, &mut output)?;
            return Ok(output.flush()?);
        }
        (kind, []) if syscall_translate::layout_types(kind).is_some() => {
            let names =
                syscall_translate::layout_types(kind).context("Missing syscall layout unit")?;
            let (_, source) = Layout::from_ir(open_ir(path)?, names)?;
            output.write_all(source.as_bytes())?;
            return Ok(output.flush()?);
        }
        ("svc", [layouts]) => {
            syscall_translate::translate(path, Path::new(layouts), &mut output)?;
            return Ok(output.flush()?);
        }
        _ => bail!("Unknown translation unit or invalid inputs: {mode}"),
    };
    writeln!(
        output,
        "// Generated by kakuji-kernel-build from upstream Linux LLVM IR."
    )?;
    writeln!(output, "use crate::guest::memory::{imports};")?;
    writeln!(output, "pub use crate::guest::memory::MemoryFault;\n")?;
    if let Some(layout) = &layout {
        layout.emit_constants(&mut output)?;
    }
    translate_module(
        open_ir(path)?,
        &mut output,
        specs,
        layout.as_ref(),
        Emission::Plain,
    )?;
    Ok(output.flush()?)
}
