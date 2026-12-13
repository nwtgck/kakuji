use crate::error::{BuildError, BuildResult, bail, ensure};
use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::Context as _;

use super::ir::{Address, Call, Function, FunctionMode, Instruction, Operand, Terminator};
use super::layout::Layout;
use super::{
    BOOT_STRINGS, Emission, FunctionSpec, TASK, emit_address, emit_expression, emit_function,
    emit_store, open_ir, translate_module,
};

const BOOT_FUNCTIONS: &[FunctionSpec] = &[
    FunctionSpec {
        name: "get_boot_config_from_initrd",
        returns: "void",
        params: &[],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "setup_command_line",
        returns: "void",
        params: &["ptr"],
        takes_memblock: false,
    },
];

fn read_declaration(path: &Path, name: &str) -> BuildResult<String> {
    let prefix = format!("@{name} = ");
    for line in open_ir(path)?.lines() {
        let line = line?;
        if let Some(declaration) = line.strip_prefix(&prefix) {
            return Ok(declaration.into());
        }
    }
    bail!("Missing LLVM declaration for {name}")
}

fn read_c_bytes(path: &Path, name: &str) -> BuildResult<Vec<u8>> {
    let declaration = read_declaration(path, name)?;
    decode_c_bytes(&declaration, name)
}

pub(super) fn decode_c_bytes(declaration: &str, name: &str) -> BuildResult<Vec<u8>> {
    let bytes = decode_byte_array(declaration, name)?;
    ensure!(
        bytes.last() == Some(&0),
        "C string initializer {name} has no terminator"
    );
    Ok(bytes)
}

pub(super) fn decode_byte_array(declaration: &str, name: &str) -> BuildResult<Vec<u8>> {
    let (kind, encoded) = declaration
        .split_once(" x i8] c\"")
        .context("Expected an LLVM byte array")
        .map_err(BuildError::Anyhow)?;
    let (_, length) = kind
        .rsplit_once('[')
        .context("Missing byte array length")
        .map_err(BuildError::Anyhow)?;
    let (encoded, _) = encoded
        .split_once('"')
        .context("Unclosed byte array")
        .map_err(BuildError::Anyhow)?;
    let length = length.parse::<usize>()?;
    let mut bytes = Vec::new();
    let mut encoded = encoded.as_bytes().iter().copied();
    while let Some(byte) = encoded.next() {
        if byte == b'\\' {
            let high = encoded
                .next()
                .context("Incomplete byte escape")
                .map_err(BuildError::Anyhow)?;
            if high == b'\\' {
                bytes.push(b'\\');
            } else {
                let low = encoded
                    .next()
                    .context("Incomplete byte escape")
                    .map_err(BuildError::Anyhow)?;
                bytes.push(u8::from_str_radix(std::str::from_utf8(&[high, low])?, 16)?);
            }
        } else {
            bytes.push(byte);
        }
    }
    ensure!(
        bytes.len() == length,
        "Incorrect byte array length for {name}"
    );
    Ok(bytes)
}

fn read_function(
    path: &Path,
    name: &str,
    types: &[&str],
    through_call: Option<&str>,
) -> BuildResult<Function> {
    let mut reader = open_ir(path)?;
    let mut line = String::new();
    let symbol = format!(" void @{name}(");
    while reader.read_line(&mut line)? != 0 {
        if let Some((_, rest)) = line
            .strip_prefix("define ")
            .and_then(|header| header.split_once(&symbol))
        {
            let params = super::syntax::arguments(rest)?;
            let mode = FunctionMode::Boot { through_call };
            return Function::parse(&mut reader, params, "void", types, None, mode)
                .with_context(|| format!("Reading LLVM boot function {name}"))
                .map_err(BuildError::Anyhow);
        }
        line.clear();
    }
    bail!("Missing LLVM definition for {name}")
}

pub(super) fn emit_call(
    output: &mut impl Write,
    call: &Call,
    straight_line: bool,
) -> BuildResult<()> {
    let expression = match (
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
        ("set_task_stack_end_magic", [task], None) => {
            format!("set_task_stack_end_magic(memory, {})?", emit_address(task))
        }
        ("smp_setup_processor_id", [], None) => "platform.smp_setup_processor_id()".into(),
        ("boot_cpu_init", [], None) => "platform.boot_cpu_init(memory, symbols)?".into(),
        ("mm_core_init_early", [], None) => "platform.mm_core_init_early(memory)?".into(),
        ("jump_label_init", [], None) => "platform.jump_label_init()".into(),
        ("get_boot_config_from_initrd", [], None) => {
            "get_boot_config_from_initrd(memory, symbols, platform)?".into()
        }
        ("_printk", [format, arguments @ ..], Some(_)) => {
            let args = arguments
                .iter()
                .map(emit_address)
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "platform.printk(memory, {}, &[{args}])?",
                emit_address(format)
            )
        }
        ("setup_arch", [command_line], None) => {
            format!(
                "platform.setup_arch(memory, symbols, {})?",
                emit_address(command_line)
            )
        }
        ("setup_command_line", [command_line], None) => {
            format!(
                "setup_command_line(memory, symbols, platform, {})?",
                emit_address(command_line)
            )
        }
        ("strlen", [address], Some(_)) => format!(
            "read_c_string(memory, {})?.len() as u64",
            emit_address(address)
        ),
        ("strcpy", [dest, source], Some(_)) => format!(
            "strcpy(memory, {}, {})?",
            emit_address(dest),
            emit_address(source)
        ),
        ("bcmp", [left, right, size], Some(_)) => {
            format!(
                "compare_guest_bytes(memory, {}, {}, {})?",
                emit_address(left),
                emit_address(right),
                emit_address(size)
            )
        }
        ("__memblock_alloc_or_panic", [size, align, func], Some(_)) => {
            format!(
                "platform.memblock_alloc_or_panic(memory, {}, {}, {})?",
                emit_address(size),
                emit_address(align),
                emit_address(func)
            )
        }
        (target, _, _) => bail!("Unsupported call in the boot path: {target}"),
    };
    let binding = match (&call.result, straight_line) {
        (Some(result), true) => format!("let _{result} = "),
        (Some(result), false) => format!("{result} = "),
        (None, _) => String::new(),
    };
    let indent = if straight_line {
        "    "
    } else {
        "                "
    };
    writeln!(output, "{indent}{binding}{expression};")?;
    Ok(())
}

pub fn translate(
    main: &Path,
    version: &Path,
    fork: &Path,
    strings: &Path,
    layout: &Layout,
    output: &mut impl Write,
) -> BuildResult<()> {
    let start = read_function(main, "start_kernel", &[], Some("setup_command_line"))?;
    let [entry] = start.blocks.as_slice() else {
        bail!("Expected a straight-line boot prefix")
    };
    ensure!(
        entry.phis.is_empty() && matches!(entry.end, Terminator::Return(None)),
        "Invalid boot prefix"
    );
    let (format_name, banner_name) = entry
        .instructions
        .iter()
        .find_map(|instruction| match instruction {
            Instruction::Call(call) if call.target.as_str() == "_printk" => {
                match call.arguments.as_slice() {
                    [
                        Address::Direct(Operand::Global(format)),
                        Address::Direct(Operand::Global(banner)),
                    ] => Some((format.as_str(), banner.as_str())),
                    _ => None,
                }
            }
            _ => None,
        })
        .context("Missing printk of the banner in start_kernel")
        .map_err(BuildError::Anyhow)?;
    let format = read_c_bytes(main, format_name)?;
    let banner = read_c_bytes(version, banner_name)?;
    let irq_disabled = read_declaration(main, "early_boot_irqs_disabled")?;
    let (_, initializer) = irq_disabled
        .split_once(" global i8 ")
        .context("Expected early IRQ flag to be an i8")
        .map_err(BuildError::Anyhow)?;
    let (initializer, _) = initializer
        .split_once(',')
        .context("Missing early IRQ flag initializer")
        .map_err(BuildError::Anyhow)?;
    let initializer = initializer.parse::<u8>()?;
    let boot_command_line = read_declaration(main, "boot_command_line")?;
    let (_, boot_data) = boot_command_line
        .split_once(" global [")
        .context("Missing boot command line storage")
        .map_err(BuildError::Anyhow)?;
    let (boot_size, _) = boot_data
        .split_once(" x i8] zeroinitializer")
        .context("Expected a zero-initialized boot command line")
        .map_err(BuildError::Anyhow)?;
    let boot_size = boot_size.parse::<usize>()?;

    let support = BOOT_FUNCTIONS
        .iter()
        .map(|spec| Ok((spec, read_function(main, spec.name, spec.params, None)?)))
        .collect::<BuildResult<Vec<_>>>()?;
    let literal_names = support
        .iter()
        .flat_map(|(_, function)| &function.blocks)
        .flat_map(|block| &block.instructions)
        .filter_map(|instruction| match instruction {
            Instruction::Call(call) => Some(&call.arguments),
            _ => None,
        })
        .flatten()
        .filter_map(|argument| match argument {
            Address::Direct(Operand::Global(name))
                if name.as_str().starts_with('.') || name.as_str().starts_with("__func__.") =>
            {
                Some(name.as_str())
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();

    writeln!(
        output,
        "// Generated from Linux boot functions, string routines, and their data."
    )?;
    writeln!(
        output,
        "use crate::guest::memory::{{KernelMemoryError, compare_guest_bytes, read_byte, read_c_string, read_u32, read_u64, write_byte, write_u32, write_u64}};"
    )?;
    writeln!(output, "use super::{{BootStack, EarlyPlatform, Symbols}};")?;
    writeln!(
        output,
        "pub const PRINTK_FORMAT_NAME: &str = {format_name:?};"
    )?;
    writeln!(output, "pub const PRINTK_FORMAT: &[u8] = &{format:?};")?;
    writeln!(
        output,
        "pub const LINUX_BANNER_NAME: &str = {banner_name:?};"
    )?;
    writeln!(output, "pub const LINUX_BANNER: &[u8] = &{banner:?};\n")?;
    writeln!(
        output,
        "pub const EARLY_IRQ_FLAG_INITIALIZER: u8 = {initializer};"
    )?;
    writeln!(
        output,
        "pub const BOOT_COMMAND_LINE_BYTES: usize = {boot_size};"
    )?;
    writeln!(output, "pub const BOOT_LITERALS: &[(&str, &[u8])] = &[")?;
    for name in literal_names {
        writeln!(output, "    ({name:?}, &{:?}),", read_c_bytes(main, name)?)?;
    }
    writeln!(output, "];")?;
    layout.emit_constants(output)?;
    translate_module(open_ir(fork)?, output, TASK, Some(layout), Emission::Plain)?;
    translate_module(
        open_ir(strings)?,
        output,
        BOOT_STRINGS,
        None,
        Emission::Plain,
    )?;
    for (spec, function) in support {
        emit_function(output, spec, &function, Emission::Boot)?;
    }

    writeln!(output, "pub fn start_kernel_prefix(")?;
    writeln!(
        output,
        "    memory: &mut [u8], symbols: &Symbols, stack: &mut BootStack,"
    )?;
    writeln!(output, "    platform: &mut impl EarlyPlatform,")?;
    writeln!(output, ") -> crate::kernel::KernelResult<()> {{")?;
    for instruction in &entry.instructions {
        match instruction {
            Instruction::AllocateWord(name) => {
                writeln!(output, "    let {name} = stack.allocate_pointer()?;")?
            }
            Instruction::AllocateArray(..) => {
                bail!("Unsupported array allocation in the boot prefix")
            }
            Instruction::Store(width, address, value) => {
                writeln!(output, "    {}", emit_store(*width, address, value))?
            }
            Instruction::Call(call) => emit_call(output, call, true)?,
            Instruction::CompilerBarrier => writeln!(
                output,
                "    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);"
            )?,
            Instruction::MaskIrqAndFiq => writeln!(output, "    platform.mask_irq_and_fiq();")?,
            Instruction::Assign(name, expression) => {
                writeln!(output, "    let {name} = {};", emit_expression(expression))?
            }
            _ => bail!("Unsupported instruction in the boot prefix"),
        }
    }
    writeln!(output, "    Ok(())\n}}")?;
    Ok(())
}
