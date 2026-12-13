use crate::error::{BuildError, BuildResult, bail, ensure};
use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::Context as _;

use super::boot_translate::decode_c_bytes;
use super::ir::{Address, Call, Function, FunctionMode, Operand};
use super::layout::Layout;
use super::{Emission, FunctionSpec, emit_address, emit_function, open_ir};

pub const STRUCTURES: &[&str] = &["%struct.file"];

const CORE: &[(&str, &str, &[&str])] = &[
    ("flush_buffer", "i64", &["ptr", "i64"]),
    ("do_start", "i32", &[]),
    ("do_collect", "i32", &[]),
    ("do_header", "i32", &[]),
    ("do_skip", "i32", &[]),
    ("do_name", "i32", &[]),
    ("do_copy", "i32", &[]),
    ("do_symlink", "i32", &[]),
    ("do_reset", "i32", &[]),
    ("parse_header", "i32", &["ptr"]),
    ("xwrite", "i64", &["ptr", "ptr", "i64"]),
];

pub(super) fn emit_call(output: &mut impl Write, call: &Call) -> BuildResult<()> {
    let target = call.target.as_str();
    let args = call.arguments.iter().map(emit_address).collect::<Vec<_>>();
    let expression = match (target, args.as_slice(), &call.result) {
        (_, [], Some(_)) if call.indirect => {
            format!("dispatch_action(memory, symbols, rootfs, {})?", call.target)
        }
        ("llvm.lifetime.start.p0" | "llvm.lifetime.end.p0", [_, _], None) => return Ok(()),
        ("llvm.memcpy.p0.p0.i64", [dst, src, size, _], None) => {
            ensure!(
                matches!(call.arguments[3], Address::Direct(Operand::Bits(0))),
                "Volatile memcpy is unsupported"
            );
            format!("move_bytes(memory, {dst}, {src}, {size})?")
        }
        ("llvm.memset.p0.i64", [dst, value, size, _], None) => {
            ensure!(
                matches!(call.arguments[3], Address::Direct(Operand::Bits(0))),
                "Volatile memset is unsupported"
            );
            format!("fill_guest_bytes(memory, {dst}, {size}, {value} as u8)?")
        }
        ("bcmp", [left, right, size], Some(_)) => {
            format!("compare_guest_bytes(memory, {left}, {right}, {size})?")
        }
        ("strcmp", [left, right], Some(_)) => {
            format!("u64::from(read_c_string(memory, {left})? != read_c_string(memory, {right})?)")
        }
        ("parse_header", [header], Some(_)) => {
            format!("parse_header(memory, symbols, rootfs, {header})?")
        }
        ("xwrite", [file, src, count], Some(_)) => {
            format!("xwrite(memory, symbols, rootfs, {file}, {src}, {count})?")
        }
        (
            "clean_path" | "free_hash" | "maybe_link" | "filp_open" | "vfs_fchown" | "vfs_fchmod"
            | "vfs_truncate" | "fput" | "kernel_write" | "init_mkdir" | "init_chown" | "init_chmod"
            | "init_mknod" | "init_symlink" | "_printk" | "hex2bin",
            args,
            _,
        ) => {
            format!(
                "rootfs.call(memory, symbols, {target:?}, &[{}])?",
                args.join(", ")
            )
        }
        _ => bail!("Unsupported initramfs call: {target}"),
    };
    if let Some(result) = &call.result {
        writeln!(output, "                {result} = {expression};")?;
    } else {
        writeln!(output, "                {expression};")?;
    }
    Ok(())
}

pub(super) fn translate(path: &Path, layout: &Layout, output: &mut impl Write) -> BuildResult<()> {
    writeln!(output, "// Generated from Linux init/initramfs.ll.")?;
    writeln!(output, "use super::{{Rootfs, Symbols}};")?;
    writeln!(
        output,
        "use crate::guest::memory::{{check_guest_frame, compare_guest_bytes, fill_guest_bytes, move_bytes, read_byte, read_c_string, read_u16, read_u32, read_u64, write_byte, write_u16, write_u32, write_u64}};"
    )?;
    layout.emit_constants(output)?;

    let mut symbols = Vec::new();
    let mut literals = Vec::new();
    let mut actions = None;
    let mut reader = open_ir(path)?;
    let mut seen = BTreeSet::new();
    let mut line = String::new();
    while reader.read_line(&mut line)? != 0 {
        if let Some((name, value)) = line
            .strip_prefix('@')
            .and_then(|line| line.trim_end().split_once(" = "))
        {
            if name == "actions" {
                let (_, table) = value
                    .split_once(" constant [8 x ptr] [")
                    .context("Unexpected initramfs action table")
                    .map_err(BuildError::Anyhow)?;
                let (table, _) = table
                    .split_once(']')
                    .context("Unclosed initramfs action table")
                    .map_err(BuildError::Anyhow)?;
                actions = Some(
                    table
                        .split(", ")
                        .map(|item| {
                            item.strip_prefix("ptr @")
                                .map(ToOwned::to_owned)
                                .context("Invalid initramfs action pointer")
                                .map_err(BuildError::Anyhow)
                        })
                        .collect::<BuildResult<Vec<_>>>()?,
                );
            } else if name.starts_with(".str") && value.contains(" x i8] c\"") {
                literals.push((name.to_owned(), decode_c_bytes(value, name)?));
            } else if let Some((_, declaration)) = value.split_once(" global ") {
                let mut fields = declaration.split_ascii_whitespace();
                if let (Some(kind), Some(initial)) = (fields.next(), fields.next()) {
                    let size = match kind {
                        "i1" | "i8" => 1,
                        "i16" => 2,
                        "i32" => 4,
                        "i64" | "ptr" => 8,
                        _ => 0,
                    };
                    if size != 0 {
                        if let Ok(Operand::Bits(bits)) = initial.trim_end_matches(',').parse() {
                            symbols.push((name.to_owned(), size, bits));
                        }
                    }
                }
            }
        } else if let Some(((prefix, name), args)) = line
            .strip_prefix("define ")
            .and_then(|line| line.split_once('('))
            .and_then(|(header, args)| Some((header.rsplit_once(" @")?, args)))
        {
            if let Some(&(name, returns, params)) =
                CORE.iter().find(|definition| definition.0 == name)
            {
                ensure!(
                    prefix.split_ascii_whitespace().last() == Some(returns),
                    "Wrong type for {name}"
                );
                let args = super::syntax::arguments(args)?;
                let spec = FunctionSpec {
                    name,
                    returns,
                    params,
                    takes_memblock: false,
                };
                let mode = FunctionMode::Boot { through_call: None };
                let function =
                    Function::parse(&mut reader, args, returns, params, Some(layout), mode)
                        .with_context(|| format!("Reading initramfs function {name}"))
                        .map_err(BuildError::Anyhow)?;
                emit_function(output, &spec, &function, Emission::Initramfs)?;
                seen.insert(name);
            }
        }
        line.clear();
    }
    for (name, _, _) in CORE {
        ensure!(seen.contains(name), "Missing initramfs definition {name}");
    }
    let actions = actions
        .context("Missing initramfs action table")
        .map_err(BuildError::Anyhow)?;
    ensure!(actions.len() == 8, "Wrong initramfs action count");

    writeln!(
        output,
        "pub const INITRAMFS_SCALARS: &[(&str, usize, u64)] = &{symbols:?};"
    )?;
    writeln!(
        output,
        "pub const INITRAMFS_LITERALS: &[(&str, &[u8])] = &["
    )?;
    for (name, bytes) in literals {
        writeln!(output, "    ({name:?}, &{bytes:?}),")?;
    }
    writeln!(output, "];")?;
    writeln!(output, "pub const ACTIONS: usize = {};", actions.len())?;
    writeln!(
        output,
        "fn dispatch_action(memory: &mut [u8], symbols: &Symbols, rootfs: &mut Rootfs, pointer: u64) -> crate::kernel::KernelResult<u64> {{"
    )?;
    writeln!(output, "    match pointer {{")?;
    for (position, name) in actions.iter().enumerate() {
        ensure!(
            name.starts_with("do_") && seen.contains(name.as_str()),
            "Unknown initramfs action {name}"
        );
        writeln!(
            output,
            "        {} => {name}(memory, symbols, rootfs),",
            position + 1
        )?;
    }
    writeln!(
        output,
        "        _ => crate::diagnostic::bail!(\"Unknown initramfs action {{pointer}}\"),\n    }}\n}}"
    )?;
    Ok(())
}
