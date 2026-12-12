use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::{Context as _, bail, ensure};

use super::layout::Layout;
use super::{Emission, open_ir, translate_module};

mod calls;
#[cfg(test)]
mod test;
mod units;

pub(super) use calls::emit_call;
use units::{UNITS, Unit};

fn pointer_table(path: &Path, name: &str) -> anyhow::Result<Vec<Option<String>>> {
    let prefix = format!("@{name} = ");
    for line in open_ir(path)?.lines() {
        let line = line?;
        let Some(declaration) = line.strip_prefix(&prefix) else {
            continue;
        };
        let (_, data) = declaration
            .split_once(" constant [")
            .context("Unexpected pointer table declaration")?;
        let (length, entries) = data
            .split_once(" x ptr] [")
            .context("Unexpected pointer table type")?;
        let (entries, _) = entries
            .split_once(']')
            .context("Missing pointer table terminator")?;
        let entries: Vec<_> = entries
            .split(", ")
            .map(|entry| {
                if entry == "ptr null" {
                    Ok(None)
                } else {
                    entry
                        .strip_prefix("ptr @")
                        .map(|symbol| Some(symbol.to_owned()))
                        .context("Invalid pointer table entry")
                }
            })
            .collect::<anyhow::Result<_>>()?;
        ensure!(
            entries.len() == length.parse::<usize>()?,
            "Wrong length for pointer table {name}"
        );
        return Ok(entries);
    }
    bail!("Missing Linux pointer table {name}")
}

fn translate_unit(
    unit: &Unit,
    kernel: &Path,
    work: &Path,
    output: &mut impl Write,
) -> anyhow::Result<()> {
    let ir = kernel.join(unit.file);
    let mut layout = Layout::compile(&ir, unit.types, work, unit.name)?;
    layout.link_unit(unit.name);
    writeln!(output, "pub mod {} {{", unit.name)?;
    writeln!(output, "use super::{{Symbols, SyscallContext}};")?;
    if !unit.imports.is_empty() {
        writeln!(output, "use crate::guest::memory::{{{}}};", unit.imports)?;
    }
    writeln!(output, "pub const PRIVATE_BYTES: &[(&str, &[u8])] = &[")?;
    for (name, declaration) in layout.private_globals() {
        if declaration.contains(" x i8] c\"") {
            let bytes = super::boot_translate::decode_byte_array(declaration, name)?;
            let key = layout
                .qualified_symbol(name)
                .context("Missing private symbol namespace")?;
            writeln!(output, "    ({key:?}, &{bytes:?}),")?;
        }
    }
    writeln!(output, "];")?;
    layout.emit_constants(output)?;
    translate_module(
        open_ir(&ir)?,
        output,
        unit.functions,
        Some(&layout),
        Emission::Syscall,
    )?;
    Ok(writeln!(output, "}}")?)
}

pub(super) fn translate(kernel: &Path, work: &Path, output: &mut impl Write) -> anyhow::Result<()> {
    writeln!(output, "// Generated from Linux ARM64 syscall IR.")?;
    writeln!(output, "use super::{{Symbols, SyscallContext, dispatch}};")?;
    let syscalls: Vec<_> =
        pointer_table(&kernel.join("arch/arm64/kernel/sys.ll"), "sys_call_table")?
            .into_iter()
            .map(|entry| entry.context("Null entry in the ARM64 syscall table"))
            .collect::<anyhow::Result<_>>()?;
    writeln!(output, "pub const SYS_CALL_TABLE: &[&str] = &{syscalls:?};")?;
    writeln!(output, "pub mod numbers {{")?;
    let mut names = BTreeSet::new();
    for (number, symbol) in syscalls.iter().enumerate() {
        if symbol == "__arm64_sys_ni_syscall" {
            continue;
        }
        let name = symbol
            .strip_prefix("__arm64_sys_")
            .with_context(|| format!("Unexpected ARM64 syscall symbol {symbol}"))?;
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
            "Invalid ARM64 syscall name {name}"
        );
        ensure!(names.insert(name), "Duplicate ARM64 syscall name {name}");
        writeln!(
            output,
            "    pub const SYS_{}: u64 = {number};",
            name.to_ascii_uppercase()
        )?;
    }
    writeln!(output, "}}")?;
    let config = std::fs::read_to_string(kernel.join(".config"))?;
    let weak_rseq = config
        .lines()
        .any(|line| line == "# CONFIG_RSEQ is not set");
    writeln!(output, "pub const WEAK_RSEQ: bool = {weak_rseq};")?;
    let weak_socket = config.lines().any(|line| line == "# CONFIG_NET is not set");
    writeln!(output, "pub const WEAK_SOCKET: bool = {weak_socket};")?;
    let clocks = pointer_table(&kernel.join("kernel/time/posix-timers.ll"), "posix_clocks")?;
    writeln!(
        output,
        "pub const POSIX_CLOCKS: &[Option<&str>] = &{clocks:?};"
    )?;

    for unit in UNITS {
        translate_unit(unit, kernel, work, output).with_context(|| {
            format!("Translating syscall unit {} from {}", unit.name, unit.file)
        })?;
    }
    Ok(())
}
