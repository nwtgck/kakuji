use crate::error::{BuildError, BuildResult, ensure};
use std::fmt::Write as _;
use std::io::BufRead;
use std::path::Path;

use anyhow::Context as _;
use object::{Object as _, ObjectSection as _, ObjectSymbol as _};

use super::ir::{Address, Operand};

pub const MEMBLOCK_STRUCTURES: &[&str] = &[
    "%struct.memblock",
    "%struct.memblock_type",
    "%struct.memblock_region",
];
pub const TASK_STRUCTURES: &[&str] = &["%struct.task_struct"];

struct Structure {
    ir_name: &'static str,
    constant: String,
    fields: Vec<String>,
    size: u64,
    offsets: Vec<u64>,
}

pub struct Layout {
    structures: Vec<Structure>,
    private_globals: Vec<(String, String)>,
    unit: Option<&'static str>,
}

impl Layout {
    // Keep the structure definitions and private symbols from the same scan
    // that produced the IR for Clang's target-specific sizes and offsets.
    pub(super) fn compile(
        input: &Path,
        names: &[&'static str],
        work: &Path,
        unit: &str,
    ) -> BuildResult<Self> {
        let (mut layout, source) = Self::from_ir(super::open_ir(input)?, names)
            .with_context(|| format!("Reading type definitions from {}", input.display()))
            .map_err(BuildError::Anyhow)?;
        let ir = work.join(format!("{unit}-layout.ll"));
        let object = work.join(format!("{unit}-layout.o"));
        std::fs::write(&ir, source)?;
        crate::command::compile_ir(&ir, &object, &[])?;
        layout.read_constants(&std::fs::read(object)?)?;
        Ok(layout)
    }

    pub fn from_ir(reader: impl BufRead, names: &[&'static str]) -> BuildResult<(Self, String)> {
        let mut source = String::new();
        let mut structures = Vec::new();
        let mut private_globals = Vec::new();
        let mut little_endian = false;
        let mut aarch64 = false;
        for line in reader.lines() {
            let line = line?;
            if line.starts_with("define ") {
                break;
            }
            if line.starts_with("target ") {
                little_endian |= line.starts_with("target datalayout = \"e-");
                aarch64 |= line.starts_with("target triple = \"aarch64-");
                writeln!(source, "{line}")?;
            }
            if let Some((name, declaration)) = line
                .strip_prefix('@')
                .and_then(|line| line.split_once(" = "))
            {
                if declaration.starts_with("private ") || declaration.starts_with("internal ") {
                    private_globals.push((name.to_owned(), declaration.to_owned()));
                }
            }
            let Some((name, definition)) = line.split_once(" = type ") else {
                continue;
            };
            // Include the named type definitions needed by the selected structures.
            writeln!(source, "{line}")?;
            let Some(&ir_name) = names.iter().find(|&&candidate| candidate == name) else {
                continue;
            };
            let fields = super::syntax::structure_fields(definition)
                .with_context(|| format!("Reading fields of {name}"))
                .map_err(BuildError::Anyhow)?;
            structures.push(Structure {
                ir_name,
                constant: ir_name
                    .trim_start_matches('%')
                    .trim_start_matches("struct.")
                    .replace('.', "_")
                    .to_ascii_uppercase(),
                fields,
                size: 0,
                offsets: Vec::new(),
            });
        }
        ensure!(
            little_endian && aarch64,
            "Expected little-endian AArch64 LLVM IR"
        );
        ensure!(
            structures.len() == names.len(),
            "Missing layout type definitions"
        );
        for Structure {
            ir_name,
            constant,
            fields,
            ..
        } in &structures
        {
            writeln!(
                source,
                "@{constant}_SIZE = constant i64 ptrtoint (ptr getelementptr ({ir_name}, ptr null, i64 1) to i64)"
            )?;
            for index in 0..fields.len() {
                writeln!(
                    source,
                    "@{constant}_FIELD_{index} = constant i64 ptrtoint (ptr getelementptr ({ir_name}, ptr null, i64 0, i32 {index}) to i64)"
                )?;
            }
        }

        Ok((
            Self {
                structures,
                private_globals,
                unit: None,
            },
            source,
        ))
    }

    pub fn link_unit(&mut self, unit: &'static str) {
        self.unit = Some(unit);
    }

    pub fn qualified_symbol(&self, name: &str) -> Option<String> {
        let unit = self.unit?;
        self.private_globals
            .iter()
            .any(|(candidate, _)| candidate == name)
            .then(|| format!("{unit}::{name}"))
    }

    pub fn private_globals(&self) -> impl Iterator<Item = (&str, &str)> {
        self.private_globals
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }

    pub fn read_constants(&mut self, bytes: &[u8]) -> BuildResult<()> {
        let object = object::File::parse(bytes)?;
        ensure!(
            object.architecture() == object::Architecture::Aarch64,
            "Expected AArch64 layout constants"
        );
        ensure!(
            object.is_little_endian(),
            "Expected little-endian layout constants"
        );
        let read_constant = |name: &str| -> BuildResult<u64> {
            let symbol = object
                .symbol_by_name(name)
                .with_context(|| format!("Missing layout constant: {name}"))
                .map_err(BuildError::Anyhow)?;
            let section = object.section_by_index(
                symbol
                    .section_index()
                    .context("Missing layout section")
                    .map_err(BuildError::Anyhow)?,
            )?;
            let bytes = section
                .data_range(symbol.address(), 8)?
                .context("Truncated layout constant")
                .map_err(BuildError::Anyhow)?;
            Ok(u64::from_le_bytes(bytes.try_into()?))
        };
        for structure in &mut self.structures {
            structure.size = read_constant(&format!("{}_SIZE", structure.constant))?;
            for index in 0..structure.fields.len() {
                structure.offsets.push(read_constant(&format!(
                    "{}_FIELD_{index}",
                    structure.constant
                ))?);
            }
        }
        Ok(())
    }

    pub fn emit_constants(&self, output: &mut impl std::io::Write) -> std::io::Result<()> {
        for Structure {
            constant,
            size,
            offsets,
            ..
        } in &self.structures
        {
            writeln!(output, "pub const {constant}_SIZE: usize = {size};")?;
            for (field, offset) in offsets.iter().enumerate() {
                writeln!(
                    output,
                    "pub const {constant}_FIELD_{field}: usize = {offset};"
                )?;
            }
        }
        Ok(())
    }

    fn structure(&self, name: &str) -> BuildResult<&Structure> {
        self.structures
            .iter()
            .find(|structure| structure.ir_name == name)
            .with_context(|| format!("Unknown structure: {name}"))
            .map_err(BuildError::Anyhow)
    }

    pub fn size(&self, name: &str) -> BuildResult<u64> {
        if name.starts_with('[') {
            let (count, element) = super::ir::array_type(name)?;
            return count
                .checked_mul(self.size(element)?)
                .context("IR array size overflow")
                .map_err(BuildError::Anyhow);
        }
        if name.starts_with('%') {
            return Ok(self.structure(name)?.size);
        }
        super::ir::scalar_size(name)
    }

    pub fn address(&self, arguments: &str) -> BuildResult<Address> {
        let arguments = arguments.strip_prefix("inbounds ").unwrap_or(arguments);
        let arguments = arguments
            .strip_prefix('(')
            .and_then(|inner| inner.strip_suffix(')'))
            .unwrap_or(arguments);
        let mut arguments = arguments.split(", ");
        let mut element = arguments
            .next()
            .context("Missing address type")
            .map_err(BuildError::Anyhow)?;
        let stride = self.size(element)?;
        let base = arguments
            .next()
            .and_then(|term| term.strip_prefix("ptr "))
            .context("Missing address base")
            .map_err(BuildError::Anyhow)?;
        let base = if base == "@memblock" {
            Operand::Memblock
        } else {
            super::ir::linked_operand(base, Some(self))?
        };
        let index: Operand = arguments
            .next()
            .and_then(|term| term.strip_prefix("i64 "))
            .context("Missing address index")
            .map_err(BuildError::Anyhow)?
            .parse()?;
        let (mut offset, mut dynamic) = match index {
            Operand::Bits(value) => (value.wrapping_mul(stride), None),
            value => (0, Some((value, stride))),
        };
        for field in arguments {
            let (delta, next) = if element.starts_with('[') {
                let index: Operand = field
                    .strip_prefix("i64 ")
                    .context("Unsupported array field index type")
                    .map_err(BuildError::Anyhow)?
                    .parse()?;
                let (length, child) = super::ir::array_type(element)?;
                let stride = self.size(child)?;
                let delta = match index {
                    Operand::Bits(value) => {
                        ensure!(value < length, "Array field index out of bounds");
                        value
                            .checked_mul(stride)
                            .context("Array field offset overflow")
                            .map_err(BuildError::Anyhow)?
                    }
                    value => {
                        ensure!(dynamic.is_none(), "Multiple dynamic indices in one address");
                        dynamic = Some((value, stride));
                        0
                    }
                };
                (delta, child)
            } else {
                let structure = self.structure(element)?;
                let field = field
                    .strip_prefix("i32 ")
                    .context("Unsupported field index type")
                    .map_err(BuildError::Anyhow)?
                    .parse::<usize>()?;
                (
                    *structure
                        .offsets
                        .get(field)
                        .context("Field index out of bounds")
                        .map_err(BuildError::Anyhow)?,
                    structure.fields[field].as_str(),
                )
            };
            offset = offset.wrapping_add(delta);
            element = next;
        }
        let (index, stride) = dynamic.unwrap_or((Operand::Bits(0), 1));
        Ok(Address::Indexed {
            base,
            index,
            stride,
            offset,
        })
    }
}
