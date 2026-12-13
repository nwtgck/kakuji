use crate::error::{BuildError, BuildResult, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Display};
use std::io::BufRead;
use std::str::FromStr;

use anyhow::Context as _;

use super::layout::Layout;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Name(String);

impl Name {
    fn label(raw: &str) -> BuildResult<Self> {
        ensure!(
            !raw.is_empty()
                && raw
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')),
            "Unsupported IR name: {raw}"
        );
        Ok(Self(raw.into()))
    }

    fn value(raw: &str) -> BuildResult<Self> {
        Self::label(
            raw.strip_prefix('%')
                .with_context(|| format!("Expected an SSA name: {raw}"))
                .map_err(BuildError::Anyhow)?,
        )
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for Name {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "v_{}",
            self.0
                .replace('_', "_u")
                .replace('.', "_d")
                .replace('-', "_h")
        )
    }
}

#[derive(PartialEq)]
pub enum Operand {
    Local(Name),
    Bits(u64),
    Memblock,
    Global(Name),
}

impl Operand {
    // Narrow SSA values are kept zero-extended in their u64 slots. A negative
    // literal can enter a slot through a phi without a load or arithmetic op.
    // i32 has its own explicit truncation at the widening operation.
    fn narrow_constant(self, width: Width) -> Self {
        match self {
            Self::Bits(value) if width.bits() < 32 => Self::Bits(value & width.mask()),
            other => other,
        }
    }
}

impl FromStr for Operand {
    type Err = BuildError;

    fn from_str(raw: &str) -> BuildResult<Self> {
        if raw.starts_with('%') {
            return Ok(Self::Local(Name::value(raw)?));
        }
        let bits = match raw {
            "null" | "false" => 0,
            "true" => 1,
            signed if signed.starts_with('-') => signed.parse::<i64>()? as u64,
            unsigned => unsigned.parse::<u64>()?,
        };
        Ok(Self::Bits(bits))
    }
}

impl Display for Operand {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(name) => write!(out, "{name}"),
            Self::Bits(bits) => write!(out, "{bits}u64"),
            Self::Memblock => out.write_str("memblock_address"),
            Self::Global(name) => write!(out, "symbols.address({:?})?", name.as_str()),
        }
    }
}

pub enum Address {
    Direct(Operand),
    Indexed {
        base: Operand,
        index: Operand,
        stride: u64,
        offset: u64,
    },
}

#[derive(Clone, Copy)]
pub enum Width {
    Bit,
    ThreeBits,
    Byte,
    Half,
    Word,
    Quad,
}

impl Width {
    fn from_ir(kind: &str) -> BuildResult<Self> {
        Ok(match kind {
            "i1" => Self::Bit,
            "i3" => Self::ThreeBits,
            "i8" => Self::Byte,
            "i16" => Self::Half,
            "i32" => Self::Word,
            "i64" | "ptr" => Self::Quad,
            _ => bail!("Unsupported integer width: {kind}"),
        })
    }

    pub fn bits(self) -> u8 {
        match self {
            Self::Bit => 1,
            Self::ThreeBits => 3,
            Self::Byte => 8,
            Self::Half => 16,
            Self::Word => 32,
            Self::Quad => 64,
        }
    }

    pub fn mask(self) -> u64 {
        u64::MAX >> (64 - self.bits())
    }
}

pub enum Comparison {
    Equal,
    Different,
    SignedGreater,
    SignedLess,
    UnsignedGreater,
    UnsignedGreaterOrEqual,
    UnsignedLess,
    UnsignedLessOrEqual,
}

pub enum QuadBinary {
    Subtract,
    Multiply,
    Xor,
    ShiftLeft,
    LogicalShiftRight,
    ArithmeticShiftRight,
    BitAnd,
    BitOr,
    Min,
    SignedMin,
    Max,
}

pub enum Expression {
    Truncate(Operand, Width),
    SignExtend32(Operand),
    SignExtendBit(Operand),
    ZeroExtend32(Operand),
    Value(Operand),
    WordMin(Operand, Operand),
    Compare(Comparison, Width, Operand, Operand),
    AddressCompare(Comparison, Address, Address),
    Add(Width, Operand, Operand),
    SaturatingAdd(Operand, Operand),
    SaturatingSub(Operand, Operand),
    BoundsMask(Operand, Operand),
    SignedHalf32(Operand),
    SignedDiv64(Operand, i64),
    UnsignedDiv64(Operand, std::num::NonZeroU64),
    And32(Operand, Operand),
    Select(Operand, Operand, Operand),
    SelectAddress(Operand, Address, Address),
    SignedWordMax(Operand, Operand),
    Load(Width, Address),
    Pointer(Address),
    Search(Address, Operand),
    SkipRegion(Address, Address, Address),
    QuadBinary(QuadBinary, Operand, Operand),
    NarrowBinary(Width, QuadBinary, Operand, Operand),
    ByteSwapWord(Operand),
    ReverseThreeBits(Operand),
    MemblockResizeBeforeEnabled,
}

pub struct Phi {
    pub target: Name,
    pub inputs: Vec<(Name, Operand)>,
}

pub enum Instruction {
    Assign(Name, Expression),
    Store(Width, Address, Operand),
    AllocateWord(Name),
    AllocateArray(Name, usize, usize),
    Call(Call),
    CompilerBarrier,
    MaskIrqAndFiq,
    ReadRegister(Name, Register),
    UntagAddress(Name, Operand, Operand),
    Atomic(AtomicOp, Width, Operand, Operand),
    AtomicFetch(Name, AtomicFetch, Operand, Operand),
}

pub enum Register {
    TcrEl1,
    SpEl0,
}

pub enum AtomicOp {
    Add,
    Clear,
}

pub enum AtomicFetch {
    AddReturnPrevious,
    AddReturnUpdated,
    SubtractReturnUpdated,
    WordAddReturnPrevious,
    WordSubtractReturnPrevious,
}

#[derive(Clone, Copy)]
pub enum Arm64Capability {
    Lse,
    SystemCapabilitiesReady,
}

pub struct Call {
    pub target: Name,
    pub arguments: Vec<Address>,
    pub result: Option<Name>,
    pub indirect: bool,
}

pub enum Terminator {
    Return(Option<Operand>),
    Jump(Name),
    Branch {
        condition: Operand,
        yes: Name,
        no: Name,
    },
    Switch {
        value: Operand,
        width: Width,
        default: Name,
        arms: Vec<(Operand, Name)>,
    },
    Arm64Alternative {
        capability: Arm64Capability,
        patched: Name,
        original: Name,
    },
    StaticBranch {
        key: &'static str,
        enabled: Name,
        disabled: Name,
    },
    StoreToUser {
        width: Width,
        address: Operand,
        data: Operand,
        success: Name,
        fault: Name,
    },
    Unreachable,
    KernelBug,
}

pub struct Block {
    pub name: Name,
    pub phis: Vec<Phi>,
    pub instructions: Vec<Instruction>,
    pub end: Terminator,
}

pub struct Function {
    pub parameters: Vec<Name>,
    pub blocks: Vec<Block>,
}

#[derive(Clone, Copy)]
pub enum FunctionMode<'a> {
    Whole,
    Boot { through_call: Option<&'a str> },
    Arm64Elf,
}

fn operand_before_comma(raw: &str) -> BuildResult<Operand> {
    raw.strip_suffix(',')
        .context("Expected an operand separator")
        .map_err(BuildError::Anyhow)?
        .parse()
}

pub(crate) fn array_type(ty: &str) -> BuildResult<(u64, &str)> {
    let body = ty
        .strip_prefix('[')
        .and_then(|ty| ty.strip_suffix(']'))
        .context("Malformed IR array type")
        .map_err(BuildError::Anyhow)?;
    let (length, element) = body
        .split_once(" x ")
        .context("Missing IR array element type")
        .map_err(BuildError::Anyhow)?;
    Ok((length.parse()?, element))
}

pub(crate) fn scalar_size(ty: &str) -> BuildResult<u64> {
    if ty.starts_with('[') {
        let (count, element) = array_type(ty)?;
        return count
            .checked_mul(scalar_size(element)?)
            .context("IR array size overflow")
            .map_err(BuildError::Anyhow);
    }
    Ok(u64::from(Width::from_ir(ty)?.bits()).div_ceil(8))
}

fn parse_address(raw: &str, layout: Option<&Layout>) -> BuildResult<Address> {
    if let Some(arguments) = raw.strip_prefix("getelementptr ") {
        let array = arguments.strip_prefix("inbounds ").unwrap_or(arguments);
        let array = array
            .strip_prefix('(')
            .and_then(|inner| inner.strip_suffix(')'))
            .unwrap_or(array);
        if array.starts_with('[')
            && let Some(layout) = layout
            && array
                .split_once(", ")
                .is_some_and(|(ty, _)| ty.contains('%'))
        {
            return layout.address(arguments);
        }
        if array.starts_with('[') {
            let (ty, tail) = array
                .split_once(", ptr ")
                .context("Unclosed array address type")
                .map_err(BuildError::Anyhow)?;
            let (base, indices) = tail
                .split_once(", i64 0, ")
                .context("Unsupported array address indices")
                .map_err(BuildError::Anyhow)?;
            let mut element = ty;
            let mut offset = 0u64;
            let mut indices = indices.split(", ").peekable();
            while let Some(raw) = indices.next() {
                let (_, child) = array_type(element)?;
                let stride = scalar_size(child)?;
                let index = raw
                    .strip_prefix("i64 ")
                    .context("Unsupported array address index type")
                    .map_err(BuildError::Anyhow)?;
                if indices.peek().is_none() {
                    return Ok(Address::Indexed {
                        base: linked_operand(base, layout)?,
                        index: index.parse()?,
                        stride,
                        offset,
                    });
                }
                offset = index
                    .parse::<u64>()?
                    .checked_mul(stride)
                    .and_then(|delta| offset.checked_add(delta))
                    .context("Array address offset overflow")
                    .map_err(BuildError::Anyhow)?;
                element = child;
            }
            bail!("Missing array address index");
        }
        return layout
            .context("Missing structure layout")
            .map_err(BuildError::Anyhow)?
            .address(arguments);
    }
    if let Some(constant) = raw
        .strip_prefix("inttoptr (i64 ")
        .and_then(|rest| rest.strip_suffix(" to ptr)"))
    {
        return Ok(Address::Direct(constant.parse()?));
    }
    if raw == "@memblock" && layout.is_some() {
        return Ok(Address::Direct(Operand::Memblock));
    }
    Ok(Address::Direct(linked_operand(raw, layout)?))
}

fn parse_expression(raw: &str, layout: Option<&Layout>, boot: bool) -> BuildResult<Expression> {
    if let Some(load) = raw.strip_prefix("load ") {
        let (kind, load) = load
            .split_once(", ptr ")
            .context("Missing load type")
            .map_err(BuildError::Anyhow)?;
        let kind = kind.strip_prefix("volatile ").unwrap_or(kind);
        let (pointer, _) = load
            .rsplit_once(", align ")
            .context("Missing load alignment")
            .map_err(BuildError::Anyhow)?;
        let address = if boot && pointer.starts_with('@') {
            Address::Direct(linked_operand(pointer, layout)?)
        } else {
            parse_address(pointer, layout)?
        };
        return Ok(Expression::Load(Width::from_ir(kind)?, address));
    }
    const SEARCH: &str = "call fastcc i32 @memblock_search(ptr noundef nonnull ";
    if let Some(call) = raw.strip_prefix(SEARCH) {
        let (pointer, call) = call
            .rsplit_once(", i64 noundef ")
            .context("Missing search address")
            .map_err(BuildError::Anyhow)?;
        let (argument, _) = call
            .split_once(") #")
            .context("Unclosed search call")
            .map_err(BuildError::Anyhow)?;
        return Ok(Expression::Search(
            parse_address(pointer, layout)?,
            argument.parse()?,
        ));
    }
    if raw.starts_with("call fastcc i32 @memblock_double_array(") {
        // This lowering applies only before memblock_allow_resize.
        let call = parse_call(raw, None, layout)?;
        ensure!(
            call.arguments.len() == 3,
            "Unexpected memblock_double_array arguments"
        );
        return Ok(Expression::MemblockResizeBeforeEnabled);
    }
    if raw.starts_with("call fastcc i1 @should_skip_region(") {
        let call = parse_call(raw, None, layout)?;
        let [range_type, region, flags] = call
            .arguments
            .try_into()
            .ok()
            .context("Unexpected should_skip_region arguments")
            .map_err(BuildError::Anyhow)?;
        return Ok(Expression::SkipRegion(range_type, region, flags));
    }
    if let Some(compare) = raw.strip_prefix("icmp ") {
        for (operator, kind) in [
            ("eq ptr ", Comparison::Equal),
            ("ne ptr ", Comparison::Different),
            ("ugt ptr ", Comparison::UnsignedGreater),
            ("ult ptr ", Comparison::UnsignedLess),
        ] {
            if let Some(operands) = compare.strip_prefix(operator) {
                let (left, right) = operands
                    .split_once(", ")
                    .context("Missing pointer comparison operand")
                    .map_err(BuildError::Anyhow)?;
                return Ok(Expression::AddressCompare(
                    kind,
                    parse_address(left, layout)?,
                    parse_address(right, layout)?,
                ));
            }
        }
    }
    if let Some((condition, addresses)) = raw
        .strip_prefix("select i1 ")
        .and_then(|value| value.split_once(", ptr "))
    {
        let mut depth = 0usize;
        for (index, byte) in addresses.bytes().enumerate() {
            match byte {
                b'(' => depth += 1,
                b')' => {
                    depth = depth
                        .checked_sub(1)
                        .context("Unbalanced select address")
                        .map_err(BuildError::Anyhow)?
                }
                b',' if depth == 0 => {
                    let right = addresses[index..]
                        .strip_prefix(", ptr ")
                        .context("Missing select pointer operand")
                        .map_err(BuildError::Anyhow)?;
                    let left = &addresses[..index];
                    return Ok(Expression::SelectAddress(
                        condition.parse()?,
                        parse_address(left, layout)?,
                        parse_address(right, layout)?,
                    ));
                }
                _ => {}
            }
        }
        bail!("Missing right select pointer operand");
    }
    let terms: Vec<_> = raw.split_ascii_whitespace().collect();
    let expression = match terms.as_slice() {
        ["trunc", "i32" | "i64", value, "to", "i8"] => {
            Expression::Truncate(value.parse()?, Width::Byte)
        }
        ["trunc", "i32" | "i64", value, "to", "i16"] => {
            Expression::Truncate(value.parse()?, Width::Half)
        }
        ["trunc", "i32", value, "to", "i3"] => {
            Expression::Truncate(value.parse()?, Width::ThreeBits)
        }
        ["trunc", "i64", value, "to", "i32"] => Expression::Truncate(value.parse()?, Width::Word),
        ["sext", "i32", value, "to", "i64"] => Expression::SignExtend32(value.parse()?),
        ["sext", "i1", value, "to", "i64"] => {
            Expression::SignExtendBit(value.parse::<Operand>()?.narrow_constant(Width::Bit))
        }
        ["zext", "i32", value, "to", "i64"] | ["zext", "nneg", "i32", value, "to", "i64"] => {
            Expression::ZeroExtend32(value.parse()?)
        }
        ["zext", kind @ "i1", value, "to", "i8"]
        | [
            "zext",
            kind @ ("i1" | "i3" | "i8" | "i16"),
            value,
            "to",
            "i32",
        ]
        | ["zext", "nneg", kind @ "i16", value, "to", "i32"]
        | ["zext", kind @ "i16", value, "to", "i64"]
        | ["zext", "nneg", kind @ ("i8" | "i16"), value, "to", "i64"]
        | ["freeze", kind @ "i1", value] => Expression::Value(
            value
                .parse::<Operand>()?
                .narrow_constant(Width::from_ir(kind)?),
        ),
        ["freeze", "i32" | "i64", value]
        | ["ptrtoint", "ptr", value, "to", "i64"]
        | ["inttoptr", "i64", value, "to", "ptr"] => Expression::Value(value.parse()?),
        ["icmp", predicate, kind, left, right] => {
            let comparison = match *predicate {
                "eq" => Comparison::Equal,
                "ne" => Comparison::Different,
                "sgt" => Comparison::SignedGreater,
                "slt" => Comparison::SignedLess,
                "ugt" => Comparison::UnsignedGreater,
                "uge" => Comparison::UnsignedGreaterOrEqual,
                "ult" => Comparison::UnsignedLess,
                "ule" => Comparison::UnsignedLessOrEqual,
                _ => bail!("Unsupported integer predicate: {predicate}"),
            };
            Expression::Compare(
                comparison,
                Width::from_ir(kind)?,
                operand_before_comma(left)?,
                right.parse()?,
            )
        }
        ["add", "i64", left, right]
        | ["add", "nuw" | "nsw", "i64", left, right]
        | ["add", "nuw", "nsw", "i64", left, right] => {
            Expression::Add(Width::Quad, operand_before_comma(left)?, right.parse()?)
        }
        ["add", "i32", left, right]
        | ["add", "nuw" | "nsw", "i32", left, right]
        | ["add", "nuw", "nsw", "i32", left, right] => {
            Expression::Add(Width::Word, operand_before_comma(left)?, right.parse()?)
        }
        ["add", "i16", left, right] => {
            Expression::Add(Width::Half, operand_before_comma(left)?, right.parse()?)
        }
        [
            opcode @ ("sub" | "mul" | "xor" | "shl" | "lshr" | "ashr" | "and" | "or"),
            "i64",
            left,
            right,
        ]
        | [opcode @ "shl", "nsw", "i64", left, right]
        | [opcode @ "sub", "nsw", "i64", left, right]
        | [opcode @ "shl", "nuw", "i64", left, right]
        | [
            opcode @ ("sub" | "mul" | "shl"),
            "nuw",
            "nsw",
            "i64",
            left,
            right,
        ]
        | [opcode @ "ashr", "exact", "i64", left, right]
        | [opcode @ "lshr", "exact", "i64", left, right]
        | [opcode @ "or", "disjoint", "i64", left, right] => {
            let operation = match *opcode {
                "sub" => QuadBinary::Subtract,
                "mul" => QuadBinary::Multiply,
                "xor" => QuadBinary::Xor,
                "shl" => QuadBinary::ShiftLeft,
                "lshr" => QuadBinary::LogicalShiftRight,
                "ashr" => QuadBinary::ArithmeticShiftRight,
                "and" => QuadBinary::BitAnd,
                "or" => QuadBinary::BitOr,
                _ => bail!("Unsupported integer opcode: {opcode}"),
            };
            Expression::QuadBinary(operation, operand_before_comma(left)?, right.parse()?)
        }
        ["getelementptr", "i8,", "ptr", base, "i64", index] => {
            Expression::Pointer(Address::Indexed {
                base: operand_before_comma(base)?,
                index: index.parse()?,
                stride: 1,
                offset: 0,
            })
        }
        ["getelementptr", ..] => Expression::Pointer(parse_address(raw, layout)?),
        ["sdiv", "i32", left, "2"] => Expression::SignedHalf32(operand_before_comma(left)?),
        ["sdiv", "i64", left, divisor] => {
            let divisor = divisor.parse::<i64>()?;
            ensure!(divisor > 0, "Expected a positive constant signed divisor");
            Expression::SignedDiv64(operand_before_comma(left)?, divisor)
        }
        ["udiv", "i64", left, divisor] => {
            Expression::UnsignedDiv64(operand_before_comma(left)?, divisor.parse()?)
        }
        ["and", "i32", left, right] => {
            Expression::And32(operand_before_comma(left)?, right.parse()?)
        }
        [
            op @ ("and" | "or" | "xor" | "shl" | "lshr" | "sub"),
            kind @ ("i8" | "i16" | "i32"),
            left,
            right,
        ]
        | [op @ "sub", "nsw", kind @ "i32", left, right]
        | [op @ "lshr", "exact", kind @ "i32", left, right]
        | [op @ "shl", "nuw", "nsw", kind @ "i32", left, right]
        | [op @ "or", "disjoint", kind @ ("i16" | "i32"), left, right] => {
            let op = match *op {
                "and" => QuadBinary::BitAnd,
                "or" => QuadBinary::BitOr,
                "xor" => QuadBinary::Xor,
                "shl" => QuadBinary::ShiftLeft,
                "lshr" => QuadBinary::LogicalShiftRight,
                "sub" => QuadBinary::Subtract,
                _ => bail!("Unsupported integer opcode: {op}"),
            };
            Expression::NarrowBinary(
                Width::from_ir(kind)?,
                op,
                operand_before_comma(left)?,
                right.parse()?,
            )
        }
        [op @ ("or" | "and" | "xor"), "i1", left, right] => {
            let operation = match *op {
                "or" => QuadBinary::BitOr,
                "and" => QuadBinary::BitAnd,
                _ => QuadBinary::Xor,
            };
            Expression::QuadBinary(
                operation,
                operand_before_comma(left)?.narrow_constant(Width::Bit),
                right.parse::<Operand>()?.narrow_constant(Width::Bit),
            )
        }
        [
            "select",
            "i1",
            condition,
            kind @ ("i1" | "i32" | "i64" | "ptr"),
            yes,
            other,
            no,
        ] if kind == other => {
            let width = Width::from_ir(kind)?;
            let yes = yes
                .strip_suffix(',')
                .context("Missing separator in select")
                .map_err(BuildError::Anyhow)?;
            Expression::Select(
                operand_before_comma(condition)?,
                linked_operand(yes, layout)?.narrow_constant(width),
                linked_operand(no, layout)?.narrow_constant(width),
            )
        }
        ["call", "i64", "@llvm.uadd.sat.i64(i64", left, "i64", right] => {
            let right = right
                .strip_suffix(')')
                .context("Unclosed intrinsic call")
                .map_err(BuildError::Anyhow)?;
            Expression::SaturatingAdd(operand_before_comma(left)?, right.parse()?)
        }
        ["call", "i64", "@llvm.usub.sat.i64(i64", left, "i64", right] => {
            let right = right
                .strip_suffix(')')
                .context("Unclosed intrinsic call")
                .map_err(BuildError::Anyhow)?;
            Expression::SaturatingSub(operand_before_comma(left)?, right.parse()?)
        }
        ["call", "i32", "@llvm.smax.i32(i32", left, "i32", right] => {
            let right = right
                .strip_suffix(')')
                .context("Unclosed signed maximum intrinsic")
                .map_err(BuildError::Anyhow)?;
            Expression::SignedWordMax(operand_before_comma(left)?, right.parse()?)
        }
        [
            "call",
            "i64",
            intrinsic @ ("@llvm.umin.i64(i64" | "@llvm.umax.i64(i64" | "@llvm.smin.i64(i64"),
            left,
            "i64",
            right,
        ] => {
            let right = right
                .strip_suffix(')')
                .context("Unclosed intrinsic call")
                .map_err(BuildError::Anyhow)?;
            let op = match *intrinsic {
                "@llvm.umin.i64(i64" => QuadBinary::Min,
                "@llvm.smin.i64(i64" => QuadBinary::SignedMin,
                _ => QuadBinary::Max,
            };
            Expression::QuadBinary(op, operand_before_comma(left)?, right.parse()?)
        }
        ["call", "i32", "@llvm.umin.i32(i32", left, "i32", right] => {
            let right = right
                .strip_suffix(')')
                .context("Unclosed intrinsic call")
                .map_err(BuildError::Anyhow)?;
            Expression::WordMin(operand_before_comma(left)?, right.parse()?)
        }
        ["call", "i32", "@llvm.bswap.i32(i32", value] => {
            let value = value
                .strip_suffix(')')
                .context("Unclosed byte-swap call")
                .map_err(BuildError::Anyhow)?;
            Expression::ByteSwapWord(value.parse()?)
        }
        ["call", "i3", "@llvm.bitreverse.i3(i3", value] => {
            let value = value
                .strip_suffix(')')
                .context("Unclosed bit-reverse call")
                .map_err(BuildError::Anyhow)?;
            Expression::ReverseThreeBits(value.parse()?)
        }
        // The supported LL/SC operations lower result 0 to the value returned to C.
        ["extractvalue", "{", "i64,", "i64", "}", value, "0"]
        | ["extractvalue", "{", "i32,", "i32,", "i64", "}", value, "0"] => {
            Expression::Value(operand_before_comma(value)?)
        }
        _ => bail!("Unsupported IR expression: {raw}"),
    };
    Ok(expression)
}

fn parse_phi(target: Name, raw: &str, layout: Option<&Layout>) -> BuildResult<Phi> {
    let (kind, raw) = raw
        .split_once(' ')
        .context("Missing phi inputs")
        .map_err(BuildError::Anyhow)?;
    ensure!(
        matches!(kind, "ptr" | "i1" | "i8" | "i16" | "i32" | "i64"),
        "Unsupported phi type: {kind}"
    );
    let width = Width::from_ir(kind)?;
    let mut inputs = Vec::new();
    for input in raw.split(", [") {
        let input = input
            .trim_start_matches('[')
            .strip_suffix(']')
            .context("Unclosed phi input")
            .map_err(BuildError::Anyhow)?;
        let (value, predecessor) = input
            .split_once(',')
            .context("Missing phi predecessor")
            .map_err(BuildError::Anyhow)?;
        let (predecessor, value) = (
            Name::value(predecessor.trim())?,
            linked_operand(value.trim(), layout)?.narrow_constant(width),
        );
        if let Some((_, current)) = inputs.iter().find(|(existing, _)| *existing == predecessor) {
            ensure!(
                *current == value,
                "Inconsistent phi values for repeated switch edge"
            );
        } else {
            inputs.push((predecessor, value));
        }
    }
    Ok(Phi { target, inputs })
}

fn parse_terminator(line: &str, expected: &str) -> BuildResult<Terminator> {
    if line == "unreachable" {
        Ok(Terminator::Unreachable)
    } else if let Some(value) = line.strip_prefix("ret ") {
        if value == "void" && expected == "void" {
            return Ok(Terminator::Return(None));
        }
        let (kind, value) = value
            .split_once(' ')
            .context("Missing return value")
            .map_err(BuildError::Anyhow)?;
        ensure!(
            kind == expected && kind != "void",
            "Unexpected return type: {kind}"
        );
        let operand = value
            .parse::<Operand>()?
            .narrow_constant(Width::from_ir(kind)?);
        Ok(Terminator::Return(Some(operand)))
    } else if let Some(target) = line.strip_prefix("br label ") {
        Ok(Terminator::Jump(Name::value(target)?))
    } else if let Some(condition) = line.strip_prefix("br i1 ") {
        let targets: Vec<_> = condition.split(", label ").collect();
        let [condition, yes, no] = targets.as_slice() else {
            bail!("Unexpected conditional branch: {line}")
        };
        Ok(Terminator::Branch {
            condition: condition.parse()?,
            yes: Name::value(yes)?,
            no: Name::value(no)?,
        })
    } else {
        bail!("Unsupported IR instruction: {line}")
    }
}

struct OpenBlock {
    name: Name,
    phis: Vec<Phi>,
    instructions: Vec<Instruction>,
    end: Option<Terminator>,
}

pub(crate) fn linked_operand(raw: &str, layout: Option<&Layout>) -> BuildResult<Operand> {
    if let Some(name) = raw.strip_prefix('@') {
        let mut symbol = Name::label(name)?;
        if let Some(qualified) = layout.and_then(|layout| layout.qualified_symbol(name)) {
            symbol = Name(qualified);
        }
        Ok(Operand::Global(symbol))
    } else {
        raw.parse()
    }
}

fn parse_call(line: &str, result: Option<Name>, layout: Option<&Layout>) -> BuildResult<Call> {
    let line = line
        .strip_prefix("call ")
        .context("Missing call opcode")
        .map_err(BuildError::Anyhow)?;
    let (signature, callee, indirect) = if let Some((signature, rest)) = line.split_once(" @") {
        // An indirect call can also carry a global argument.
        if signature.contains(" %") {
            let (signature, rest) = line
                .split_once(" %")
                .context("Missing indirect callee")
                .map_err(BuildError::Anyhow)?;
            (signature, rest, true)
        } else {
            (signature, rest, false)
        }
    } else {
        let (signature, rest) = line
            .split_once(" %")
            .context("Missing callee")
            .map_err(BuildError::Anyhow)?;
        (signature, rest, true)
    };
    ensure!(
        matches!(
            (signature, result.is_some()),
            (
                "void" | "fastcc void" | "fastcc i32" | "fastcc i1" | "i32",
                false
            ) | (
                "i32 (ptr, ...)"
                    | "ptr"
                    | "i1"
                    | "i32"
                    | "i64"
                    | "fastcc i1"
                    | "fastcc i32"
                    | "fastcc i64"
                    | "fastcc ptr",
                true
            )
        ) || (result.is_some() && signature.starts_with("noalias ") && signature.ends_with(" ptr")),
        "Unsupported LLVM call type: {signature}"
    );
    let (target, suffix) = callee
        .split_once('(')
        .context("Missing call arguments")
        .map_err(BuildError::Anyhow)?;
    let mut values = Vec::new();
    for argument in super::syntax::arguments(suffix)? {
        let value = if let Some((_, address)) = argument.split_once("getelementptr ") {
            parse_address(&format!("getelementptr {address}"), layout)?
        } else {
            let mut terms = argument.split_ascii_whitespace();
            let kind = terms
                .next()
                .context("Missing call argument type")
                .map_err(BuildError::Anyhow)?;
            let token = terms
                .next_back()
                .context("Missing call argument")
                .map_err(BuildError::Anyhow)?;
            // In this non-NUMA build the source iterators never read the node argument.
            let operand = if token == "poison"
                && values.len() == 1
                && matches!(target, "__next_mem_range" | "__next_mem_range_rev")
            {
                Operand::Bits(u64::MAX)
            } else if token == "poison" && values.is_empty() && target == "rw_verify_area" {
                // This kernel's rw_verify_area never reads its read_write parameter.
                Operand::Bits(0)
            } else if token == "poison" && values.len() == 2 && target == "do_vmi_align_munmap" {
                // Linux declares this kernel's mm argument readnone.
                Operand::Bits(0)
            } else {
                linked_operand(token, layout)?
            };
            Address::Direct(match kind {
                "i1" | "i3" | "i8" | "i16" => operand.narrow_constant(Width::from_ir(kind)?),
                _ => operand,
            })
        };
        values.push(value);
    }
    Ok(Call {
        target: Name::label(target)?,
        arguments: values,
        result,
        indirect,
    })
}

fn parse_store(
    line: &str,
    layout: Option<&Layout>,
    allow_globals: bool,
) -> BuildResult<Instruction> {
    let line = line.strip_prefix("volatile ").unwrap_or(line);
    let (kind, store) = line
        .split_once(' ')
        .context("Missing store value")
        .map_err(BuildError::Anyhow)?;
    let (value, pointer) = store
        .split_once(", ptr ")
        .context("Missing store pointer")
        .map_err(BuildError::Anyhow)?;
    let (pointer, _) = pointer
        .rsplit_once(", align ")
        .context("Missing store alignment")
        .map_err(BuildError::Anyhow)?;
    let address = if allow_globals && pointer.starts_with('@') {
        Address::Direct(linked_operand(pointer, layout)?)
    } else {
        parse_address(pointer, layout)?
    };
    let value = if allow_globals {
        linked_operand(value, layout)?
    } else {
        value.parse()?
    };
    Ok(Instruction::Store(Width::from_ir(kind)?, address, value))
}

fn parse_switch(header: &str, reader: &mut impl BufRead) -> BuildResult<Terminator> {
    let (typed_value, default) = header
        .split_once(", label ")
        .context("Missing switch default")
        .map_err(BuildError::Anyhow)?;
    let (kind, value) = typed_value
        .split_once(' ')
        .context("Missing switch value")
        .map_err(BuildError::Anyhow)?;
    let value = value.parse()?;
    let width = Width::from_ir(kind)?;
    let default = Name::value(
        default
            .strip_suffix(" [")
            .context("Missing switch arm list")
            .map_err(BuildError::Anyhow)?,
    )?;
    let mut arms = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        ensure!(
            reader.read_line(&mut line)? != 0,
            "Unclosed switch arm list"
        );
        let line = line.trim();
        if line == "]" || line.starts_with("], !") {
            break;
        }
        let (typed_value, label) = line
            .split_once(", label ")
            .context("Malformed switch arm")
            .map_err(BuildError::Anyhow)?;
        let (ty, value) = typed_value
            .split_once(' ')
            .context("Missing switch case value")
            .map_err(BuildError::Anyhow)?;
        ensure!(ty == kind, "Switch case type differs from the scrutinee");
        arms.push((value.parse()?, Name::value(label)?));
    }
    Ok(Terminator::Switch {
        value,
        width,
        default,
        arms,
    })
}

fn parse_arm64_branch(line: &str, reader: &mut impl BufRead) -> BuildResult<Terminator> {
    let mut targets = String::new();
    reader.read_line(&mut targets)?;
    let targets = targets
        .trim()
        .strip_prefix("to label ")
        .context("Missing ARM64 branch targets")
        .map_err(BuildError::Anyhow)?;
    let (first, fallback) = targets
        .split_once(" [label ")
        .context("Missing ARM64 alternate target")
        .map_err(BuildError::Anyhow)?;
    let (second, _) = fallback
        .split_once(']')
        .context("Unclosed ARM64 branch target list")
        .map_err(BuildError::Anyhow)?;
    let (first, second) = (Name::value(first)?, Name::value(second)?);

    if line.contains("alt_cb_patch_nops") {
        let capability = if line.contains("\"i,!i\"(i64 43)") {
            Arm64Capability::Lse
        } else if line.contains("\"i,!i\"(i64 1)") {
            Arm64Capability::SystemCapabilitiesReady
        } else {
            bail!("Unsupported ARM64 alternative capability");
        };
        return Ok(Terminator::Arm64Alternative {
            capability,
            patched: first,
            original: second,
        });
    }
    if line.contains("__jump_table")
        && line.contains("\"i,!i\"(ptr getelementptr (i8, ptr @crng_is_ready, i64 1))")
    {
        return Ok(Terminator::StaticBranch {
            key: "crng_is_ready",
            enabled: first,
            disabled: second,
        });
    }
    if line.contains("__jump_table")
        && line.contains("\"i,!i\"(ptr nonnull @arm64_mismatched_32bit_el0)")
    {
        // static_branch_unlikely starts with a nop. Unlike the inverted
        // crng key above, the second successor is the enabled branch.
        return Ok(Terminator::StaticBranch {
            key: "arm64_mismatched_32bit_el0",
            enabled: second,
            disabled: first,
        });
    }
    let store = [
        ("sttr\\09${0:x}", Width::Quad),
        ("sttr\\09${0:w}", Width::Word),
        ("sttrh\\09${0:w}", Width::Half),
        ("sttrb\\09${0:w}", Width::Byte),
    ]
    .into_iter()
    .find(|(instruction, _)| {
        let prefix = format!("callbr void asm sideeffect \"1:\\09{instruction}, [$1]\\0A");
        line.starts_with(&prefix)
    });
    if let Some((_, width)) = store.filter(|_| line.contains("__ex_table")) {
        let (_, operands) = line
            .rsplit_once("\"rZ,r,!i\"(")
            .context("Unexpected ARM64 user-store constraints")
            .map_err(BuildError::Anyhow)?;
        let (operands, _) = operands
            .split_once(')')
            .context("Unclosed ARM64 user-store inputs")
            .map_err(BuildError::Anyhow)?;
        let (typed_data, address) = operands
            .split_once(", ptr ")
            .context("Missing ARM64 user-store address")
            .map_err(BuildError::Anyhow)?;
        let (kind, data) = typed_data
            .split_once(' ')
            .context("Missing ARM64 user-store data type")
            .map_err(BuildError::Anyhow)?;
        let input_width = Width::from_ir(kind)?;
        ensure!(
            input_width.bits() >= width.bits(),
            "ARM64 user-store operand is too narrow"
        );
        return Ok(Terminator::StoreToUser {
            width,
            address: address.parse()?,
            data: data.parse()?,
            success: first,
            fault: second,
        });
    }
    bail!("Unsupported ARM64 assembly branch");
}

fn parse_arm64_asm(line: &str, target: Option<Name>) -> BuildResult<Instruction> {
    if line.starts_with("call i64 asm \"mrs $0, tcr_el1\", \"=r\"()") {
        return Ok(Instruction::ReadRegister(
            target
                .context("Missing TCR_EL1 result")
                .map_err(BuildError::Anyhow)?,
            Register::TcrEl1,
        ));
    }
    if line.starts_with("call i64 asm \"mrs $0, sp_el0\", \"=r\"()") {
        return Ok(Instruction::ReadRegister(
            target
                .context("Missing SP_EL0 result")
                .map_err(BuildError::Anyhow)?,
            Register::SpEl0,
        ));
    }
    if line.starts_with("call { i64, i64, i32, i32 } asm sideeffect \"// ____PCPU_GPRS_BEGIN")
        && line.contains("ldxr")
        && line.contains("stxr")
        && line.contains("ldadd")
    {
        return Ok(Instruction::Call(Call {
            target: Name::label("percpu_counter_update")?,
            arguments: Vec::new(),
            result: None,
            indirect: false,
        }));
    }
    let (_, args) = line
        .rsplit_once("\"(")
        .context("Missing ARM64 assembly arguments")
        .map_err(BuildError::Anyhow)?;
    let (args, _) = args
        .rsplit_once(')')
        .context("Unclosed ARM64 assembly arguments")
        .map_err(BuildError::Anyhow)?;
    let parts = args.split(", ").collect::<Vec<_>>();
    let operand = |part: &str| {
        part.split_ascii_whitespace()
            .last()
            .context("Missing ARM64 assembly argument")
            .map_err(BuildError::Anyhow)?
            .parse()
    };
    let acquire = [
        (
            "call i32 asm sideeffect \"ldar ${0:w}, $1\", \"=r,*Q,~{memory}\"",
            Width::Word,
        ),
        (
            "call i64 asm sideeffect \"ldar $0, $1\", \"=r,*Q,~{memory}\"",
            Width::Quad,
        ),
    ];
    if let Some((_, width)) = acquire
        .into_iter()
        .find(|(prefix, _)| line.starts_with(prefix))
    {
        let [address] = parts.as_slice() else {
            bail!("Unsupported ARM64 acquire-load arguments")
        };
        return Ok(Instruction::Assign(
            target
                .context("Missing ARM64 acquire-load result")
                .map_err(BuildError::Anyhow)?,
            Expression::Load(width, Address::Direct(operand(address)?)),
        ));
    }
    if line.starts_with("call ptr asm sideeffect \"\\09bic\\09$0, $1, $2\\0A\", \"=r,r,i\"") {
        let [address, mask] = parts.as_slice() else {
            bail!("Unsupported bit clear argument layout")
        };
        return Ok(Instruction::UntagAddress(
            target
                .context("Missing bit clear result")
                .map_err(BuildError::Anyhow)?,
            operand(address)?,
            operand(mask)?,
        ));
    }
    if line.starts_with("call i64 asm sideeffect \"\\09cmp\\09$1, $2\\0A\\09sbc\\09$0, xzr, xzr\\0A\", \"=r,r,Ir,~{cc}\"") {
        let [index, bound] = parts.as_slice() else { bail!("Unsupported ARM64 bounds mask arguments") };
        return Ok(Instruction::Assign(
            target.context("Missing ARM64 bounds mask result").map_err(BuildError::Anyhow)?,
            Expression::BoundsMask(operand(index)?, operand(bound)?),
        ));
    }
    let fetch = if line
        .starts_with("call i64 asm sideeffect \".arch_extension lse\\0A\\09ldaddal\\09$2, $1, $0\"")
        || line.starts_with(
            "call i64 asm sideeffect \".arch_extension lse\\0A\\09ldadd\\09$2, $1, $0\"",
        )
        || line.starts_with(
            "call { i64, i64, i64 } asm sideeffect \"// atomic64_fetch_add_relaxed\\0A",
        ) {
        Some(AtomicFetch::AddReturnPrevious)
    } else if line.starts_with("call { i64, i64 } asm sideeffect \"// atomic64_add_return\\0A")
        && line.contains("\\09add\\09$0, $0, $3\\0A")
    {
        // Unlike LDADD, the LL/SC loop returns the sum in its first result.
        Some(AtomicFetch::AddReturnUpdated)
    } else if line.starts_with("call { i64, i64 } asm sideeffect \"// atomic64_sub_return\\0A") {
        Some(AtomicFetch::SubtractReturnUpdated)
    } else if line.starts_with(
        "call i32 asm sideeffect \".arch_extension lse\\0A\\09ldadd\\09${2:w}, ${1:w}, $0\"",
    ) || line.starts_with(
        "call i32 asm sideeffect \".arch_extension lse\\0A\\09ldaddl\\09${2:w}, ${1:w}, $0\"",
    ) || line
        .starts_with("call { i32, i32, i64 } asm sideeffect \"// atomic_fetch_add_relaxed\\0A")
    {
        Some(AtomicFetch::WordAddReturnPrevious)
    } else if line
        .starts_with("call { i32, i32, i64 } asm sideeffect \"// atomic_fetch_sub_release\\0A")
    {
        Some(AtomicFetch::WordSubtractReturnPrevious)
    } else {
        None
    };
    if let Some(fetch) = fetch {
        let [address, value, input] = parts.as_slice() else {
            bail!("Unsupported ARM64 atomic fetch argument layout")
        };
        let address = operand(address)?;
        ensure!(
            address == operand(input)?,
            "ARM64 atomic fetch uses different read and write addresses"
        );
        return Ok(Instruction::AtomicFetch(
            target
                .context("Missing ARM64 atomic fetch result")
                .map_err(BuildError::Anyhow)?,
            fetch,
            address,
            operand(value)?,
        ));
    }
    let (op, width) = if line.contains("\".arch_extension lse\\0A\\09stclr\\09$1, $0\\0A\"")
        || line.contains("\"// atomic64_andnot\\0A")
    {
        (AtomicOp::Clear, Width::Quad)
    } else if line.contains("\".arch_extension lse\\0A\\09stadd\\09${1:w}, $0\\0A\"")
        || line.contains("\"// atomic_add\\0A")
    {
        (AtomicOp::Add, Width::Word)
    } else {
        bail!("Unsupported ARM64 inline assembly: {line}");
    };
    let [address, value, input] = parts.as_slice() else {
        bail!("Unsupported ARM64 atomic argument layout")
    };
    let address = operand(address)?;
    ensure!(
        address == operand(input)?,
        "ARM64 atomic uses different read and write addresses"
    );
    // The LL/SC alternatives expose two scratch registers which have no SSA consumers here.
    Ok(Instruction::Atomic(op, width, address, operand(value)?))
}

impl OpenBlock {
    fn close(self) -> BuildResult<Block> {
        Ok(Block {
            end: self
                .end
                .with_context(|| format!("Missing terminator in {}", self.name))
                .map_err(BuildError::Anyhow)?,
            name: self.name,
            phis: self.phis,
            instructions: self.instructions,
        })
    }
}

impl Function {
    pub fn parse(
        reader: &mut impl BufRead,
        parameters: Vec<&str>,
        returns: &str,
        types: &[&str],
        layout: Option<&Layout>,
        mode: FunctionMode<'_>,
    ) -> BuildResult<Self> {
        let boot = matches!(mode, FunctionMode::Boot { .. } | FunctionMode::Arm64Elf);
        let arm64 = matches!(mode, FunctionMode::Arm64Elf);
        let stop_after_call = match mode {
            FunctionMode::Whole | FunctionMode::Arm64Elf => None,
            FunctionMode::Boot { through_call } => through_call,
        };
        ensure!(
            parameters.len() == types.len(),
            "Unexpected parameter count"
        );
        let parameters = parameters
            .into_iter()
            .zip(types)
            .map(|(parameter, &expected)| {
                let mut parts = parameter.split_ascii_whitespace();
                ensure!(
                    parts.next() == Some(expected),
                    "Unexpected parameter type: {parameter}"
                );
                Name::value(
                    parts
                        .last()
                        .context("Missing parameter name")
                        .map_err(BuildError::Anyhow)?,
                )
            })
            .collect::<BuildResult<_>>()?;

        let mut blocks = Vec::new();
        let mut current: Option<OpenBlock> = None;
        let mut line = String::new();
        loop {
            line.clear();
            ensure!(reader.read_line(&mut line)? != 0, "Unclosed function body");
            let line = line
                .split_once(';')
                .map_or(line.as_str(), |(head, _)| head)
                .trim();
            if line == "}" || line.ends_with(':') {
                if let Some(block) = current.take() {
                    blocks.push(block.close()?);
                }
                if line == "}" {
                    ensure!(stop_after_call.is_none(), "Boot boundary was not reached");
                    break;
                }
                let name = Name::label(line.trim_end_matches(':'))?;
                current = Some(OpenBlock {
                    name,
                    phis: Vec::new(),
                    instructions: Vec::new(),
                    end: None,
                });
            } else if !line.is_empty() {
                let block = current
                    .as_mut()
                    .context("Expected the first block label")
                    .map_err(BuildError::Anyhow)?;
                ensure!(block.end.is_none(), "Instructions after a terminator");
                let line = line.split_once(", !").map_or(line, |(head, _)| head);
                if let Some((name, expression)) = line.split_once(" = ") {
                    let target = Name::value(name)?;
                    if let Some(inputs) = expression.strip_prefix("phi ") {
                        ensure!(
                            block.instructions.is_empty(),
                            "Phi after a non-phi instruction"
                        );
                        block.phis.push(parse_phi(target, inputs, layout)?);
                    } else if (boot && expression == "alloca ptr, align 8")
                        || (layout.is_some() && expression == "alloca i64, align 8")
                    {
                        block.instructions.push(Instruction::AllocateWord(target));
                    } else if boot && expression.starts_with("alloca [") {
                        let (kind, align) = expression
                            .trim_start_matches("alloca ")
                            .split_once(", align ")
                            .context("Missing array stack alignment")
                            .map_err(BuildError::Anyhow)?;
                        block.instructions.push(Instruction::AllocateArray(
                            target,
                            usize::try_from(match layout {
                                Some(layout) => layout.size(kind)?,
                                None => scalar_size(kind)?,
                            })?,
                            align.parse()?,
                        ));
                    } else if arm64
                        && (expression.starts_with("alloca %struct.")
                            || expression.starts_with("alloca %union."))
                    {
                        let (structure, align) = expression
                            .trim_start_matches("alloca ")
                            .split_once(", align ")
                            .context("Missing ARM64 ELF stack alignment")
                            .map_err(BuildError::Anyhow)?;
                        let size = layout
                            .context("Missing ELF stack layout")
                            .map_err(BuildError::Anyhow)?
                            .size(structure)?;
                        block.instructions.push(Instruction::AllocateArray(
                            target,
                            usize::try_from(size)?,
                            align.parse()?,
                        ));
                    } else if arm64 && expression.starts_with("alloca i") {
                        let (kind, align) = expression
                            .trim_start_matches("alloca ")
                            .split_once(", align ")
                            .context("Missing ARM64 scalar stack alignment")
                            .map_err(BuildError::Anyhow)?;
                        block.instructions.push(Instruction::AllocateArray(
                            target,
                            usize::try_from(scalar_size(kind)?)?,
                            align.parse()?,
                        ));
                    } else if arm64
                        && expression.starts_with("call ")
                        && expression.contains(" asm ")
                    {
                        block
                            .instructions
                            .push(parse_arm64_asm(expression, Some(target))?);
                    } else if boot
                        && expression.starts_with("call ")
                        && !expression.contains(" @llvm.")
                    {
                        block.instructions.push(Instruction::Call(parse_call(
                            expression,
                            Some(target),
                            layout,
                        )?));
                    } else {
                        let parsed = parse_expression(expression, layout, boot)
                            .with_context(|| format!("Translating IR expression {expression}"))
                            .map_err(BuildError::Anyhow)?;
                        block.instructions.push(Instruction::Assign(target, parsed));
                    }
                } else if let Some(store) = line.strip_prefix("store ") {
                    block.instructions.push(parse_store(store, layout, boot)?);
                } else if let Some(header) = line.strip_prefix("switch ") {
                    block.end = Some(parse_switch(header, reader)?);
                } else if arm64 && line.starts_with("callbr void asm ") {
                    block.end = Some(parse_arm64_branch(line, reader)?);
                } else if arm64
                    && line.starts_with("call void asm sideeffect \"brk 0x800\", \"\"() ")
                {
                    let mut following = String::new();
                    reader.read_line(&mut following)?;
                    ensure!(
                        following.trim() == "unreachable",
                        "Expected unreachable after a kernel BUG"
                    );
                    block.end = Some(Terminator::KernelBug);
                } else if arm64 && line.starts_with("call void asm ") {
                    if line.starts_with("call void asm sideeffect \"dmb ishst\", \"~{memory}\"() ")
                        || line
                            .starts_with("call void asm sideeffect \"dmb ish\", \"~{memory}\"() ")
                        || line
                            .starts_with("call void asm sideeffect \"dmb ishld\", \"~{memory}\"() ")
                        || line.starts_with("call void asm sideeffect \"\", \"~{memory}\"() ")
                        || line.starts_with("call void asm sideeffect \"yield\", \"~{memory}\"() ")
                        || line
                            .starts_with("call void asm sideeffect \"hint #20\", \"~{memory}\"() ")
                    {
                        block.instructions.push(Instruction::CompilerBarrier);
                    } else {
                        block.instructions.push(parse_arm64_asm(line, None)?);
                    }
                } else if boot && line.starts_with("call ") {
                    let append =
                        if line.starts_with("call void asm sideeffect \"\", \"~{memory}\"() ") {
                            Instruction::CompilerBarrier
                        } else if line
                            .starts_with("call void asm sideeffect \"msr daifset, #3\", \"\"() ")
                        {
                            Instruction::MaskIrqAndFiq
                        } else {
                            Instruction::Call(parse_call(line, None, layout)?)
                        };
                    let reached = matches!(&append, Instruction::Call(call) if Some(call.target.as_str()) == stop_after_call);
                    block.instructions.push(append);
                    if reached {
                        block.end = Some(Terminator::Return(None));
                        blocks.push(
                            current
                                .take()
                                .context("Missing boot block")
                                .map_err(BuildError::Anyhow)?
                                .close()?,
                        );
                        break;
                    }
                } else if layout.is_some()
                    && line.starts_with("call void asm sideeffect \"brk 0x800\", \"\"() ")
                {
                    let mut following = String::new();
                    reader.read_line(&mut following)?;
                    ensure!(
                        following.trim() == "unreachable",
                        "Expected unreachable after a kernel BUG"
                    );
                    block.end = Some(Terminator::KernelBug);
                } else if layout.is_some()
                    && (line.starts_with("call fastcc void @")
                        || line.starts_with("call void @llvm.memmove.")
                        || line.starts_with("call void @__next_mem_range")
                        || line.starts_with("call void @llvm.lifetime."))
                {
                    block
                        .instructions
                        .push(Instruction::Call(parse_call(line, None, layout)?));
                } else {
                    block.end = Some(parse_terminator(line, returns)?);
                }
            }
        }
        let function = Self { parameters, blocks };
        function.validate()?;
        Ok(function)
    }

    fn validate(&self) -> BuildResult<()> {
        ensure!(!self.blocks.is_empty(), "Function has no entry block");
        let mut incoming = BTreeMap::new();
        for block in &self.blocks {
            ensure!(
                incoming.insert(&block.name, BTreeSet::new()).is_none(),
                "Duplicate block: {}",
                block.name
            );
        }
        for block in &self.blocks {
            let mut connect = |target: &Name| -> BuildResult<()> {
                incoming
                    .get_mut(target)
                    .with_context(|| format!("Missing target block: {target}"))
                    .map_err(BuildError::Anyhow)?
                    .insert(&block.name);
                Ok(())
            };
            match &block.end {
                Terminator::Jump(target) => connect(target)?,
                Terminator::Branch { yes, no, .. } => {
                    ensure!(yes != no, "Repeated conditional edge to {yes}");
                    connect(yes)?;
                    connect(no)?;
                }
                Terminator::Switch { default, arms, .. } => {
                    connect(default)?;
                    for (_, target) in arms {
                        connect(target)?;
                    }
                }
                Terminator::Arm64Alternative {
                    patched, original, ..
                } => {
                    connect(patched)?;
                    connect(original)?;
                }
                Terminator::StaticBranch {
                    enabled, disabled, ..
                } => {
                    connect(enabled)?;
                    connect(disabled)?;
                }
                Terminator::StoreToUser { success, fault, .. } => {
                    connect(success)?;
                    connect(fault)?;
                }
                Terminator::Return(_) | Terminator::Unreachable | Terminator::KernelBug => {}
            }
        }
        for block in &self.blocks {
            for phi in &block.phis {
                let inputs: BTreeSet<_> = phi.inputs.iter().map(|(source, _)| source).collect();
                ensure!(
                    inputs.len() == phi.inputs.len() && inputs == incoming[&block.name],
                    "Phi {} does not match incoming edges of {}",
                    phi.target,
                    block.name
                );
            }
        }
        Ok(())
    }
}
