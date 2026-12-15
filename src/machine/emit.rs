//! Translate the Kbuild executable sections. Keep the guest PC as the
//! continuation so that a task can resume at *any* instruction, even after
//! an interrupt. Identical Rust expressions share one body. Only the operands
//! differ between sites. Never embed guest bytes as Rust source text.
use super::decode::*;
use std::collections::HashMap;
#[cfg(kakuji_probe)]
use std::fmt::Write as _;
#[cfg(kakuji_probe)]
use std::fs;
#[cfg(kakuji_probe)]
use std::io;

#[cfg(any(kakuji_probe, test))]
#[path = "emit/loops.rs"]
mod loops;

#[cfg(any(kakuji_probe, test))]
#[path = "emit/paths.rs"]
mod paths;

// Templates read operands from the compact pool. Specialized paths emit
// the same operation with literal operands so rustc can fold the dispatch.
#[derive(Default)]
struct Operands<const LITERAL: bool>(Vec<u8>);

impl<const LITERAL: bool> Operands<LITERAL> {
    fn byte(&mut self, n: u8) -> String {
        if LITERAL {
            return format!("{n}u8");
        }
        let i = self.0.len();
        self.0.push(n);
        format!("a[{i}]")
    }
    fn number(&mut self, n: u64) -> String {
        if LITERAL {
            return format!("{n}u64");
        }
        let i = self.0.len();
        self.0.extend_from_slice(&n.to_le_bytes());
        format!("number(a,{i})")
    }
    fn signed(&mut self, n: i64) -> String {
        if LITERAL {
            return format!("{n}i64");
        }
        format!("{} as i64", self.number(n as u64))
    }
    fn reg(&mut self, r: Reg) -> String {
        if LITERAL {
            return match r {
                Reg::X(n) => format!("Reg::X({n})"),
                Reg::Zero => "Reg::Zero".into(),
                Reg::Sp => "Reg::Sp".into(),
            };
        }
        let n = match r {
            Reg::X(i) => i,
            Reg::Zero => 31,
            Reg::Sp => 32,
        };
        format!("reg({})", self.byte(n))
    }
    fn data(&mut self, d: DataReg) -> String {
        match d {
            DataReg::General(r) => format!("DataReg::General({})", self.reg(r)),
            DataReg::Vector(n) => format!("DataReg::Vector({})", self.byte(n)),
        }
    }
    fn operand(&mut self, x: Operand) -> String {
        match x {
            Operand::Immediate(v) => format!("Operand::Immediate({})", self.number(v)),
            Operand::Register(r) => format!("Operand::Register({})", self.reg(r)),
            Operand::Shifted(r, s, n) => format!(
                "Operand::Shifted({},{},u32::from({}))",
                self.reg(r),
                shift(s),
                self.byte(n as u8)
            ),
            Operand::Extended(r, w, s, n) => format!(
                "Operand::Extended({},{w},{s},u32::from({}))",
                self.reg(r),
                self.byte(n as u8)
            ),
        }
    }
    fn address(&mut self, x: Address) -> String {
        match x {
            Address::Literal(v) => format!("Address::Literal({})", self.signed(v)),
            Address::Offset(r, o) => {
                format!("Address::Offset({},{})", self.reg(r), self.operand(o))
            }
            Address::PreIndex(r, n) => {
                format!("Address::PreIndex({},{})", self.reg(r), self.signed(n))
            }
            Address::PostIndex(r, n) => {
                format!("Address::PostIndex({},{})", self.reg(r), self.signed(n))
            }
        }
    }
    fn branch(&mut self, x: Branch) -> String {
        match x {
            Branch::Direct(o, l) => format!("Branch::Direct({},{l})", self.signed(o)),
            Branch::Register(r, l) => format!("Branch::Register({},{l})", self.reg(r)),
            Branch::Condition(c, o) => {
                format!("Branch::Condition({},{})", self.byte(c), self.signed(o))
            }
            Branch::Compare(r, w, n, o) => format!(
                "Branch::Compare({},{},{n},{})",
                self.reg(r),
                width(w),
                self.signed(o)
            ),
            Branch::Bit(r, b, n, o) => format!(
                "Branch::Bit({},u32::from({}),{n},{})",
                self.reg(r),
                self.byte(b as u8),
                self.signed(o)
            ),
        }
    }
    fn operation(&mut self, op: Op) -> Option<String> {
        let v = match op {
            Op::Hint => "Hint".into(),
            Op::Illegal(_) => "Illegal(word)".into(),
            Op::Breakpoint(_) => "Breakpoint(word)".into(),
            Op::Supervisor => "Supervisor".into(),
            Op::Branch(x) => format!("Branch({})", self.branch(x)),
            Op::Transfer(x) => {
                let address = self.address(x.address);
                let first = self.data(x.first);
                let second = optional(x.second.map(|r| self.data(r)));
                let sign = optional(x.sign.map(width));
                format!(
                    "Transfer(Transfer{{address:{address},first:{first},second:{second},bytes:{},load:{},sign:{sign}}})",
                    x.bytes, x.load
                )
            }
            Op::Atomic(x) => {
                let mode = match x.mode {
                    AtomicMode::Read => "AtomicMode::Read".into(),
                    AtomicMode::Write => "AtomicMode::Write".into(),
                    AtomicMode::LoadExclusive => "AtomicMode::LoadExclusive".into(),
                    AtomicMode::StoreExclusive(r) => {
                        format!("AtomicMode::StoreExclusive({})", self.reg(r))
                    }
                };
                format!(
                    "Atomic(Atomic{{base:{},first:{},second:{},bytes:{},mode:{mode}}})",
                    self.reg(x.base),
                    self.reg(x.first),
                    optional(x.second.map(|r| self.reg(r))),
                    x.bytes
                )
            }
            Op::Address { dst, offset, page } => format!(
                "Address{{dst:{},offset:{},page:{page}}}",
                self.reg(dst),
                self.signed(offset)
            ),
            Op::Copy {
                dst,
                source,
                width: w,
            } => format!(
                "Copy{{dst:{},source:{},width:{}}}",
                self.reg(dst),
                self.reg(source),
                width(w)
            ),
            Op::Move {
                dst,
                value,
                shift,
                width: w,
                kind,
            } => {
                let k = match kind {
                    Move::Zero => "Zero",
                    Move::Keep => "Keep",
                    Move::Negate => "Negate",
                };
                format!(
                    "Move{{dst:{},value:{},shift:{shift},width:{},kind:Move::{k}}}",
                    self.reg(dst),
                    self.number(value),
                    width(w)
                )
            }
            Op::Add {
                dst,
                lhs,
                rhs,
                width: w,
                sub,
                flags,
                carry,
            } => format!(
                "Add{{dst:{},lhs:{},rhs:{},width:{},sub:{sub},flags:{flags},carry:{carry}}}",
                self.reg(dst),
                self.reg(lhs),
                self.operand(rhs),
                width(w)
            ),
            Op::Logic {
                dst,
                lhs,
                rhs,
                width: w,
                kind,
                invert,
            } => {
                let k = match kind {
                    Logic::And => "And",
                    Logic::Or => "Or",
                    Logic::Xor => "Xor",
                    Logic::Test => "Test",
                };
                format!(
                    "Logic{{dst:{},lhs:{},rhs:{},width:{},kind:Logic::{k},invert:{invert}}}",
                    self.reg(dst),
                    self.reg(lhs),
                    self.operand(rhs),
                    width(w)
                )
            }
            Op::Bitfield {
                dst,
                source,
                width: w,
                rotate,
                sign,
                keep,
                write_mask,
                top_mask,
            } => {
                let sign = optional(sign.map(|n| format!("u32::from({})", self.byte(n as u8))));
                format!(
                    "Bitfield{{dst:{},source:{},width:{},rotate:u32::from({}),sign:{sign},keep:{keep},write_mask:{},top_mask:{}}}",
                    self.reg(dst),
                    self.reg(source),
                    width(w),
                    self.byte(rotate as u8),
                    self.number(write_mask),
                    self.number(top_mask)
                )
            }
            Op::Extract {
                dst,
                first,
                second,
                lsb,
                width: w,
            } => format!(
                "Extract{{dst:{},first:{},second:{},lsb:u32::from({}),width:{}}}",
                self.reg(dst),
                self.reg(first),
                self.reg(second),
                self.byte(lsb as u8),
                width(w)
            ),
            Op::Compare {
                lhs,
                rhs,
                width: w,
                cond,
                nzcv,
                sub,
            } => format!(
                "Compare{{lhs:{},rhs:{},width:{},cond:{},nzcv:{} as u32,sub:{sub}}}",
                self.reg(lhs),
                self.operand(rhs),
                width(w),
                self.byte(cond),
                self.number(nzcv.into())
            ),
            Op::Select {
                dst,
                first,
                second,
                width: w,
                cond,
                invert,
                increment,
            } => format!(
                "Select{{dst:{},first:{},second:{},width:{},cond:{},invert:{invert},increment:{increment}}}",
                self.reg(dst),
                self.reg(first),
                self.reg(second),
                width(w),
                self.byte(cond)
            ),
            Op::Multiply {
                dst,
                first,
                second,
                add,
                width: w,
                sub,
                long,
            } => format!(
                "Multiply{{dst:{},first:{},second:{},add:{},width:{},sub:{sub},long:{long:?}}}",
                self.reg(dst),
                self.reg(first),
                self.reg(second),
                self.reg(add),
                width(w)
            ),
            Op::MultiplyHigh {
                dst,
                first,
                second,
                signed,
            } => format!(
                "MultiplyHigh{{dst:{},first:{},second:{},signed:{signed}}}",
                self.reg(dst),
                self.reg(first),
                self.reg(second)
            ),
            Op::Unary {
                dst,
                source,
                width: w,
                kind,
            } => {
                let k = match kind {
                    Unary::ReverseBits => "ReverseBits",
                    Unary::Reverse16 => "Reverse16",
                    Unary::Reverse32 => "Reverse32",
                    Unary::Reverse64 => "Reverse64",
                    Unary::LeadingZeros => "LeadingZeros",
                    Unary::LeadingSigns => "LeadingSigns",
                };
                format!(
                    "Unary{{dst:{},source:{},width:{},kind:Unary::{k}}}",
                    self.reg(dst),
                    self.reg(source),
                    width(w)
                )
            }
            Op::Binary {
                dst,
                first,
                second,
                width: w,
                kind,
            } => {
                let k = match kind {
                    Binary::Shift(s) => format!("Shift({})", shift(s)),
                    Binary::Divide(x) => format!("Divide({x})"),
                    Binary::Crc32 { bytes, castagnoli } => {
                        format!("Crc32{{bytes:{bytes},castagnoli:{castagnoli}}}")
                    }
                };
                format!(
                    "Binary{{dst:{},first:{},second:{},width:{},kind:Binary::{k}}}",
                    self.reg(dst),
                    self.reg(first),
                    self.reg(second),
                    width(w)
                )
            }
            Op::ZeroCacheLine(r) => format!("ZeroCacheLine({})", self.reg(r)),
            Op::CleanDataCache(r) => format!("CleanDataCache({})", self.reg(r)),
            Op::ClearExclusive => "ClearExclusive".into(),
            Op::System { gpr, system, read } => {
                let key = match system {
                    SystemReg::Tls => "Tls",
                    SystemReg::ReadOnlyTls => "ReadOnlyTls",
                    SystemReg::Flags => "Flags",
                    SystemReg::FpControl => "FpControl",
                    SystemReg::FpStatus => "FpStatus",
                    SystemReg::BlockZeroId => "BlockZeroId",
                    SystemReg::CacheType => "CacheType",
                    SystemReg::CounterFrequency => "CounterFrequency",
                    SystemReg::VirtualCounter => "VirtualCounter",
                };
                format!(
                    "System{{gpr:{},system:SystemReg::{key},read:{read}}}",
                    self.reg(gpr)
                )
            }
            // arm64 builds the ordinary kernel with -mgeneral-regs-only.
            Op::Vector(_) | Op::VectorTransfer(_) | Op::LaneTransfer(_) | Op::Float(_) => {
                return None;
            }
        };
        Some(format!("Op::{v}"))
    }
}

fn width(w: Width) -> &'static str {
    match w {
        Width::Double => "Width::Double",
        Width::Word => "Width::Word",
    }
}
fn shift(s: Shift) -> &'static str {
    match s {
        Shift::Left => "Shift::Left",
        Shift::Right => "Shift::Right",
        Shift::Signed => "Shift::Signed",
        Shift::Rotate => "Shift::Rotate",
    }
}
fn optional(v: Option<impl std::fmt::Display>) -> String {
    v.map_or_else(|| "None".into(), |s| format!("Some({s})"))
}

#[cfg(kakuji_probe)]
pub(super) fn generate(image: &[u8]) -> io::Result<()> {
    let mut loops = loops::Loops::default();
    let mut paths = paths::Paths::default();
    let mut entries = Vec::new();
    let mut representatives = Vec::new();
    let mut sites = 0;
    let mut pool = Vec::new();
    let mut kinds = HashMap::new();
    let mut words = HashMap::new();
    let mut source = String::from("fn translated(word:u32,id:u32,a:&[u8])->Op {match id {\n");
    let mut ends = 0;
    let mut skipped = 0;
    for line in fs::read_to_string("sections.txt")?.lines() {
        let mut fields = line.split_ascii_whitespace();
        let start =
            usize::from_str_radix(fields.next().expect("start"), 16).expect("section offset");
        let size = usize::from_str_radix(fields.next().expect("size"), 16).expect("section size");
        let end = start + size;
        if let Some(role) = fields.next() {
            paths.hint(start..end, role);
            continue;
        }
        assert!(end <= image.len() && start >= entries.len() && (start | size) & 3 == 0);
        loops.scan(start, &image[start..end]);
        entries.resize(start, 0);
        for b in image[start..end].chunks_exact(4) {
            let word = u32::from_le_bytes(b.try_into().expect("word"));
            let entry = words.entry(word).or_insert_with(|| {
                let mut args = Operands::<false>::default();
                let op = decode(word);
                if op.ends_block() {
                    ends += 1;
                }
                let Some(body) = args.operation(op) else {
                    return 0u32;
                };
                let new_id = kinds.len() + 1;
                let id = *kinds.entry(body.clone()).or_insert_with(|| {
                    representatives.push(word);
                    writeln!(source, "{new_id}=>{body},").expect("string write");
                    new_id
                });
                assert!(id < 1024 && pool.len() < (1 << 22));
                let code = (id << 22) | pool.len();
                pool.extend(args.0);
                code as u32
            });
            sites += 1;
            if *entry == 0 {
                skipped += 1;
            }
            entries.extend_from_slice(&entry.to_le_bytes());
        }
    }
    source.push_str("_=>unreachable!(\"unknown compiled instruction\")}}\n");
    writeln!(source, "const TEMPLATES:&[u32]=&{representatives:?};").expect("string write");
    loops.emit(&mut source);
    paths.emit(&mut source, image);
    eprintln!(
        "kernel translation: words={} unique={} control={} templates={} skipped={} index={} operands={} source={}",
        sites,
        words.len(),
        ends,
        kinds.len(),
        skipped,
        entries.len(),
        pool.len(),
        source.len()
    );
    fs::write("sites.bin", entries)?;
    fs::write("operands.bin", pool)?;
    fs::write("kernel.rs", source)
}

// Resolve Linux's run-time instruction patches against the exact same
// generated bodies as the immutable sites. No new host code is compiled.
#[cfg(kernel_translation)]
pub(super) fn bind(word: u32, templates: &[u32]) -> Option<(u32, [u8; 32])> {
    use std::sync::OnceLock;
    static IDS: OnceLock<HashMap<String, u32>> = OnceLock::new();
    let ids = IDS.get_or_init(|| {
        templates
            .iter()
            .enumerate()
            .map(|(i, &example)| {
                let body = Operands::<false>::default()
                    .operation(decode(example))
                    .expect("template");
                (body, i as u32 + 1)
            })
            .collect()
    });
    let mut args = Operands::<false>::default();
    let body = args.operation(decode(word))?;
    let mut bytes = [0; 32];
    bytes.get_mut(..args.0.len())?.copy_from_slice(&args.0);
    Some((*ids.get(&body)?, bytes))
}
