// Follow a forward guard and, at most, one direct call to a short leaf
// within the same linked section. Never follow indirect control flow.
// Only complete iterations commit; side exits restart at the loop head.
use super::super::super::decode::*;
use super::{arithmetic, register};
use std::fmt::Write as _;

#[derive(Default)]
struct Path {
    body: String,
    stores: usize,
    count: usize,
    guards: usize,
    leaf: Option<(usize, usize)>,
}

fn word(section: &[u8], pc: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*section.get(pc..)?.first_chunk()?))
}

impl Path {
    fn access(&mut self, transfer: Transfer) -> Option<()> {
        let Transfer {
            address: Address::Offset(base, Operand::Immediate(offset)),
            first: DataReg::General(reg),
            second: None,
            bytes: 8,
            load,
            sign: None,
        } = transfer
        else {
            return None;
        };
        let base = match base {
            Reg::Sp => "cpu.regs.sp".to_string(),
            b => register(b)?,
        };
        let value = register(reg)?;
        let mode = if load { "Read" } else { "Write" };
        writeln!(self.body,
            "let Some(addr)=cpu.loop_word({base}.wrapping_add({offset}),Access::{mode}) else {{break;}};"
        ).expect("string write");
        if load {
            if reg == Reg::Zero {
                return None;
            }
            self.body.push_str("let v=");
            for i in (0..self.stores).rev() {
                write!(self.body, "if a{i}==addr {{v{i}}} else ").expect("string write");
            }
            self.body
                .push_str("{let Some(t)=cpu.loop_read_word(addr) else {break;};t};");
            writeln!(self.body, "{value}=v;").expect("string write");
        } else {
            let n = self.stores;
            writeln!(self.body, "let a{n}=addr; let v{n}={value};").expect("string write");
            self.stores += 1;
        }
        Some(())
    }

    fn instruction(&mut self, op: Op, raw: u32) -> Option<()> {
        match op {
            Op::Logic {
                dst: Reg::X(dst),
                lhs,
                rhs,
                width,
                kind: kind @ (Logic::And | Logic::Or),
                invert: false,
            } => {
                let left = register(lhs)?;
                let right = match rhs {
                    Operand::Register(r) => register(r)?,
                    Operand::Shifted(r, Shift::Left, n) => format!("{}<<{n}", register(r)?),
                    Operand::Immediate(n) => format!("{n}u64"),
                    _ => return None,
                };
                let operation = if matches!(kind, Logic::And) { "&" } else { "|" };
                writeln!(
                    self.body,
                    "x[{dst}]=({left} {operation} ({right})) & {};",
                    width.mask()
                )
                .expect("string write");
            }
            Op::Move {
                dst: Reg::X(dst),
                value,
                shift,
                width,
                kind: Move::Zero,
            } => {
                writeln!(
                    self.body,
                    "x[{dst}]={}u64;",
                    (value << shift) & width.mask()
                )
                .expect("string write");
            }
            Op::Hint if raw == 0xd503_201f => {}
            _ => arithmetic(&mut self.body, op)?,
        }
        Some(())
    }

    fn guard(&mut self, pc: usize, branch: Branch, end: usize) -> Option<usize> {
        let (reg, mask, nz, delta) = match branch {
            Branch::Compare(reg, w, nz, d) => (reg, w.mask(), nz, d),
            Branch::Bit(reg, bit, nz, d) => (reg, 1u64 << bit, nz, d),
            _ => return None,
        };
        if delta <= 0 {
            return None;
        }
        let target = pc.checked_add(delta as usize)?;
        let takes = target <= end;
        let expected = nz == takes;
        writeln!(
            self.body,
            "if ({} & {mask}u64 != 0) != {expected} {{break;}}",
            register(reg)?
        )
        .expect("string write");
        self.guards += 1;
        Some(if takes { target } else { pc + 4 })
    }

    fn call(
        &mut self,
        section: &[u8],
        start: usize,
        head: usize,
        pc: usize,
        delta: i64,
    ) -> Option<()> {
        if self.leaf.is_some() {
            return None;
        }
        let target = pc.checked_add_signed(delta as isize)?;
        let mut pos = target;
        writeln!(
            self.body,
            "let link=_pc.wrapping_add({}); x[30]=link;",
            pc - head + 4
        )
        .expect("string write");
        for _ in 0..8 {
            if pos - target >= 128 || (start + pos) >> 12 != (start + target) >> 12 {
                return None;
            }
            let raw = word(section, pos)?;
            self.count += 1;
            match decode(raw) {
                Op::Branch(Branch::Register(Reg::X(30), false)) if raw == 0xd65f03c0 => {
                    self.body.push_str("if x[30]!=link {break;}\n");
                    self.leaf = Some((target, pos - target + 4));
                    return Some(());
                }
                Op::Branch(branch) => {
                    pos = self.guard(pos, branch, target + 124)?;
                    continue;
                }
                op => self.instruction(op, raw)?,
            }
            pos += 4;
        }
        None
    }
}

pub(super) fn lower(
    section: &[u8],
    start: usize,
    head: usize,
    end: usize,
    condition: u8,
) -> Option<String> {
    let mut path = Path::default();
    let mut pos = head;
    while pos < end {
        let raw = word(section, pos)?;
        path.count += 1;
        match decode(raw) {
            Op::Transfer(t) => path.access(t)?,
            Op::Branch(Branch::Direct(offset, true)) => {
                path.call(section, start, head, pos, offset)?
            }
            Op::Branch(branch) => {
                pos = path.guard(pos, branch, end)?;
                continue;
            }
            op => path.instruction(op, raw)?,
        }
        pos += 4;
    }
    if path.guards == 0 || !(2..=4).contains(&path.stores) {
        return None;
    }
    let count = path.count + 1;
    let len = end - head + 4;
    let mut body =
        format!("if budget < {count} || !cpu.original_code(PA,{len}) {{return (0,0);}}\n");
    if let Some((target, bytes)) = path.leaf {
        let offset = target as i64 - head as i64;
        writeln!(
            body,
            "let callee=ENTRY+{};
            if cpu.page_hit(_pc.wrapping_add_signed({offset}),Access::Execute)!=Some(callee) ||
            !cpu.original_code(callee,{bytes}) {{return (0,0);}}",
            start + target
        )
        .expect("string write");
    } else {
        body.push_str("let callee=PA;\n");
    }
    let writes = (0..path.stores)
        .map(|i| format!("(a{i},v{i})"))
        .collect::<Vec<_>>()
        .join(",");
    writeln!(
        body,
        "let mut retired=0;
        while budget-retired>={count} {{
            let mut x=cpu.regs.x; let _nzcv=cpu.regs.nzcv;
            {}
            if !cpu.loop_commit([{writes}], PA, callee) {{break;}}
            cpu.regs.x=x;
            cpu.regs.nzcv=_nzcv;
            retired+={count};
            if !condition_holds(_nzcv,{condition}) {{return (retired,{len});}}
        }}
        (retired,0)",
        path.body
    )
    .expect("string write");
    Some(body)
}
