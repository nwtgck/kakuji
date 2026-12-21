//! Lower short counted store loops to straight-line Rust inside a bounded
//! loop. No symbols, addresses or register assignments are assumed. Reject
//! the entire candidate if any operation cannot be staged before commit.
use super::super::decode::*;
use std::fmt::Write as _;

#[path = "loops/guarded.rs"]
mod guarded;

#[derive(Default)]
pub(super) struct Loops {
    bodies: Vec<(usize, String)>,
}

impl Loops {
    pub(super) fn scan(&mut self, start: usize, section: &[u8]) {
        for (i, word) in section.as_chunks::<4>().0.iter().enumerate() {
            let word = u32::from_le_bytes(*word);
            // Negative B.cond. Avoid decoding the entire image a second time.
            if word & 0xff80_0010 != 0x5480_0000 {
                continue;
            }
            let Op::Branch(Branch::Condition(cond, delta)) = decode(word) else {
                continue;
            };
            let end = i * 4;
            let Some(head) = end.checked_add_signed(delta as isize) else {
                continue;
            };
            if end - head >= 32 * 4 || (start + head) >> 12 != (start + end) >> 12 {
                continue;
            }
            let ops: Vec<_> = section[head..end]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|word| decode(u32::from_le_bytes(*word)))
                .collect();
            if let Some(body) =
                lower(&ops, cond).or_else(|| guarded::lower(section, start, head, end, cond))
            {
                // Several back edges may share the same entry point.
                if !self.bodies.iter().any(|(pc, _)| *pc == start + head) {
                    self.bodies.push((start + head, body));
                }
            }
        }
    }

    pub(super) fn emit(self, source: &mut String) {
        eprintln!(
            "kernel translation: {} bounded store loops",
            self.bodies.len()
        );
        source.push_str(
            "#[cfg(not(kakuji_probe))]\n#[inline(always)]\n\
            pub(super) fn run_loop(cpu:&mut Interpreter,pa:u64,pc:u64,budget:u64)->(u64,u64){\n\
            match pa.wrapping_sub(ENTRY) {\n",
        );
        for (offset, _) in &self.bodies {
            writeln!(source, "{offset} => kernel_loop_{offset}(cpu,pc,budget),")
                .expect("string write");
        }
        source.push_str("_ => (0,0)}}\n");
        let heads: Vec<_> = self.bodies.iter().map(|(offset, _)| *offset).collect();
        writeln!(
            source,
            "#[cfg(not(kakuji_probe))]\n\
            pub(super) fn loop_head(pa:u64)->bool{{{heads:?}.contains(&pa.wrapping_sub(ENTRY))}}"
        )
        .expect("string write");
        for (offset, body) in self.bodies {
            writeln!(source, "#[cfg(not(kakuji_probe))]\n#[inline(never)]\n\
                fn kernel_loop_{offset}(cpu:&mut Interpreter,_pc:u64,budget:u64)->(u64,u64){{\nconst PA:u64=ENTRY+{offset};\n{body}}}").expect("string write");
        }
    }
}

fn store(op: &Op) -> bool {
    matches!(
        op,
        Op::Transfer(Transfer { load: false, .. }) | Op::ZeroCacheLine(_)
    )
}

fn lower(ops: &[Op], cond: u8) -> Option<String> {
    // A read-modify-write pass can also amortize translation with two
    // stores. The load is staged before either write becomes visible.
    let first = ops.iter().position(store)?;
    let minimum = if matches!(ops.first(), Some(Op::Transfer(Transfer { load: true, .. }))) {
        2
    } else {
        4
    };
    if !matches!(ops[first], Op::ZeroCacheLine(_))
        && ops.iter().filter(|op| store(op)).count() < minimum
    {
        return None;
    }
    let end = ops
        .iter()
        .rposition(|op| matches!(op, Op::Transfer(_) | Op::ZeroCacheLine(_)))?
        + 1;
    // Budget for the longest path, including the back edge. A branch
    // that skips a store retires one less instruction on that iteration.
    let count = ops.len() + 1;
    let len = count * 4;
    let mut body = format!(
        "if budget < {count} || !cpu.original_code(PA,{len}) {{return (0,0);}}\n\
        let mut retired = 0;\nwhile budget-retired >= {count} {{\n\
        let mut x = cpu.regs.x;\nlet _nzcv = cpu.regs.nzcv;\n"
    );
    for &op in &ops[..first] {
        match op {
            Op::Transfer(Transfer {
                address: Address::Offset(Reg::X(base), Operand::Immediate(offset)),
                first: DataReg::General(Reg::X(dst)),
                second: None,
                bytes: 8,
                load: true,
                sign: None,
            }) => writeln!(
                body,
                "let Some(value)=cpu.loop_load(x[{base}].wrapping_add({offset})) else {{break;}};\nx[{dst}]=value;"
            ).expect("string write"),
            _ => arithmetic(&mut body, op)?,
        }
    }
    let transfers = &ops[first..end];
    let mut tail = &ops[end..];
    let skipped = if let [Op::ZeroCacheLine(Reg::X(base))] = transfers {
        writeln!(
            body,
            "let Some(out)=cpu.loop_output::<64>(x[{base}] & !63,PA) else {{break;}}; out.fill(0);"
        )
        .expect("string write");
        0
    } else if transfers
        .iter()
        .any(|op| matches!(op, Op::Transfer(Transfer { load: true, .. })))
    {
        paired_transfers(&mut body, transfers)?;
        0
    } else if let [test, Op::Branch(Branch::Condition(cc, delta)), rest @ ..] = tail
        && *delta >= 4 * (rest.len() as i64 + 2)
        && matches!(
            test,
            Op::Logic {
                dst: Reg::Zero,
                kind: Logic::Test,
                ..
            } | Op::Add {
                dst: Reg::Zero,
                flags: true,
                ..
            }
        )
    {
        // A store-only sequence leaves registers untouched. Evaluate a
        // following test before the writes so a side exit can retry this
        // iteration with no effects. Keep the old flags for conditional
        // stores, then use the test flags for the remaining instructions.
        body.push_str("let _guard_flags={\n");
        arithmetic(&mut body, *test)?;
        writeln!(body, "if condition_holds(_nzcv,{cc}) {{break;}} _nzcv}};").expect("string write");
        let count = stores(&mut body, transfers)?;
        body.push_str("let _nzcv=_guard_flags;\n");
        tail = rest;
        count
    } else {
        stores(&mut body, transfers)?
    };
    for &op in tail {
        arithmetic(&mut body, op)?;
    }
    let fixed = count - skipped;
    writeln!(
        body,
        "cpu.regs.x=x; cpu.regs.nzcv=_nzcv; retired+={fixed};\n\
        if !condition_holds(_nzcv,{cond}) {{return (retired,{len});}}\n}}\n(retired,0)"
    )
    .expect("string write");
    Some(body)
}

fn register(reg: Reg) -> Option<String> {
    match reg {
        Reg::Zero => Some("0u64".into()),
        Reg::X(i) => Some(format!("x[{i}]")),
        Reg::Sp => None,
    }
}

fn arithmetic(body: &mut String, op: Op) -> Option<()> {
    match op {
        Op::Add {
            dst,
            lhs,
            rhs,
            width,
            sub,
            flags,
            carry: false,
        } => {
            let left = register(lhs)?;
            let right = match rhs {
                Operand::Immediate(v) => format!("{v}u64"),
                Operand::Register(r) => register(r)?,
                Operand::Shifted(r, Shift::Left, n) => format!("{} << {n}", register(r)?),
                _ => return None,
            };
            if flags {
                if !sub {
                    return None;
                }
                let shift = 64 - width.bits();
                writeln!(
                    body,
                    "let _nzcv=compact::comparison::<{shift}>({left},{right});"
                )
                .expect("string write");
            }
            if dst != Reg::Zero {
                let method = if sub { "wrapping_sub" } else { "wrapping_add" };
                writeln!(
                    body,
                    "{}={left}.{method}({right}) & {};",
                    register(dst)?,
                    width.mask()
                )
                .expect("string write");
            }
        }
        Op::Logic {
            dst: Reg::X(dst),
            lhs: Reg::X(src),
            rhs: Operand::Immediate(mask),
            width: Width::Double,
            kind: Logic::And,
            invert: false,
        } => {
            writeln!(body, "x[{dst}]=x[{src}] & {mask};").expect("string write");
        }
        Op::Logic {
            dst: Reg::Zero,
            lhs: Reg::X(r),
            rhs: Operand::Immediate(mask),
            width: Width::Double,
            kind: Logic::Test,
            invert: false,
        } => {
            writeln!(
                body,
                "let _nzcv=Interpreter::nz_flags(x[{r}] & {mask},Width::Double);"
            )
            .expect("string write");
        }
        Op::Bitfield {
            dst: Reg::X(dst),
            source,
            width: Width::Double,
            rotate,
            sign,
            keep: false,
            write_mask,
            top_mask,
        } => {
            let input = register(source)?;
            let top = match sign {
                Some(bit) => format!("0u64.wrapping_sub(({input} >> {bit}) & 1) & {}", !top_mask),
                None => "0u64".into(),
            };
            writeln!(
                body,
                "x[{dst}]=({top}) | ({input}.rotate_right({rotate}) & {});",
                write_mask & top_mask
            )
            .expect("string write");
        }
        _ => return None,
    }
    Some(())
}

// A software-pipelined copy stores the previous data before loading the
// next chunk. Require two contiguous streams with invariant bases. The
// physical pages must be distinct before any read can move ahead of a store.
fn paired_transfers(body: &mut String, ops: &[Op]) -> Option<()> {
    let mut streams = [None; 2];
    let mut loaded = [false; 31];
    let mut steps = String::new();
    for (i, &op) in ops.iter().enumerate() {
        let Op::Transfer(Transfer {
            address: Address::Offset(Reg::X(base), Operand::Immediate(offset)),
            first: DataReg::General(Reg::X(a)),
            second: Some(DataReg::General(Reg::X(b))),
            bytes: 8,
            load,
            sign: None,
        }) = op
        else {
            return None;
        };
        let pos = (i / 2) * 16;
        let stream = (base, offset.wrapping_sub(pos as u64));
        if load != (i % 2 == 1)
            || loaded[base as usize]
            || *streams[i % 2].get_or_insert(stream) != stream
        {
            return None;
        }
        for (r, off) in [(a, pos), (b, pos + 8)] {
            if load {
                loaded[r as usize] = true;
                writeln!(steps, "x[{r}]=u64::from_le_bytes(input[{}]);", off / 8)
                    .expect("string write");
            } else {
                writeln!(steps, "out[{}]=x[{r}].to_le_bytes();", off / 8).expect("string write");
            }
        }
    }
    if !ops.len().is_multiple_of(2) {
        return None;
    }
    let [Some((dst, d)), Some((src, s))] = streams else {
        return None;
    };
    let size = ops.len() * 8;
    writeln!(
        body,
        "let Some((input,out))=cpu.loop_copy::<{size}>(x[{src}].wrapping_add({s}),\
        x[{dst}].wrapping_add({d}),PA) else {{break;}};\n\
        let input=input.as_chunks::<8>().0; let out=out.as_chunks_mut::<8>().0;\n{steps}"
    )
    .expect("string write");
    Some(())
}

// All stores must share an unchanged base. A forward conditional branch
// may skip a single store. Preserve overlaps, including partial overwrites.
fn stores(body: &mut String, ops: &[Op]) -> Option<usize> {
    let mut base = None;
    let mut low = u64::MAX;
    let mut high = 0;
    let mut skipped = 0;
    for (i, &op) in ops.iter().enumerate() {
        match op {
            Op::Transfer(Transfer {
                address: Address::Offset(Reg::X(r), Operand::Immediate(offset)),
                bytes,
                second,
                load: false,
                ..
            }) if matches!(bytes, 1 | 2 | 4 | 8) => {
                if *base.get_or_insert(r) != r {
                    return None;
                }
                low = low.min(offset);
                let len = u64::from(bytes) * if second.is_some() { 2 } else { 1 };
                high = high.max(offset.checked_add(len)?);
            }
            Op::Branch(Branch::Condition(_, 8)) if ops.get(i + 1).is_some_and(store) => {
                skipped += 1
            }
            _ => return None,
        }
    }
    let size = high - low;
    if size > 4096 {
        return None;
    }
    writeln!(
        body,
        "let Some(out)=cpu.loop_output::<{size}>(x[{}].wrapping_add({low}),PA) else {{break;}};",
        base?
    )
    .expect("string write");
    let mut conditional = false;
    for &op in ops {
        match op {
            Op::Branch(Branch::Condition(cond, 8)) => {
                writeln!(body, "if !condition_holds(_nzcv,{cond}) {{ retired+=1;")
                    .expect("string write");
                conditional = true;
            }
            Op::Transfer(Transfer {
                address: Address::Offset(_, Operand::Immediate(offset)),
                first,
                second,
                bytes,
                ..
            }) => {
                let mut start = offset - low;
                for data in [Some(first), second].into_iter().flatten() {
                    let DataReg::General(reg) = data else {
                        return None;
                    };
                    let end = start + u64::from(bytes);
                    writeln!(
                        body,
                        "out[{start}..{end}].copy_from_slice(&{}.to_le_bytes()[..{bytes}]);",
                        register(reg)?
                    )
                    .expect("string write");
                    start = end;
                }
                if conditional {
                    body.push_str("}\n");
                    conditional = false;
                }
            }
            _ => return None,
        }
    }
    Some(skipped)
}

#[cfg(test)]
mod test {
    use super::*;

    // Four STRs to consecutive doublewords and B.NE to the first store.
    const WORDS: [u32; 5] = [0xf9000020, 0xf9000420, 0xf9000820, 0xf9000c20, 0x54ffff81];

    fn scan(start: usize, words: &[u32]) -> Loops {
        let mut loops = Loops::default();
        let section: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        loops.scan(start, &section);
        loops
    }

    #[test]
    fn loops_follow_the_linked_section_and_stay_within_one_page() {
        let loops = scan(4096 - 20, &WORDS);
        assert_eq!(loops.bodies.len(), 1);
        assert_eq!(loops.bodies[0].0, 4096 - 20);
        let mut source = String::new();
        loops.emit(&mut source);
        assert!(source.contains("loop_output::<32>"));
        assert!(scan(4096 - 16, &WORDS).bodies.is_empty());
        assert!(scan(4096, &WORDS[1..]).bodies.is_empty());
    }

    #[test]
    fn reject_a_second_store_base_or_an_unmodeled_side_effect() {
        let mut words = WORDS;
        words[1] |= 1 << 6; // STR X0, [X3, #8]
        assert!(scan(0, &words).bodies.is_empty());
        let mut words = WORDS.to_vec();
        words.insert(2, 0xd503207f); // WFI
        words[5] = 0x54ffff61;
        assert!(scan(0, &words).bodies.is_empty());
    }

    #[test]
    fn cache_line_clear_keeps_the_register_stride_and_signed_branch() {
        // DC ZVA, ADD, SUBS, B.GE
        let words = [0xd50b7426, 0x8b0500c6, 0xeb050042, 0x54ffffaa];
        let loops = scan(0, &words);
        let body = &loops.bodies[0].1;
        assert!(body.contains("loop_output::<64>(x[6] & !63"));
        assert!(body.contains("x[6].wrapping_add(x[5])"));
        assert!(body.contains("condition_holds(_nzcv,10)"));
        assert!(scan(4096 - 12, &words).bodies.is_empty());
    }

    #[test]
    fn guarded_paths_check_the_selected_instructions_and_leaf() {
        // STR, CBZ over WFI, STR, BL, B.NE. The leaf is MOV, RET.
        let words = [
            0xf9000020, 0xb4000042, 0xd503207f, 0xf9000420, 0x94000003, 0x54ffff61, 0, 0xd2800020,
            0xd65f03c0,
        ];
        let loops = scan(0, &words);
        assert_eq!(loops.bodies.len(), 1);
        let body = &loops.bodies[0].1;
        assert!(body.contains("original_code(PA,24)"));
        assert!(body.contains("original_code(callee,8)"));
        assert!(body.contains("Access::Execute"));
        assert!(body.contains("retired+=7"));
        assert!(scan(4096 - 32, &words).bodies.is_empty()); // Leaf crosses a page.
        for (i, replacement) in [
            (1, 0xb4000022), // WFI now on selected path.
            (3, 0xb9000420), // Narrow, potentially overlapping store.
            (4, 0x94000010), // Outside section.
            (4, 0xd63f0000), // Indirect call.
            (7, 0xd503207f), // Side effect in the leaf.
            (8, 0xd65f03a0), // RET X29.
        ] {
            let mut changed = words;
            changed[i] = replacement;
            assert!(scan(0, &changed).bodies.is_empty(), "word {i}");
        }
    }

    #[test]
    fn a_post_store_test_can_exit_without_retiring_part_of_an_iteration() {
        // Four STR, TST X0,#255, B.EQ past the loop, B.NE to the first STR.
        let words = [
            WORDS[0], WORDS[1], WORDS[2], WORDS[3], 0xf2401c1f, 0x54000040, 0x54ffff41,
        ];
        let loops = scan(0, &words);
        let body = &loops.bodies[0].1;
        assert!(
            body.find("if condition_holds(_nzcv,0) {break;}").unwrap()
                < body.find("loop_output::<32>").unwrap()
        );
        assert!(body.contains("retired+=7"));
        for (i, replacement) in [
            (4, 0xf2401c00), // ANDS writes the source of the stores.
            (5, 0x54000020), // The target is inside the loop.
            (2, 0xf9400820), // A load changes the test operand.
        ] {
            let mut changed = words;
            changed[i] = replacement;
            assert!(scan(0, &changed).bodies.is_empty());
        }
    }

    #[test]
    fn only_one_guarded_body_per_head() {
        let words = [
            0xf9000020, 0xf9000420, 0xb4000062, 0xd503201f, 0x54ffff81, 0x54ffff61,
        ];
        assert_eq!(scan(0, &words).bodies.len(), 1);
    }

    #[test]
    fn a_masked_load_can_feed_two_stores_in_a_counted_loop() {
        // LDR, SUBS, AND (immediate), STR, STR, ADD, B.NE
        let words = [
            0xf940014b, 0x71000529, 0x9272f96b, 0xf900014b, 0xb900355f, 0x9101014a, 0x54ffff41,
        ];
        let loops = scan(0, &words);
        assert_eq!(loops.bodies.len(), 1);
        let body = &loops.bodies[0].1;
        assert!(body.contains("x[11]=x[11] & 18446744073709543423"));
        assert!(body.contains("loop_output::<56>"));
        for (i, replacement) in [
            (2, 0xf272f96b), // ANDS changes the branch condition.
            (4, 0xb900357f), // Distinct base registers.
            (4, 0xd503207f), // Only one store remains.
            (0, 0xd503207f), // Short loop without a load.
        ] {
            let mut changed = words;
            changed[i] = replacement;
            assert!(scan(0, &changed).bodies.is_empty());
        }
        assert!(scan(4096 - 24, &words).bodies.is_empty());
    }

    #[test]
    fn pipelined_pairs_require_contiguous_transfers_and_stable_bases() {
        // TST, four interleaved STNP/LDP pairs, two ADDs, B.NE
        let words = [
            0xf2401c1f, 0xa83c0c02, 0xa9400c22, 0xa83d1404, 0xa9411424, 0xa83e1c06, 0xa9421c26,
            0xa83f2408, 0xa9432428, 0x91010000, 0x91010021, 0x54fffea1,
        ];
        let loops = scan(0, &words);
        assert_eq!(loops.bodies.len(), 1);
        assert!(loops.bodies[0].1.contains("loop_copy::<64>"));
        for (i, replacement) in [
            (2, 0xa9400c20), // Load into the store base.
            (2, 0xa9400c21), // Load into the source base.
            (3, words[1]),   // Overlapping stores.
            (4, words[6]),   // Non-contiguous loads.
            (6, words[5]),   // Two stores in a row.
        ] {
            let mut changed = words;
            changed[i] = replacement;
            assert!(scan(0, &changed).bodies.is_empty());
        }
    }
}
