//! Specialize short paths through linked EL1 instructions. A guessed branch
//! direction only chooses which instructions to translate together. Execution
//! always follows the real next PC, including a return to an unrelated caller.
use super::{Branch, KernelRegister, Op, Operands, WFI, decode};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::ops::Range;

#[derive(Default)]
pub(super) struct Paths {
    entries: BTreeSet<usize>,
    targets: BTreeSet<usize>,
    callers: Vec<Range<usize>>,
    bodies: Vec<Range<usize>>,
}

fn word(image: &[u8], pc: usize) -> u32 {
    u32::from_le_bytes(*image[pc..].first_chunk().expect("linked instruction"))
}

impl Paths {
    pub(super) fn hint(&mut self, range: Range<usize>, role: &str) {
        match role {
            "entry" => {
                self.entries.insert(range.start);
                self.targets.insert(range.start);
            }
            "target" => {
                self.targets.insert(range.start);
                return;
            }
            "caller" => self.callers.push(range.clone()),
            "inline" => {}
            _ => return,
        }
        self.bodies.push(range);
    }

    fn select(mut self, image: &[u8]) -> Vec<Vec<(usize, String)>> {
        for range in &self.callers {
            for pc in range.clone().step_by(4) {
                if let Op::Branch(Branch::Direct(offset, true)) = decode(word(image, pc))
                    && self
                        .targets
                        .contains(&pc.wrapping_add_signed(offset as isize))
                    && pc + 4 < range.end
                {
                    self.entries.insert(pc + 4);
                }
            }
        }
        let mut paths = Vec::new();
        // Cap generated code and per-guest validation slots even if the
        // compiler duplicates calls when unrolling or inlining.
        for &start in &self.entries {
            if paths.len() == 16 {
                break;
            }
            let mut steps = Vec::new();
            let mut pc = start;
            // One execute translation and one physical version cover the path.
            while pc >> 12 == start >> 12
                && steps.len() < 48
                && self.bodies.iter().any(|range| range.contains(&pc))
                && !steps.iter().any(|&(at, _)| at == pc)
            {
                let Some((step, next)) = lower(word(image, pc)) else {
                    break;
                };
                steps.push((pc, step));
                let Some(delta) = next else { break };
                pc = pc.wrapping_add_signed(delta as isize);
            }
            if steps.len() >= 4 {
                paths.push(steps);
            }
        }
        paths
    }

    pub(super) fn emit(self, source: &mut String, image: &[u8]) {
        let paths = self.select(image);
        eprintln!("kernel translation: specialized paths={}", paths.len());
        source.push_str("#[cfg(not(kakuji_probe))]\n#[inline(always)]\nfn path_id(offset:u64)->Option<usize>{\n");
        if let (Some(first), Some(last)) = (paths.first(), paths.last()) {
            writeln!(
                source,
                "if !({}..={}).contains(&offset) {{return None;}}",
                first[0].0, last[0].0
            )
            .expect("string write");
        }
        source.push_str("match offset{\n");
        for (id, steps) in paths.iter().enumerate() {
            writeln!(source, "{}=>Some({id}),", steps[0].0).expect("string write");
        }
        source.push_str("_=>None}}\n#[cfg(not(kakuji_probe))]\nstatic PATHS:&[KernelPath]=&[\n");
        for (id, steps) in paths.iter().enumerate() {
            let mut sites: Vec<_> = steps.iter().map(|(pc, _)| *pc).collect();
            sites.sort_unstable();
            let mut chunks = Vec::new();
            for run in sites.chunk_by(|a, b| *a + 4 == *b) {
                chunks.push((run[0], 4 * run.len()));
            }
            writeln!(
                source,
                "KernelPath{{length:{},chunks:&{chunks:?},dispatch:path_{id}}},",
                steps.len()
            )
            .expect("string write");
        }
        source.push_str("];\n");
        for (id, steps) in paths.iter().enumerate() {
            writeln!(
                source,
                "#[cfg(not(kakuji_probe))]\n#[inline(never)]\n\
                fn path_{id}(cpu:&mut Interpreter,ip:&mut Cursor)->Result<u64,Stop>{{\n\
                let pc=ip.pc();let count=ip.count();"
            )
            .expect("string write");
            let offset = |at: usize| at as i64 - steps[0].0 as i64;
            for (i, (at, step)) in steps.iter().enumerate() {
                // The cursor must name the faulting word before counting it.
                writeln!(
                    source,
                    "let here=pc.wrapping_add_signed({});\
                    let next=match {step}{{Ok(next)=>next,\
                    Err(stop)=>{{*ip=Cursor::new(here,count+{i});return Err(stop);}}}};",
                    offset(*at)
                )
                .expect("string write");
                if let Some((target, _)) = steps.get(i + 1) {
                    // Even a load can update a page descriptor in the code frame.
                    writeln!(source,"if next!=pc.wrapping_add_signed({}) || cpu.executing_frame==batch::INVALID \
                        {{*ip=Cursor::new(here,count+{});return Ok(next);}}", offset(*target),i+1).expect("string write");
                }
            }
            writeln!(
                source,
                "*ip=Cursor::new(here,count+{});Ok(next)}}",
                steps.len()
            )
            .expect("string write");
        }
    }
}

fn lower(word: u32) -> Option<(String, Option<i64>)> {
    if word == WFI {
        return None;
    }
    let op = decode(word);
    let next = match op {
        Op::Illegal(_) => {
            let register = KernelRegister::decode_read(word)?;
            let dst = word & 31;
            if dst == 31 {
                return None;
            }
            let read = format!(
                "{{cpu.regs.x[{dst}]=KernelRegister::{register:?}.read(&cpu.sys);\
                Ok(here.wrapping_add(4))}}"
            );
            return Some((read, Some(4)));
        }
        Op::System { .. } | Op::Breakpoint(_) | Op::Supervisor => return None,
        Op::Branch(Branch::Register(..)) => None,
        Op::Branch(Branch::Direct(delta, _) | Branch::Bit(_, _, false, delta)) => Some(delta),
        _ => Some(4),
    };
    let body = Operands::<true>::default().operation(op)?;
    Some((format!("cpu.eval(&{body},here)"), next))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOP: u32 = 0xd503_201f;

    #[test]
    fn missing_hints_leave_the_normal_translation() {
        let mut source = String::new();
        Paths::default().emit(&mut source, &[]);
        assert!(!source.contains("fn path_0("));
    }

    #[test]
    fn specialize_only_the_return_from_a_direct_call_to_a_known_target() {
        let mut paths = Paths::default();
        paths.hint(0..28, "caller");
        paths.hint(28..32, "target");
        let image = [0x9400_0007, NOP, NOP, NOP, 0xd65f_03c0, NOP, NOP, NOP]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        let selected = paths.select(&image);
        assert_eq!(selected.len(), 1);
        assert_eq!(
            selected[0].iter().map(|step| step.0).collect::<Vec<_>>(),
            [4, 8, 12, 16]
        );
    }

    #[test]
    fn stop_at_page_edges_loops_and_changes_to_kernel_state() {
        for instruction in [WFI, 0xd69f_03e0, 0xd503_42ff, 0xd518_2040, 0xd400_0001] {
            assert!(lower(instruction).is_none());
        }
        let mut paths = Paths::default();
        paths.hint(4080..4120, "entry");
        paths.hint(4120..4144, "entry");
        let mut image = NOP.to_le_bytes().repeat(4144 / 4);
        image[4132..4136].copy_from_slice(&0x17ff_fffdu32.to_le_bytes());
        let selected = paths.select(&image);
        assert_eq!(selected.iter().map(Vec::len).collect::<Vec<_>>(), [4, 4]);
    }
}
