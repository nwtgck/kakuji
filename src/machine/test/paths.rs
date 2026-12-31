use super::super::{PTE_AF, Registers};
use super::*;

// Map each specialized page at an unrelated virtual address. A PC-relative
// operation or a call must use this mapping, including on a side exit.
fn mapped(offset: u64) -> Interpreter {
    let mut cpu = super::super::test::mapped_cpu();
    cpu.sys.user = false;
    cpu.sys.vbar = 0x4000;
    super::super::test::set_leaf(&mut cpu, PTE_AF);
    let page = (offset & !PAGE_MASK) as usize;
    let end = (page + 4096).min(LINUX_IMAGE.len());
    cpu.bytes
        .write((ENTRY - RAM) as usize + page, &LINUX_IMAGE[page..end])
        .unwrap();
    let descriptor = (ENTRY + page as u64) | PTE_AF | 3;
    cpu.bytes.write(0x3010, &descriptor.to_le_bytes()).unwrap();
    cpu.regs = Registers::new(0x2000 + (offset & PAGE_MASK), 0x800);
    cpu.regs.x[0] = 0x900;
    cpu.regs.x[1] = 0xa00;
    cpu.regs.x[30] = 0x1200;
    cpu
}

fn entries() -> impl Iterator<Item = (u64, &'static KernelPath)> {
    PATHS.iter().enumerate().map(|(id, body)| {
        let offset = body
            .chunks
            .iter()
            .flat_map(|&(at, size)| (at..at + size as u64).step_by(4))
            .find(|&at| path_id(at) == Some(id))
            .expect("path has an entry");
        (offset, body)
    })
}

#[test]
fn all_chunks_are_checked_again_after_a_write() {
    for (offset, body) in entries() {
        let mut cpu = mapped(offset);
        let mut versions = [u64::MAX; PATH_COUNT];
        let pa = GuestPhysicalAddress::from_raw(ENTRY + offset);
        assert!(path(&cpu, &mut versions, pa, body.length - 1).is_none());
        for &(at, size) in body.chunks {
            assert!(path(&cpu, &mut versions, pa, body.length).is_some());
            let last = at as usize + size - 1;
            let byte = LINUX_IMAGE[last];
            let physical = (ENTRY - RAM) as usize + last;
            cpu.bytes.write(physical, &[!byte]).unwrap();
            assert!(path(&cpu, &mut versions, pa, body.length).is_none());
            cpu.bytes.write(physical, &[byte]).unwrap();
            assert!(path(&cpu, &mut versions, pa, body.length).is_some());
        }
    }
}

fn compare(fast: &Interpreter, slow: &Interpreter) {
    assert_eq!(fast.regs, slow.regs);
    assert_eq!(fast.ticks, slow.ticks);
    assert_eq!(fast.sys, slow.sys);
    assert_eq!(fast.reservation, slow.reservation);
    assert_eq!(fast.gic, slow.gic);
    assert_eq!(fast.bytes.window(0x4000), slow.bytes.window(0x4000));
}

#[test]
fn faults_early_exits_and_code_writes_match_single_steps() {
    for (offset, body) in entries() {
        for sp in [0x800, 0x1800, 0x2000 + (offset & PAGE_MASK) + 16] {
            let mut code = batch::Code::new();
            let mut fast = mapped(offset);
            let mut slow = mapped(offset);
            fast.regs.sp = sp;
            slow.regs.sp = sp;
            let retired = fast.advance(&mut code, body.length).unwrap();
            assert!((1..=body.length).contains(&retired));
            for _ in 0..retired {
                slow.execute::<false>().unwrap();
            }
            compare(&fast, &slow);
            let frame = (ENTRY - RAM + (offset & !PAGE_MASK)) as usize;
            assert_eq!(fast.bytes.window(frame), slow.bytes.window(frame));
        }
    }
}

#[test]
fn timer_interrupt_can_resume_inside_a_specialized_path() {
    for (offset, body) in entries() {
        let mut fast = mapped(offset);
        let mut slow = mapped(offset);
        for cpu in [&mut fast, &mut slow] {
            cpu.sys.daif = 0;
            cpu.bytes
                .write(0x3020, &((RAM + 0x4000) | PTE_AF | 3).to_le_bytes())
                .unwrap();
            cpu.bytes
                .write(0x4280, &0xd69f_03e0u32.to_le_bytes())
                .unwrap(); // ERET
            cpu.gic.access(0x0800_0000, 4, Some(1), 0).unwrap();
            cpu.gic.access(0x0801_0000, 4, Some(1), 0).unwrap();
            cpu.gic.access(0x0801_0004, 4, Some(255), 0).unwrap();
            cpu.gic.access(0x0800_0100, 4, Some(1 << 30), 0).unwrap();
            cpu.gic.timers[0].ctrl = 1;
            cpu.gic.timers[0].compare = 1;
            cpu.ticks = 15;
        }
        let mut code = batch::Code::new();
        assert_eq!(fast.advance(&mut code, body.length).unwrap(), 1);
        slow.execute::<false>().unwrap();
        compare(&fast, &slow);
        if fast.sys.daif & 0x80 != 0 {
            continue;
        } // a synchronous fault won
        let resume = slow.regs.pc;
        assert_eq!(fast.advance(&mut code, body.length).unwrap(), 1);
        slow.execute::<false>().unwrap();
        compare(&fast, &slow);
        assert_eq!((fast.sys.elr, fast.regs.pc), (resume, resume));
        fast.gic.timers[0].ctrl = 0;
        slow.gic.timers[0].ctrl = 0;
        let n = fast.advance(&mut code, body.length - 1).unwrap();
        for _ in 0..n {
            slow.execute::<false>().unwrap();
        }
        compare(&fast, &slow);
    }
}
