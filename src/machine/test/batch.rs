use super::*;

// These collide in the small table but occupy distinct slots after growth.
const LOW: u64 = 0;
const HIGH: u64 = (SLOTS as u64 + 1) * BYTES as u64;

#[test]
fn a_cached_zero_page_observes_its_first_write_and_release_without_a_remap() {
    use super::super::super::ram::REGION;

    let mut cpu = Interpreter::new(&[], &[], &[]);
    cpu.regs = Registers::new(LOW, 0);
    let mut code = Code::new();
    let mut fetch = |cpu: &mut Interpreter| {
        let ops = code.lookup(LOW, false, REGION, &cpu.bytes).unwrap();
        let mut cursor = Cursor::new(LOW, Cursor::LIMIT - 1);
        let target = cpu.dispatch(ops, &mut cursor).unwrap();
        (target, cpu.regs.x[0])
    };

    // A zero word traps before retirement. Releasing the backing memory
    // must restore that behavior even before anything overwrites the page.
    assert_eq!(fetch(&mut cpu), (LOW, 0));
    cpu.bytes
        .write(REGION, &0x9100_0400u32.to_le_bytes())
        .unwrap(); // add x0, x0, #1
    assert_eq!(fetch(&mut cpu), (LOW + 4, 1));
    cpu.bytes.release(REGION..2 * REGION).unwrap();
    assert_eq!(fetch(&mut cpu), (LOW, 1));
}

#[test]
fn growth_preserves_decoded_lines_and_revalidates_writes() {
    let mut cpu = Interpreter::new(&[], &[], &[]);
    cpu.regs = Registers::new(LOW, 0);
    let mut code = Code::new();
    assert_eq!(slot(LOW, SLOTS), slot(HIGH, SLOTS));
    assert_ne!(slot(LOW, LARGE_SLOTS), slot(HIGH, LARGE_SLOTS));
    let add_one = 0x9100_0400u32.to_le_bytes();
    let add_two = 0x9100_0800u32.to_le_bytes();
    cpu.bytes.write(0, &add_one).unwrap();
    cpu.bytes.write(BYTES, &add_two).unwrap();
    code.lookup(HIGH, false, BYTES, &cpu.bytes).unwrap();
    for _ in 0..GROW_AT / 2 {
        code.lookup(LOW, false, 0, &cpu.bytes).unwrap();
        code.lookup(HIGH, false, BYTES, &cpu.bytes).unwrap();
    }
    assert_eq!(code.user_evictions, GROW_AT);
    code.adjust_capacity(SAMPLE_TICKS - 1);
    assert_eq!(code.lines.len(), SLOTS);
    code.adjust_capacity(SAMPLE_TICKS);
    assert_eq!(code.lines.len(), LARGE_SLOTS);
    let moved = &code.lines[slot(HIGH, LARGE_SLOTS)];
    assert_eq!(moved.tag, line_tag(HIGH, false));
    assert!(moved.ops.ready(HIGH));

    for (pc, offset, value) in [(LOW, 0, 1), (HIGH, BYTES, 3), (HIGH, BYTES, 4)] {
        let ops = code.lookup(pc, false, offset, &cpu.bytes).unwrap();
        let mut cursor = Cursor::new(pc, Cursor::LIMIT - 1);
        assert_eq!(cpu.dispatch(ops, &mut cursor).unwrap(), pc + 4);
        assert_eq!(cpu.regs.x[0], value);
        if value == 3 {
            cpu.bytes.write(BYTES, &add_one).unwrap();
        }
    }
    assert_eq!(code.user_evictions, 0);
}

#[test]
fn refills_and_kernel_execution_do_not_trigger_growth() {
    let mut code = Code::new();
    let mut ram = Ram::new(BYTES * 2);
    code.lookup(LOW, false, 0, &ram).unwrap();
    for i in 0..GROW_AT {
        ram.write(BYTES, &[i as u8]).unwrap();
        code.lookup(LOW, false, 0, &ram).unwrap();
    }
    assert_eq!(code.user_evictions, 0);
    code.lookup(LOW, true, 0, &ram).unwrap();
    code.lookup(HIGH, true, BYTES, &ram).unwrap();
    assert_eq!(code.user_evictions, 0);
    code.user_evictions = GROW_AT - 1;
    code.adjust_capacity(SAMPLE_TICKS);
    assert_eq!(code.lines.len(), SLOTS);
    assert_eq!(code.user_evictions, 0);
}

#[test]
fn quiet_guest_releases_capacity_and_can_grow_again() {
    let mut code = Code::new();
    let mut now = 0;
    for _ in 0..3 {
        code.user_evictions = GROW_AT;
        now += SAMPLE_TICKS;
        code.adjust_capacity(now);
        assert_eq!(code.lines.len(), LARGE_SLOTS);
        code.user_evictions = KEEP_AT;
        now += SAMPLE_TICKS;
        code.adjust_capacity(now);
        code.adjust_capacity(now + TICKS_PER_SECOND - 1);
        assert_eq!(code.lines.len(), LARGE_SLOTS);
        now += TICKS_PER_SECOND;
        code.adjust_capacity(now);
        assert_eq!(code.lines.len(), SLOTS);
        assert_eq!(code.user_evictions, 0);
    }
}
