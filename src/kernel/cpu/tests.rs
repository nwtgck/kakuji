#[cfg(kakuji_kwemu)]
use std::path::Path;
use std::time::{Duration, Instant};

use crate::guest::shared_memory::SharedMemory;

#[cfg(kakuji_kwemu)]
use super::kwemu;
use super::{Access, EXECUTE, Engine, PAGE, READ, Registers, Stop, WRITE, aarch64};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x3_0000;

#[test]
fn virtual_counter_keeps_guest_time_across_reset_and_parallel_slices() -> anyhow::Result<()> {
    use super::parallel::{Window, parallel_worker};
    use crate::image::FileData;
    use crate::kernel::FileSource;
    use crate::kernel::address_space::{AddressSpace, MAP_FIXED, MAP_PRIVATE};
    use std::io::{Seek as _, SeekFrom};

    let clock = super::GuestMonotonic::default();
    let page = text_page(&[
        0xd53b_e000, // mrs x0, cntfrq_el0
        0xd53b_e041, // mrs x1, cntvct_el0
        0x1400_0000, // b .
    ]);
    let mut vm = AddressSpace::default();
    vm.map(
        CODE,
        PAGE as u64,
        READ | EXECUTE,
        MAP_FIXED | MAP_PRIVATE,
        Some((FileSource::Image(FileData::Bytes(&page)), 0)),
    )?;
    let mut cpu = super::CpuProbe::rust(PAGE as u64, clock);
    std::thread::sleep(Duration::from_millis(3));
    for parallel in [false, true, false] {
        let before = clock.ticks();
        cpu.boot(CODE, DATA)?;
        assert!(cpu.resolve_page(&mut vm, CODE, Access::Execute)?);
        if parallel {
            let mut window = Window::default();
            let mut slice = window.snapshot(&mut cpu, &vm)?.expect("executable page");
            let mut stream = tempfile::tempfile()?;
            slice.send(&mut stream)?;
            let response = stream.stream_position()?;
            stream.rewind()?;
            parallel_worker(&mut stream)?;
            stream.seek(SeekFrom::Start(response))?;
            let result = slice.receive(&mut stream)?;
            assert!(window.finish(&mut cpu, &slice, result)?.is_some());
        } else {
            assert_eq!(cpu.run()?.stop, Stop::Budget);
        }
        let after = clock.ticks();
        let registers = cpu.save_registers()?;
        assert_eq!(registers.x[0], 1_000_000_000);
        assert!((before..=after).contains(&registers.x[1]));
        assert_eq!(cpu.retired, super::SLICE);
    }
    Ok(())
}

#[test]
fn a_page_past_eof_is_handled_by_the_accessing_operation() -> anyhow::Result<()> {
    file_page_fault(crate::image::FileData::Bytes(b""))
}

#[test]
fn an_unreadable_image_page_is_handled_by_the_accessing_operation() -> anyhow::Result<()> {
    let file = std::cell::RefCell::new(tempfile::tempfile()?);
    file_page_fault(crate::image::FileData::File {
        source: &file,
        offset: 0,
        len: PAGE as u64,
    })
}

fn file_page_fault(data: crate::image::FileData<'_>) -> anyhow::Result<()> {
    use crate::guest::memory_budget::MemoryBudget;
    use crate::kernel::FileSource;
    use crate::kernel::address_space::{AddressSpace, MAP_FIXED, MAP_PRIVATE};

    let limit = 32 * PAGE as u64;
    let budget = MemoryBudget::new(limit);
    let mut vm = AddressSpace::with_budget(Some(budget.clone()));
    let mut cpu = super::CpuProbe::rust_with_limit(limit);
    cpu.boot(CODE, DATA)?;
    vm.map(
        CODE,
        PAGE as u64,
        READ | EXECUTE,
        MAP_FIXED | MAP_PRIVATE,
        Some((FileSource::Image(data), 0)),
    )?;
    cpu.populate(&mut vm, CODE..CODE + PAGE as u64)?;
    assert!(!cpu.page_resident(CODE));
    assert!(cpu.user_read(&vm, CODE, 1)?.is_none());
    let event = cpu.run_to_event(&mut vm, true, &mut ())?;
    assert_eq!(
        event.stop,
        Stop::FileAccess {
            address: CODE,
            access: Access::Execute
        }
    );
    assert_eq!(budget.used(), 0);
    Ok(())
}

#[test]
fn only_a_full_guest_budget_turns_allocation_failure_into_guest_oom() -> anyhow::Result<()> {
    use crate::guest::memory_budget::MemoryBudget;
    use crate::kernel::address_space::{AddressSpace, MAP_FIXED, MAP_PRIVATE, PageError};

    let size = PAGE as u64;
    let budget = MemoryBudget::new(size);
    let mut vm = AddressSpace::with_budget(Some(budget.clone()));
    let mut cpu = super::CpuProbe::rust_with_limit(size);
    cpu.boot(CODE, DATA)?;
    vm.map(CODE, size, READ | EXECUTE, MAP_FIXED | MAP_PRIVATE, None)?;
    let oom = || std::io::Error::from(std::io::ErrorKind::OutOfMemory);
    assert!(matches!(
        vm.allocation_error(oom()),
        PageError::Allocation(_)
    ));
    let held = budget.allocate(&[0; PAGE])?;
    assert!(matches!(vm.allocation_error(oom()), PageError::OutOfMemory));
    assert!(matches!(
        vm.allocation_error(std::io::ErrorKind::Other.into()),
        PageError::Allocation(_)
    ));
    assert_eq!(
        cpu.run_to_event(&mut vm, true, &mut ())?.stop,
        Stop::OutOfMemory
    );
    assert!(!cpu.page_resident(CODE));
    drop(held);
    assert!(cpu.resolve_page(&mut vm, CODE, Access::Execute)?);
    Ok(())
}

#[test]
fn remapping_private_pages_needs_no_spare_memory_and_releases_the_target() -> anyhow::Result<()> {
    use crate::guest::memory_budget::MemoryBudget;
    use crate::kernel::address_space::{AddressSpace, MAP_FIXED, MAP_PRIVATE};

    let size = PAGE as u64;
    let budget = MemoryBudget::new(size * 2);
    let mut vm = AddressSpace::with_budget(Some(budget.clone()));
    let mut cpu = super::CpuProbe::rust_with_limit(size * 2);
    let source = DATA..DATA + 2 * size;
    let target = CODE..CODE + 3 * size;
    for range in [source.clone(), target.clone()] {
        vm.map(
            range.start,
            range.end - range.start,
            READ | WRITE,
            MAP_FIXED | MAP_PRIVATE,
            None,
        )?;
        assert!(cpu.resolve_page(&mut vm, range.start, Access::Write)?);
    }
    assert_eq!(cpu.user_write(&mut vm, DATA, b"new")?, 0);
    assert_eq!(cpu.user_write(&mut vm, CODE, b"old")?, 0);
    assert_eq!(budget.used(), budget.capacity());
    let original = cpu.engine.managed_page(DATA).expect("resident source page");
    vm.move_mapping(source.clone(), target.clone(), false)
        .expect("move mapping test pages");
    cpu.move_pages(&vm, source, target.clone())?;
    assert_eq!(budget.used(), size);
    assert!(std::rc::Rc::ptr_eq(
        &original,
        &cpu.engine.managed_page(CODE).expect("relocated page"),
    ));
    drop(original);
    assert_eq!(cpu.user_read(&vm, CODE, 3)?.as_deref(), Some(&b"new"[..]));
    assert!(cpu.user_read(&vm, DATA, 1)?.is_none());
    assert_eq!(
        cpu.user_read(&vm, CODE + 2 * size, 1)?.as_deref(),
        Some(&[0][..])
    );
    vm.unmap(CODE, 3 * size)?;
    cpu.invalidate_pages(target)?;
    assert_eq!(budget.used(), 0);
    Ok(())
}

#[test]
fn bringing_in_a_kernel_write_preserves_data_without_a_second_page() -> anyhow::Result<()> {
    use crate::guest::memory_budget::MemoryBudget;
    use crate::kernel::address_space::{AddressSpace, MAP_FIXED, MAP_PRIVATE};

    let size = PAGE as u64;
    let budget = MemoryBudget::new(size);
    let mut vm = AddressSpace::with_budget(Some(budget.clone()));
    let mut cpu = super::CpuProbe::rust_with_limit(size);
    let range = DATA..DATA + size;
    vm.map(DATA, size, READ | WRITE, MAP_FIXED | MAP_PRIVATE, None)?;
    // A read into a fresh guest buffer is first handled by AddressSpace.
    assert_eq!(cpu.user_write(&mut vm, DATA, b"buf")?, 0);
    vm.protect(range.clone(), READ).expect("protect test pages");
    assert!(cpu.resolve_page(&mut vm, DATA, Access::Read)?);
    assert_eq!(cpu.user_read(&vm, DATA, 3)?.as_deref(), Some(&b"buf"[..]));
    let child = cpu.fork_memory(&vm, 3)?;
    assert_eq!(&child.materialize(DATA)?[..3], b"buf");
    drop(child);

    vm.protect(range.clone(), READ | WRITE)
        .expect("protect test pages");
    cpu.protect_pages(range, READ | WRITE)?;
    assert_eq!(cpu.user_write(&mut vm, DATA, b"new")?, 0);
    assert_eq!(budget.used(), size);
    assert_eq!(budget.released_pages(), 0);
    Ok(())
}

#[test]
fn fork_only_copies_while_another_address_space_uses_the_page() -> anyhow::Result<()> {
    use crate::guest::memory_budget::MemoryBudget;
    use crate::kernel::address_space::{AddressSpace, MAP_FIXED, MAP_PRIVATE};

    let size = PAGE as u64;
    let budget = MemoryBudget::new(2 * size);
    let mut vm = AddressSpace::with_budget(Some(budget.clone()));
    let mut cpu = super::CpuProbe::rust_with_limit(2 * size);
    vm.map(DATA, size, READ | WRITE, MAP_FIXED | MAP_PRIVATE, None)?;
    assert!(cpu.resolve_page(&mut vm, DATA, Access::Write)?);
    assert_eq!(cpu.user_write(&mut vm, DATA, b"one")?, 0);
    let mut child = cpu.fork_memory(&vm, 3)?;
    assert_eq!(budget.used(), size);
    assert_eq!(cpu.user_write(&mut vm, DATA, b"two")?, 0);
    assert_eq!(budget.used(), 2 * size);
    let mut other = super::CpuProbe::rust_with_limit(2 * size);
    assert!(other.resolve_page(&mut child, DATA, Access::Read)?);
    assert_eq!(
        other.user_read(&child, DATA, 3)?.as_deref(),
        Some(&b"one"[..])
    );
    assert_eq!(other.user_write(&mut child, DATA, b"kid")?, 0);
    assert_eq!(cpu.user_read(&vm, DATA, 3)?.as_deref(), Some(&b"two"[..]));
    drop((other, child));
    assert_eq!(budget.used(), size);

    drop(cpu.fork_memory(&vm, 4)?);
    assert_eq!(cpu.user_write(&mut vm, DATA, b"end")?, 0);
    assert_eq!(budget.used(), size);
    assert_eq!(budget.released_pages(), 1);
    Ok(())
}

#[test]
fn resuming_vfork_reuses_unchanged_pages_and_retains_child_writes() -> anyhow::Result<()> {
    use crate::guest::memory_budget::MemoryBudget;
    use crate::kernel::address_space::{AddressSpace, MAP_FIXED, MAP_PRIVATE};

    let size = PAGE as u64;
    let budget = MemoryBudget::new(3 * size);
    let mut vm = AddressSpace::with_budget(Some(budget.clone()));
    let mut cpu = super::CpuProbe::rust_with_limit(3 * size);
    vm.map(DATA, 2 * size, READ | WRITE, MAP_FIXED | MAP_PRIVATE, None)?;
    for page in [DATA, DATA + size] {
        assert!(cpu.resolve_page(&mut vm, page, Access::Write)?);
        assert_eq!(cpu.user_write(&mut vm, page, b"old")?, 0);
    }
    cpu.snapshot_memory(&mut vm)?;
    let mut child = vm.clone();
    let mut other = super::CpuProbe::rust_with_limit(3 * size);
    assert!(other.resolve_page(&mut child, DATA, Access::Write)?);
    assert_eq!(other.user_write(&mut child, DATA, b"new")?, 0);
    other.snapshot_memory(&mut child)?;
    cpu.resume_vfork(&vm, &mut child)?;
    drop((vm, other));

    assert_eq!(budget.used(), 2 * size);
    assert_eq!(
        cpu.user_read(&child, DATA, 3)?.as_deref(),
        Some(&b"new"[..])
    );
    assert_eq!(
        cpu.user_read(&child, DATA + size, 3)?.as_deref(),
        Some(&b"old"[..])
    );
    assert_eq!(cpu.user_write(&mut child, DATA + size, b"end")?, 0);
    assert_eq!(budget.used(), 2 * size);
    assert_eq!(budget.released_pages(), 1);
    Ok(())
}

#[cfg(kakuji_kwemu)]
const ARITHMETIC: &[u32] = &[
    0x9100_0400, // add x0, x0, #1
    0x9b03_0042, // madd x2, x2, x3, x0
    0xf100_0421, // subs x1, x1, #1
    0x54ff_ffa1, // b.ne to the first instruction
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const REGISTER_COPIES: &[u32] = &[
    0x9280_0002, // mov x2, #-1
    0xeb1f_005f, // cmp x2, xzr
    0x2a02_03e5, // mov w5, w2
    0xaa02_03e6, // mov x6, x2
    0x9100_005f, // mov sp, x2
    0x9100_03e7, // mov x7, sp
    0x5100_03e8, // sub w8, wsp, #0
    0xaa42_07e9, // orr x9, xzr, x2, lsr #1
    0xaa22_03ea, // mvn x10, x2
    0x8b9f_00eb, // add x11, x7, xzr, asr #0
    0xf100_03ec, // subs x12, sp, #0
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const CRC: &[u32] = &[
    0xf2e2_4683, // movk x3, #0x1234, lsl #48
    0x1ac3_4029, // crc32b w9, w1, w3
    0x1ac3_442a, // crc32h w10, w1, w3
    0x1ac3_482b, // crc32w w11, w1, w3
    0x9ac3_4c2c, // crc32x w12, w1, x3
    0x1ac3_502d, // crc32cb w13, w1, w3
    0x1ac3_542e, // crc32ch w14, w1, w3
    0x1ac3_582f, // crc32cw w15, w1, w3
    0x9ac3_5c30, // crc32cx w16, w1, x3
    0xd50b_7a24, // dc cvac, x4
    0xd50b_7b24, // dc cvau, x4
    0xd50b_7e24, // dc civac, x4
    0xd50b_7524, // ic ivau, x4
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const MEMORY: &[u32] = &[
    0xf940_0080, // ldr x0, [x4]
    0x9100_0400, // add x0, x0, #1
    0xf900_0080, // str x0, [x4]
    0xf100_0421, // subs x1, x1, #1
    0x54ff_ff81, // b.ne to the first instruction
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const SYSCALLS: &[u32] = &[
    0xd280_1588, // mov x8, #172
    0xd400_0001, // svc #0
    0x8b00_0042, // add x2, x2, x0
    0xf100_0421, // subs x1, x1, #1
    0x54ff_ff81, // b.ne to the first instruction
    0xd280_0ba8, // mov x8, #93
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const VECTOR: &[u32] = &[
    0x4f07_a7e1, // movi v1.8h, #0xff, lsl #8
    0x0e21_4022, // addhn v2.8b, v1.8h, v1.8h
    0x0c00_7082, // st1 {v2.8b}, [x4]
    0x4d40_849f, // ld1 {v31.d}[1], [x4]
    0x4e18_3fe0, // mov x0, v31.d[1]
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const VECTOR_CLZ: &[u32] = &[
    0x4f00_e504, // movi v4.16b, #0x08
    0x4f00_e405, // movi v5.16b, #0
    0x4f04_e406, // movi v6.16b, #0x80
    0x6e20_4884, // clz v4.16b, v4.16b
    0x2e20_48a5, // clz v5.8b, v5.8b
    0x2e60_48c7, // clz v7.4h, v6.4h
    0x6e60_48c8, // clz v8.8h, v6.8h
    0x2ea0_48c9, // clz v9.2s, v6.2s
    0x6ea0_48ca, // clz v10.4s, v6.4s
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const FLOAT_EXTREMA_REDUCTION: &[u32] = &[
    0x4f03_f600, // fmov v0.4s, #1.0
    0x1e30_1001, // fmov s1, #-2.0
    0x6e1c_0420, // mov v0.s[3], v1.s[0]
    0x6eb0_f804, // fminv s4, v0.4s
    0x6e30_f805, // fmaxv s5, v0.4s
    0x52af_f802, // mov w2, #0x7fc00000
    0x4e0c_1c40, // mov v0.s[1], w2
    0x6eb0_f806, // fminv s6, v0.4s
    0x6eb0_c807, // fminnmv s7, v0.4s
    0x6e30_c808, // fmaxnmv s8, v0.4s
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const SCALAR_INTEGER_COMPARISONS: &[u32] = &[
    0x6f07_e7e0, // movi v0.2d, #0xffffffffffffffff
    0x6f00_e401, // movi v1.2d, #0
    0x6f07_e7e2, // movi v2.2d, #0xffffffffffffffff
    0x5ee1_3402, // cmgt d2, d0, d1
    0x5ee0_3423, // cmgt d3, d1, d0
    0x5ee1_3c24, // cmge d4, d1, d1
    0x7ee1_3405, // cmhi d5, d0, d1
    0x7ee1_3c26, // cmhs d6, d1, d1
    0x7ee1_8c07, // cmeq d7, d0, d1
    0x7ee0_8c08, // cmeq d8, d0, d0
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const ROUNDED_SHIFTS: &[u32] = &[
    0x4f07_a7f1, // movi v17.8h, #0xff, lsl #8
    0x4f04_e420, // movi v0.16b, #0x81
    0x6f07_e7e1, // movi v1.2d, #0xffffffffffffffff
    0x6f18_2625, // urshr v5.8h, v17.8h, #8
    0x0f0f_2406, // srshr v6.8b, v0.8b, #1
    0x6f10_3625, // ursra v5.8h, v17.8h, #16
    0x0f08_3406, // srsra v6.8b, v0.8b, #8
    0x7f40_2423, // urshr d3, d1, #64
    0x5f40_2424, // srshr d4, d1, #64
    0x7f40_3423, // ursra d3, d1, #64
    0x5f7f_3424, // srsra d4, d1, #1
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const WIDEN_ARITHMETIC: &[u32] = &[
    0x4f07_e7c0, // movi v0.16b, #0xfe
    0x4f05_a4e1, // movi v1.8h, #0xa7, lsl #8
    0x4e1f_1c61, // mov v1.b[15], w3
    0x0e21_0002, // saddl v2.8h, v0.8b, v1.8b
    0x6e21_0003, // uaddl2 v3.8h, v0.16b, v1.16b
    0x4e61_2004, // ssubl2 v4.4s, v0.8h, v1.8h
    0x2ea0_2025, // usubl v5.2d, v1.2s, v0.2s
    0x0e21_1046, // saddw v6.8h, v2.8h, v1.8b
    0x6e64_1063, // uaddw2 v3.4s, v3.4s, v4.8h
    0x4e21_30c7, // ssubw2 v7.8h, v6.8h, v1.16b
    0x2ea1_30a8, // usubw v8.2d, v5.2d, v1.2s
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const EXTRACT: &[u32] = &[
    0x4f07_a7e1, // movi v1.8h, #0xff, lsl #8
    0x4f05_8662, // movi v2.8h, #0xb3
    0x0e21_2823, // xtn v3.8b, v1.8h
    0x4e21_2843, // xtn2 v3.16b, v2.8h
    0x6e23_ac44, // uminp v4.16b, v2.16b, v3.16b
    0x2e64_ac65, // uminp v5.4h, v3.4h, v4.4h
    0x4e18_3c86, // mov x6, v4.d[1]
    0x1386_40c7, // ror w7, w6, #16
    0x93c3_dcc8, // extr x8, x6, x3, #55
    0x1383_00c9, // extr w9, w6, w3, #0
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const PERMUTE: &[u32] = &[
    0x4f00_e6bf, // movi v31.16b, #0x15
    0x4f00_e440, // movi v0.16b, #2
    0x4f07_e601, // movi v1.16b, #0xf0
    0x4e1f_23e2, // tbl v2.16b, {v31.16b-v0.16b}, v31.16b
    0x0e1f_13e1, // tbx v1.8b, {v31.16b}, v31.8b
    0x4e20_4423, // sshl v3.16b, v1.16b, v0.16b
    0x4f07_e740, // movi v0.16b, #0xfa
    0x6e20_4464, // ushl v4.16b, v3.16b, v0.16b
    0x4e03_3845, // zip1 v5.16b, v2.16b, v3.16b
    0x4e04_58a6, // uzp2 v6.16b, v5.16b, v4.16b
    0x4e86_28a7, // trn1 v7.4s, v5.4s, v6.4s
    0x4ee3_84e8, // add v8.2d, v7.2d, v3.2d
    0x7ee7_8509, // sub d9, d8, d7
    0x5e1c_050a, // mov s10, v8.s[3]
    0x9eaf_0089, // fmov v9.d[1], x4
    0x9eae_0120, // fmov x0, v9.d[1]
    0x4e20_18b9, // rev16 v25.16b, v5.16b
    0x2e60_08ba, // rev32 v26.4h, v5.4h
    0x4ea0_08fb, // rev64 v27.4s, v7.4s
    0x6ee0_f8fc, // fneg v28.2d, v7.2d
    0x0ea0_fb9d, // fabs v29.2s, v28.2s
    0x0f2a_54e8, // shl v8.2s, v7.2s, #10
    0x2f21_1400, // usra v0.2s, v0.2s, #31
    0x0f21_14e8, // ssra v8.2s, v7.2s, #31
    0x5f7f_5529, // shl d9, d9, #63
    0x6f41_5449, // sli v9.2d, v2.2d, #1
    0x6f77_4449, // sri v9.2d, v2.2d, #9
    0x7f40_4446, // sri d6, d2, #64
    0x6f2c_4441, // sri v1.4s, v2.4s, #20
    0x2e20_987b, // cmle v27.8b, v3.8b, #0
    0x4e20_a87c, // cmlt v28.16b, v3.16b, #0
    0x0e20_889d, // cmgt v29.8b, v4.8b, #0
    0x2e60_88be, // cmge v30.4h, v5.4h, #0
    0x0e25_8f37, // cmtst v23.8b, v25.8b, v5.8b
    0x4e69_8cb8, // cmtst v24.8h, v5.8h, v9.8h
    0x5ee9_8d36, // cmtst d22, d9, d9
    0x0e20_2871, // saddlp v17.4h, v3.8b
    0x6e20_2872, // uaddlp v18.8h, v3.16b
    0x4ea0_68f3, // sadalp v19.2d, v7.4s
    0x6e60_68b4, // uadalp v20.4s, v5.8h
    0x2e30_3871, // uaddlv h17, v3.8b
    0x4e70_38b2, // saddlv s18, v5.8h
    0x6eb0_38f3, // uaddlv d19, v7.4s
    0x0e25_6472, // smax v18.8b, v3.8b, v5.8b
    0x0e67_6cb3, // smin v19.4h, v5.4h, v7.4h
    0x6ea5_64f4, // umax v20.4s, v7.4s, v5.4s
    0x6ea5_6cf5, // umin v21.4s, v7.4s, v5.4s
    0x0ea9_9c00, // mul v0.2s, v0.2s, v9.2s
    0x2ea0_bbfd, // neg v29.2s, v31.2s
    0x5ee0_992e, // cmeq d14, d9, #0
    0x7ee0_892f, // cmge d15, d9, #0
    0x5ee0_8930, // cmgt d16, d9, #0
    0x7ee0_9931, // cmle d17, d9, #0
    0x5ee0_a932, // cmlt d18, d9, #0
    0x7ee0_b933, // neg d19, d9
    0x2ea1_3846, // shll v6.2d, v2.2s, #32
    0x6e21_3867, // shll2 v7.8h, v3.16b, #8
    0x4eb0_a800, // smaxv s0, v0.4s
    0x4e71_a901, // sminv h1, v8.8h
    0x6e30_a862, // umaxv b2, v3.16b
    0x2e31_a883, // uminv b3, v4.8b
    0x0eb7_83f9, // smlal v25.2d, v31.2s, v23.2s
    0x4e70_80a1, // smlal2 v1.4s, v5.8h, v16.8h
    0x2e27_80c2, // umlal v2.8h, v6.8b, v7.8b
    0x0ea9_a103, // smlsl v3.2d, v8.2s, v9.2s
    0x6eab_a144, // umlsl2 v4.2d, v10.4s, v11.4s
    0x0e6d_c185, // smull v5.4s, v12.4h, v13.4h
    0x6e6f_c1c6, // umull2 v6.4s, v14.8h, v15.8h
    0x2ea3_9440, // mls v0.2s, v2.2s, v3.2s
    0x4e23_9420, // mla v0.16b, v1.16b, v3.16b
    0x4f81_8044, // mul v4.4s, v2.4s, v1.s[0]
    0x0fb1_8865, // mul v5.2s, v3.2s, v17.s[3]
    0x4f79_8886, // mul v6.8h, v4.8h, v9.h[7]
    0x2f6b_00a7, // mla v7.4h, v5.4h, v11.h[2]
    0x2fba_40c8, // mls v8.2s, v6.2s, v26.s[1]
    0x0f30_8c61, // rshrn v1.2s, v3.2d, #16
    0x4f08_8c94, // rshrn2 v20.16b, v4.8h, #8
    0x0ea0_b803, // abs v3.2s, v0.2s
    0x5ee0_b92e, // abs d14, d9
    0x4e60_b82f, // abs v15.8h, v1.8h
    0x2e21_4810, // uqxtn v16.8b, v0.8h
    0x2e21_2810, // sqxtun v16.8b, v0.8h
    0x6e61_2871, // sqxtun2 v17.8h, v3.4s
    0x0ea1_4892, // sqxtn v18.2s, v4.2d
    0x7ea1_28d5, // sqxtun s21, d6
    0x5e61_48f6, // sqxtn h22, s7
    0x7e21_4917, // uqxtn b23, h8
    0x6e20_0420, // uhadd v0.16b, v1.16b, v0.16b
    0x6e20_1420, // urhadd v0.16b, v1.16b, v0.16b
    0x4e64_1462, // srhadd v2.8h, v3.8h, v4.8h
    0x0ea7_04c5, // shadd v5.2s, v6.2s, v7.2s
    0x6eaa_0528, // uhadd v8.4s, v9.4s, v10.4s
    0x0e6d_258b, // shsub v11.4h, v12.4h, v13.4h
    0x2e30_25ee, // uhsub v14.8b, v15.8b, v16.8b
    0x6e21_7403, // uabd v3.16b, v0.16b, v1.16b
    0x4e63_7444, // sabd v4.8h, v2.8h, v3.8h
    0x2ea4_7c65, // uaba v5.2s, v3.2s, v4.2s
    0x0e25_7c86, // saba v6.8b, v4.8b, v5.8b
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const EXCLUSIVE: &[u32] = &[
    0xc85f_7c85, // ldxr x5, [x4]
    0x9100_04a5, // add x5, x5, #1
    0xc809_fc85, // stlxr w9, x5, [x4]
    0xc85f_fc86, // ldaxr x6, [x4]
    0xd503_3f5f, // clrex
    0xc80a_7c83, // stxr w10, x3, [x4]
    0xc8df_fc80, // ldar x0, [x4]
    0xd400_0001, // svc #0
];
const FLOAT: &[u32] = &[
    0x1e62_03e0, // scvtf d0, wzr
    0x9e22_0061, // scvtf s1, x3
    0x5e61_d822, // scvtf d2, d1
    0xd2e0_0405, // mov x5, #0x20000000000000
    0x9100_04a5, // add x5, x5, #1
    0x9e63_00a3, // ucvtf d3, x5
    0x1e60_2008, // fcmp d0, #0.0
    0xd53b_4208, // mrs x8, nzcv
    0x1e20_2020, // fcmp s1, s0
    0xd53b_4209, // mrs x9, nzcv
    0xd2ef_fe05, // mov x5, #0x7ff0000000000000
    0x9100_04a5, // add x5, x5, #1
    0x9e67_00a4, // fmov d4, x5
    0x1e62_2080, // fcmp d4, d2
    0xd53b_420a, // mrs x10, nzcv
    0xd53b_442b, // mrs x11, fpsr
    0xd400_0001, // svc #0
];

const FLOAT_ARITHMETIC: &[u32] = &[
    0x1e71_9000, // fmov d0, #-3.5
    0x1e60_c000, // fabs d0, d0
    0x1e6c_1001, // fmov d1, #0.5
    0x1e61_0800, // fmul d0, d0, d1
    0x1e61_2800, // fadd d0, d0, d1
    0x1e61_2000, // fcmp d0, d1
    0x1e61_cc00, // fcsel d0, d0, d1, gt
    0x1e65_4002, // frintm d2, d0
    0x9e79_0040, // fcvtzu x0, d2
    0x1e61_3821, // fsub d1, d1, d1
    0x1e61_1802, // fdiv d2, d0, d1
    0x9e66_0041, // fmov x1, d2
    0xd53b_4422, // mrs x2, fpsr
    0xd400_0001, // svc #0
];

#[cfg(kakuji_kwemu)]
const FIXED_POINT: &[u32] = &[
    0x1e02_fc20, // scvtf s0, w1, #1
    0x1280_2007, // mov w7, #-257
    0x1e02_fce1, // scvtf s1, w7, #1
    0x9e43_0062, // ucvtf d2, x3, #64
    0x1e18_f808, // fcvtzs w8, s0, #2
    0x1e18_8029, // fcvtzs w9, s1, #32
    0x9e59_004a, // fcvtzu x10, d2, #64
    0xd53b_442b, // mrs x11, fpsr
    0xd51b_443f, // msr fpsr, xzr
    0x1e6d_1005, // fmov d5, #0.75
    0x9e58_fcac, // fcvtzs x12, d5, #1
    0xd53b_442d, // mrs x13, fpsr
    0xd51b_443f, // msr fpsr, xzr
    0x9280_000e, // mov x14, #-1
    0x9e03_05c6, // ucvtf s6, x14, #63
    0xd53b_442f, // mrs x15, fpsr
    0x9e68_00b0, // fcvtps x16, d5
    0x1e3d_1007, // fmov s7, #-0.75
    0x1e31_00f1, // fcvtmu w17, s7
    0x9e24_00f2, // fcvtas x18, s7
    0x1e60_00b3, // fcvtns w19, d5
    0x9e38_00f4, // fcvtzs x20, s7
    0x9e69_00b5, // fcvtpu x21, d5
    0x1e22_c0c3, // fcvt d3, s6
    0x1e62_4044, // fcvt s4, d2
    0x9e67_01c8, // fmov d8, x14
    0x1e62_4108, // fcvt s8, d8
    0x1e22_c109, // fcvt d9, s8
    0x1e63_792a, // fminnm d10, d9, d3
    0x1e26_690b, // fmaxnm s11, s8, s6
    0x1e63_492c, // fmax d12, d9, d3
    0x1e69_586d, // fmin d13, d3, d9
    0x7ee3_d44e, // fabd d14, d2, d3
    0x7ea6_d50f, // fabd s15, s8, s6
    0xd400_0001, // svc #0
];

#[cfg(kakuji_kwemu)]
const INDEXED_FLOAT: &[u32] = &[
    0x4f07_f600, // fmov v0.4s, #-1.0
    0x4f00_f403, // fmov v3.4s, #2.0
    0x4f00_f584, // fmov v4.4s, #3.5
    0x6e1c_4404, // mov v4.s[3], v0.s[2]
    0x5fa0_9001, // fmul s1, s0, v0.s[1]
    0x5fa4_1862, // fmla s2, s3, v4.s[3]
    0x6f04_f405, // fmov v5.2d, #-2.0
    0x6f00_f508, // fmov v8.2d, #3.0
    0x5fc5_5903, // fmls d3, d8, v5.d[1]
    0x4fa3_1085, // fmla v5.4s, v4.4s, v3.s[1]
    0x0fa4_5806, // fmls v6.2s, v0.2s, v4.s[3]
    0x4fc8_9907, // fmul v7.2d, v8.2d, v8.d[1]
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const VECTOR_ROUND: &[u32] = &[
    0x4f07_f600, // fmov v0.4s, #-1.0
    0x4f00_f584, // fmov v4.4s, #3.5
    0x6e1c_4480, // mov v0.s[3], v4.s[2]
    0x4e21_8801, // frintn v1.4s, v0.4s
    0x6e21_8802, // frinta v2.4s, v0.4s
    0x4ea1_8803, // frintp v3.4s, v0.4s
    0x4e21_9804, // frintm v4.4s, v0.4s
    0x4ea1_9805, // frintz v5.4s, v0.4s
    0x6e21_9806, // frintx v6.4s, v0.4s
    0x6ea1_9807, // frinti v7.4s, v0.4s
    0x4e21_a80a, // fcvtns v10.4s, v0.4s
    0x6e21_a80b, // fcvtnu v11.4s, v0.4s
    0x4ea1_a80c, // fcvtps v12.4s, v0.4s
    0x6ea1_a80d, // fcvtpu v13.4s, v0.4s
    0x4e21_b80e, // fcvtms v14.4s, v0.4s
    0x6e21_b80f, // fcvtmu v15.4s, v0.4s
    0x4ea1_b810, // fcvtzs v16.4s, v0.4s
    0x6ea1_b811, // fcvtzu v17.4s, v0.4s
    0x4e21_c812, // fcvtas v18.4s, v0.4s
    0x6e21_c813, // fcvtau v19.4s, v0.4s
    0x6f00_f4a1, // fmov v1.2d, #3.25
    0x5e61_c834, // fcvtas d20, d1
    0x7e21_c815, // fcvtau s21, s0
    0x4ea0_d81c, // fcmeq v28.4s, v0.4s, #0.0
    0x6ea0_c81d, // fcmge v29.4s, v0.4s, #0.0
    0x4ea0_c81e, // fcmgt v30.4s, v0.4s, #0.0
    0x6ea0_d81f, // fcmle v31.4s, v0.4s, #0.0
    0x4ea0_e81b, // fcmlt v27.4s, v0.4s, #0.0
    0x5ee0_d834, // fcmeq d20, d1, #0.0
    0x7ee0_c835, // fcmge d21, d1, #0.0
    0x5ee0_c836, // fcmgt d22, d1, #0.0
    0x7ee0_d837, // fcmle d23, d1, #0.0
    0x5ee0_e838, // fcmlt d24, d1, #0.0
    0x1e61_8824, // fnmul d4, d1, d1
    0x0e61_68a8, // fcvtn v8.2s, v5.2d
    0x4e61_6908, // fcvtn2 v8.4s, v8.2d
    0x0e61_7909, // fcvtl v9.2d, v8.2s
    0x4e61_790a, // fcvtl2 v10.2d, v8.4s
    0xd400_0001, // svc #0
];
#[cfg(kakuji_kwemu)]
const VECTOR_FLOAT: &[u32] = &[
    0x0f00_0461, // movi v1.2s, #3
    0x2e21_d822, // ucvtf v2.2s, v1.2s
    0x0f00_04e3, // movi v3.2s, #7
    0x0e21_d864, // scvtf v4.2s, v3.2s
    0x2e22_fc85, // fdiv v5.2s, v4.2s, v2.2s
    0x0ea1_88a6, // frintp v6.2s, v5.2s
    0x0e21_98b6, // frintm v22.2s, v5.2s
    0x0ea2_cc95, // fmls v21.2s, v4.2s, v2.2s
    0x0e22_ccb5, // fmla v21.2s, v5.2s, v2.2s
    0x2e22_e4c7, // fcmge v7.2s, v6.2s, v2.2s
    0x2ea2_e4c8, // fcmgt v8.2s, v6.2s, v2.2s
    0x2ea1_b8c9, // fcvtzu v9.2s, v6.2s
    0x0ea1_b8aa, // fcvtzs v10.2s, v5.2s
    0x0f04_640b, // movi v11.2s, #0x80, lsl #24
    0x0ea9_2d6c, // sqsub v12.2s, v11.2s, v9.2s
    0x0ea9_0d8c, // sqadd v12.2s, v12.2s, v9.2s
    0x2ea9_2d4d, // uqsub v13.2s, v10.2s, v9.2s
    0x6e60_fc0e, // fdiv v14.2d, v0.2d, v0.2d
    0x0f03_f60f, // fmov v15.2s, #1.0
    0x6f04_f410, // fmov v16.2d, #-2.0
    0xd51b_443f, // msr fpsr, xzr
    0x4e26_e451, // fcmeq v17.4s, v2.4s, v6.4s
    0x4e6e_e5d2, // fcmeq v18.2d, v14.2d, v14.2d
    0xd53b_4439, // mrs x25, fpsr
    0xd2ef_fe18, // mov x24, #0x7ff0000000000000
    0x9100_0718, // add x24, x24, #1
    0x9e67_0312, // fmov d18, x24
    0x4e72_e653, // fcmeq v19.2d, v18.2d, v18.2d
    0xd53b_443a, // mrs x26, fpsr
    0x0e25_d454, // fadd v20.2s, v2.2s, v5.2s
    0x0ea5_d455, // fsub v21.2s, v2.2s, v5.2s
    0x6e70_de16, // fmul v22.2d, v16.2d, v16.2d
    0x6ef0_d617, // fabd v23.2d, v16.2d, v16.2d
    0x0e25_f458, // fmax v24.2s, v2.2s, v5.2s
    0x0ea5_f459, // fmin v25.2s, v2.2s, v5.2s
    0x0e25_c45a, // fmaxnm v26.2s, v2.2s, v5.2s
    0x0ea5_c45b, // fminnm v27.2s, v2.2s, v5.2s
    0x0f3a_e400, // scvtf v0.2s, v0.2s, #6
    0x6f20_e441, // ucvtf v1.4s, v2.4s, #32
    0x4f40_e4b6, // scvtf v22.2d, v5.2d, #64
    0x0f3d_fcb7, // fcvtzs v23.2s, v5.2s, #3
    0x6f21_fcf8, // fcvtzu v24.4s, v7.4s, #31
    0x4f6f_fcb9, // fcvtzs v25.2d, v5.2d, #17
    0x5f40_e4ba, // scvtf d26, d5, #64
    0x7f7f_fcbb, // fcvtzu d27, d5, #1
    0x7e30_d822, // faddp s2, v1.2s
    0x7e70_d843, // faddp d3, v2.2d
    0x6e22_d424, // faddp v4.4s, v1.4s, v2.4s
    0x6e64_d465, // faddp v5.2d, v3.2d, v4.2d
    0x1e61_c000, // fsqrt d0, d0
    0x1e21_c0a9, // fsqrt s9, s5
    0x6ea1_f8aa, // fsqrt v10.4s, v5.4s
    0x6ee1_f8cb, // fsqrt v11.2d, v6.2d
    0x1e61_c210, // fsqrt d16, d16 (negative input)
    0x7ebe_e7ff, // fcmgt s31, s31, s30
    0x5e69_e52c, // fcmeq d12, d9, d9
    0x7e25_e52d, // fcmge s13, s9, s5
    0xd400_0001, // svc #0
];

fn text_page(words: &[u32]) -> [u8; PAGE] {
    let mut page = [0; PAGE];
    for (chunk, word) in page.chunks_exact_mut(4).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    page
}

fn run_case(
    engine: &mut dyn Engine,
    words: &[u32],
    iterations: u64,
    syscalls: bool,
) -> anyhow::Result<(Duration, Registers, u64, u64)> {
    let mut initial = Registers::new(CODE, 0);
    initial.x[1] = iterations;
    initial.x[3] = 3;
    initial.x[4] = DATA;
    engine.reset(&initial)?;
    engine.map_page(CODE, READ | EXECUTE, text_page(words))?;
    engine.map_page(DATA, READ | WRITE, [0; PAGE])?;
    let start = Instant::now();
    let instructions = loop {
        let event = engine.run(250_000)?;
        match event.stop {
            Stop::Budget => {}
            Stop::Syscall if syscalls && event.syscall() == 172 => engine.syscall_result(7)?,
            Stop::Syscall => break event.instructions,
            other => anyhow::bail!("Unexpected CPU stop at {:#x}: {other:?}", event.pc),
        }
    };
    let elapsed = start.elapsed();
    let registers = engine.save_registers()?;
    let data = engine.read_page(DATA)?;
    Ok((
        elapsed,
        registers,
        u64::from_le_bytes(data[..8].try_into()?),
        instructions,
    ))
}

#[cfg(kakuji_kwemu)]
fn page_transfers(engine: &mut dyn Engine) -> anyhow::Result<Duration> {
    engine.reset(&Registers::new(CODE, 0))?;
    let start = Instant::now();
    let mut total = 0;
    for index in 0..512 {
        let address = DATA + index * PAGE as u64;
        engine.map_page(address, READ | WRITE, [0; PAGE])?;
        engine.write_page(address, PAGE - 1, &[3])?;
        total += u64::from(engine.read_page(address)?[PAGE - 1]);
    }
    let elapsed = start.elapsed();
    assert_eq!(total, 512 * 3);
    Ok(elapsed)
}

#[test]
#[cfg(kakuji_kwemu)]
#[ignore = "diagnostic comparison with the optional kwemu helper"]
fn rust_engine_matches_kwemu_on_arithmetic_memory_and_syscalls() -> anyhow::Result<()> {
    let mut reference = kwemu::Kwemu::start(Path::new(crate::artifacts::CPU_HELPER))?;
    let mut candidate = aarch64::Interpreter::new();
    for (words, syscalls) in [
        (ARITHMETIC, false),
        (REGISTER_COPIES, false),
        (CRC, false),
        (MEMORY, false),
        (SYSCALLS, true),
        (VECTOR, false),
        (VECTOR_CLZ, false),
        (FLOAT_EXTREMA_REDUCTION, false),
        (SCALAR_INTEGER_COMPARISONS, false),
        (ROUNDED_SHIFTS, false),
        (WIDEN_ARITHMETIC, false),
        (EXTRACT, false),
        (PERMUTE, false),
        (FIXED_POINT, false),
        (VECTOR_FLOAT, false),
        (INDEXED_FLOAT, false),
        (VECTOR_ROUND, false),
        (EXCLUSIVE, false),
    ] {
        let (_, expected, expected_memory, expected_count) =
            run_case(&mut reference, words, 257, syscalls)?;
        let (_, actual, memory, count) = run_case(&mut candidate, words, 257, syscalls)?;
        assert_eq!(actual, expected);
        assert_eq!(memory, expected_memory);
        assert_eq!(count, expected_count);
    }
    Ok(reference.finish()?)
}

#[test]
fn rust_engine_reuses_branch_targets_and_preserves_the_exact_budget() -> anyhow::Result<()> {
    let mut engine = aarch64::Interpreter::new();
    let mut regs = Registers::new(CODE, 0);
    regs.x[4] = CODE + 4;
    engine.reset(&regs)?;
    engine.map_page(
        CODE,
        READ | EXECUTE,
        text_page(&[
            0xd61f_0080, // br x4
            0x9100_0400, // add x0, x0, #1
            0x17ff_ffff, // b to the preceding add
        ]),
    )?;
    // The first branch enters an undecoded slot in the same line.
    let event = engine.run(6)?;
    assert_eq!(event.stop, Stop::Budget);
    assert_eq!(
        (event.pc, event.instructions, event.registers[0]),
        (CODE + 8, 6, 3)
    );
    let event = engine.run(2)?;
    assert_eq!(
        (event.pc, event.instructions, event.registers[0]),
        (CODE + 8, 8, 4)
    );

    // A target in the same cached word must still be instruction-aligned.
    regs.x[4] = CODE + 5;
    engine.restore_registers(&regs, false)?;
    let event = engine.run(2)?;
    assert_eq!(event.stop, Stop::Misaligned(CODE + 5));
    assert_eq!((event.pc, event.instructions), (CODE + 5, 9));
    Ok(())
}

#[test]
fn rust_engine_checks_execute_access_at_a_page_boundary() -> anyhow::Result<()> {
    let mut engine = aarch64::Interpreter::new();
    let boundary = CODE + PAGE as u64;
    let mut words = [0; PAGE / 4];
    words[PAGE / 4 - 1] = 0x9100_0400; // add x0, x0, #1
    engine.reset(&Registers::new(boundary - 4, 0))?;
    engine.map_page(CODE, READ | EXECUTE, text_page(&words))?;
    engine.map_page(boundary, READ, text_page(&[0xd400_0001]))?;
    let event = engine.run(2)?;
    assert_eq!(
        event.stop,
        Stop::Fault {
            address: boundary,
            access: Access::Execute
        }
    );
    assert_eq!(
        (event.pc, event.instructions, event.registers[0]),
        (boundary, 1, 1)
    );
    engine.protect(boundary..boundary + PAGE as u64, READ | EXECUTE)?;
    assert_eq!(engine.run(1)?.stop, Stop::Syscall);
    Ok(())
}

#[test]
fn rust_engine_invalidates_decoded_writable_code_and_enforces_execute_permission()
-> anyhow::Result<()> {
    let mut engine = aarch64::Interpreter::new();
    engine.reset(&Registers::new(CODE, 0))?;
    engine.map_page(
        CODE,
        READ | WRITE | EXECUTE,
        text_page(&[0xd280_0020, 0xd400_0001]),
    )?;
    assert_eq!(engine.run(2)?.registers[0], 1);
    engine.write_page(CODE, 0, &0xd280_0060u32.to_le_bytes())?;
    engine.restore_registers(&Registers::new(CODE, 0), false)?;
    assert_eq!(engine.run(2)?.registers[0], 3);
    engine.protect(CODE..CODE + PAGE as u64, READ)?;
    engine.restore_registers(&Registers::new(CODE, 0), false)?;
    assert_eq!(
        engine.run(2)?.stop,
        Stop::Fault {
            address: CODE,
            access: Access::Execute
        }
    );
    Ok(())
}

#[test]
fn rust_engine_tracks_writes_after_protecting_a_cached_readonly_block() -> anyhow::Result<()> {
    let mut registers = Registers::new(CODE, 0);
    registers.x[1] = 0xd280_0060; // mov x0, #3
    registers.x[2] = CODE + 8;
    let mut engine = aarch64::Interpreter::new();
    engine.reset(&registers)?;
    engine.map_page(
        CODE,
        READ | EXECUTE,
        text_page(&[
            0xd503_201f, // nop
            0xb900_0041, // str w1, [x2]
            0xd280_0020, // mov x0, #1
            0xd400_0001, // svc #0
        ]),
    )?;
    assert_eq!(engine.run(1)?.stop, Stop::Budget);
    engine.protect(CODE..CODE + PAGE as u64, READ | WRITE | EXECUTE)?;
    engine.restore_registers(&registers, false)?;
    let event = engine.run(4)?;
    assert_eq!(event.stop, Stop::Syscall);
    assert_eq!(event.instructions, 5);
    assert_eq!(event.registers[0], 3);
    Ok(())
}

#[test]
fn rust_engine_refetches_the_next_instruction_after_a_guest_code_write() -> anyhow::Result<()> {
    let mut registers = Registers::new(CODE, 0);
    registers.x[1] = 0xd280_0060; // mov x0, #3
    registers.x[2] = CODE + 4;
    let mut engine = aarch64::Interpreter::new();
    engine.reset(&registers)?;
    engine.map_page(
        CODE,
        READ | WRITE | EXECUTE,
        text_page(&[
            0xb900_0041, // str w1, [x2]
            0xd280_0020, // mov x0, #1
            0xd400_0001, // svc #0
        ]),
    )?;
    let event = engine.run(3)?;
    assert_eq!(event.stop, Stop::Syscall);
    assert_eq!(event.instructions, 3);
    assert_eq!(event.registers[0], 3);
    Ok(())
}

#[test]
fn rust_engine_faults_on_an_unmapped_data_cache_address() -> anyhow::Result<()> {
    let mut registers = Registers::new(CODE, 0);
    registers.x[0] = DATA;
    let mut engine = aarch64::Interpreter::new();
    engine.reset(&registers)?;
    engine.map_page(
        CODE,
        READ | EXECUTE,
        text_page(&[0xd50b_7e20, 0xd400_0001]), // dc civac, x0; svc #0
    )?;
    let event = engine.run(2)?;
    assert_eq!(
        event.stop,
        Stop::Fault {
            address: DATA,
            access: Access::Read,
        }
    );
    assert_eq!(event.pc, CODE);
    assert_eq!(event.instructions, 0);
    engine.map_page(DATA, READ, [1; PAGE])?;
    assert_eq!(engine.run(2)?.stop, Stop::Syscall);
    assert_eq!(engine.read_page(DATA)?, [1; PAGE]);
    Ok(())
}

#[test]
fn rust_engine_handles_scalar_float() -> anyhow::Result<()> {
    let mut engine = aarch64::Interpreter::new();
    let (_, regs, _, _) = run_case(&mut engine, FLOAT, 257, false)?;
    assert_eq!(regs.simd[3], [(9_007_199_254_740_992_f64).to_bits(), 0]);
    assert_eq!(
        &regs.x[8..=11],
        &[0x6000_0000, 0x2000_0000, 0x3000_0000, 17]
    );
    let (_, regs, _, _) = run_case(&mut engine, FLOAT_ARITHMETIC, 257, false)?;
    assert_eq!(&regs.x[..3], &[2, f64::INFINITY.to_bits(), 2]);
    Ok(())
}

#[test]
fn rust_engine_rounds_and_saturates_doubling_high_products() {
    use super::vector::{decode, step};
    let mut regs = Registers::new(CODE, 0);
    // sqrdmulh v26.8h, v26.8h, v7.h[3]. Ties round towards positive infinity.
    regs.simd[26] = [0x0003_fffd_0001_ffff, 0x8000_7fff_0000_0002];
    regs.simd[7] = [0x4000_0000_0000_0000, 0];
    step(&mut regs, decode(0x4f77_d35a).unwrap());
    assert_eq!(
        regs.simd[26],
        [0x0002_ffff_0001_0000, 0xc000_4000_0000_0001]
    );
    assert_eq!(regs.fpsr, 0);
    // sqrdmulh s9, s10, s11. Only MIN * MIN saturates.
    regs.simd[10] = [0x8000_0000, 0];
    regs.simd[11] = [0x8000_0000, 0];
    step(&mut regs, decode(0x7eab_b549).unwrap());
    assert_eq!(regs.simd[9], [0x7fff_ffff, 0]);
    assert_eq!(regs.fpsr, 1 << 27);
    // sqdmulh v2.4h, v0.4h, v1.4h. QC remains set.
    regs.simd[0] = [0x0003_fffd_0001_ffff, 0];
    regs.simd[1] = [0x4000_4000_4000_4000, 0];
    step(&mut regs, decode(0x0e61_b402).unwrap());
    assert_eq!(regs.simd[2], [0x0001_fffe_0000_ffff, 0]);
    assert_eq!(regs.fpsr, 1 << 27);
}

#[test]
fn rust_engine_widens_by_indexed_element() {
    use super::vector::{decode, step};
    let mut regs = Registers::new(CODE, 0);
    regs.simd[3] = [0x0000_0001_0000_0001; 2];
    regs.simd[17] = [0x8000_7fff_0002_ffff, 0x0001_0002_0003_0004];
    regs.simd[8] = [0xfffe, 0x0003_0000_0000_0000];
    // smlal v3.4s, v17.4h, v8.h[0]
    step(&mut regs, decode(0x0f48_2223).unwrap());
    assert_eq!(regs.simd[3], [0xffff_fffd_0000_0003, 0x0001_0001_ffff_0003]);
    // smlal2 v3.4s, v17.8h, v8.h[7]
    step(&mut regs, decode(0x4f78_2a23).unwrap());
    assert_eq!(regs.simd[3], [0x0000_0006_0000_000f, 0x0001_0004_ffff_0009]);
    // umlal v9.2d, v16.2s, v25.s[3]
    regs.simd[16] = [0x0000_0002_ffff_ffff, 0];
    regs.simd[25] = [0, 0xffff_ffff_0000_0000];
    step(&mut regs, decode(0x2fb9_2a09).unwrap());
    assert_eq!(regs.simd[9], [0xffff_fffe_0000_0001, 0x0000_0001_ffff_fffe]);
    assert!(decode(0x0f08_2223).is_none());
}

#[test]
fn rust_engine_shifts_before_saturating_and_narrowing() {
    use super::vector::{decode, step};
    let mut regs = Registers::new(CODE, 0);
    // sqshrn v3.4h, v3.4s, #14, with the same input and output register.
    regs.simd[3] = [0xffff_ffff_0000_4000, 0x8000_0000_7fff_ffff];
    step(&mut regs, decode(0x0f12_9463).unwrap());
    assert_eq!(regs.simd[3], [0x8000_7fff_ffff_0001, 0]);
    assert_eq!(regs.fpsr, 1 << 27);

    // uqrshrn2 v0.4s, v1.2d, #32, including a carry out of bit 63.
    regs.fpsr = 0;
    regs.simd[0] = [42, 0];
    regs.simd[1] = [u64::MAX, 0x8000_0000];
    step(&mut regs, decode(0x6f20_9c20).unwrap());
    assert_eq!(regs.simd[0], [42, 0x0000_0001_ffff_ffff]);
    assert_eq!(regs.fpsr, 1 << 27);

    // sqrshrun b1, h1, #1. Rounding -1 gives zero without saturation.
    regs.fpsr = 0;
    step(&mut regs, decode(0x7f0f_8c21).unwrap());
    assert_eq!(regs.simd[1], [0, 0]);
    assert_eq!(regs.fpsr, 0);
    regs.simd[1] = [0xfffe, 0];
    step(&mut regs, decode(0x7f0f_8c21).unwrap());
    assert_eq!(regs.simd[1], [0, 0]);
    assert_eq!(regs.fpsr, 1 << 27);
    assert!(decode(0x5f12_8463).is_none()); // SHRN has no scalar form.
    assert!(decode(0x0f40_9463).is_none()); // No 128-bit input lane.
}

#[test]
fn rust_engine_widens_absolute_differences() {
    let mut registers = Registers::new(CODE, 0);
    registers.simd[19] = [0xffff_ffff_ffff_ffff, 0];
    let uabdl = super::vector::decode(0x2e32_7262).expect("uabdl");
    super::vector::step(&mut registers, uabdl);
    assert_eq!(registers.simd[2], [0x00ff_00ff_00ff_00ff; 2]);
    registers.simd[0] = [0xffff_ffff_ffff_ffff; 2];
    registers.simd[1] = [0, 0x8000_8000_8000_8000];
    registers.simd[2] = [0, 0x7fff_7fff_7fff_7fff];
    let sabal2 = super::vector::decode(0x4e62_5020).expect("sabal2");
    super::vector::step(&mut registers, sabal2);
    assert_eq!(registers.simd[0], [0x0000_fffe_0000_fffe; 2]);
}

#[test]
fn rust_engine_updates_protection_and_unmaps_hot_and_cold_pages() -> anyhow::Result<()> {
    let mut engine = aarch64::Interpreter::new();
    let adjacent = DATA + PAGE as u64;
    let range = DATA..adjacent + PAGE as u64;
    engine.map_page(DATA, READ | WRITE, [1; PAGE])?;
    engine.map_page(adjacent, READ | WRITE, [2; PAGE])?;
    assert_eq!(engine.read_page(DATA)?[0], 1);
    engine.protect(range.clone(), READ)?;
    assert!(engine.write_page(DATA, 0, &[3]).is_err());
    assert!(engine.write_page(adjacent, 0, &[3]).is_err());
    assert_eq!(engine.read_page(adjacent)?[0], 2);
    engine.unmap(range)?;
    assert!(engine.read_page(DATA).is_err());
    assert!(engine.read_page(adjacent).is_err());
    engine.map_page(adjacent, READ | WRITE, [4; PAGE])?;
    assert_eq!(engine.read_page(adjacent)?[0], 4);
    assert!(engine.read_page(DATA).is_err());
    engine.map_page(DATA, READ, [5; PAGE])?;
    assert_eq!(engine.read_page(DATA)?[0], 5);
    assert_eq!(engine.read_page(adjacent)?[0], 4);
    assert!(engine.write_page(DATA, 0, &[6]).is_err());
    Ok(())
}

#[test]
fn rust_engines_see_shared_code_changes_made_through_an_alias() -> anyhow::Result<()> {
    let page = SharedMemory::in_memory().allocate()?;
    page.write(0, &text_page(&[0xd280_0020, 0xd400_0001]))?;
    let mut runner = aarch64::Interpreter::new();
    let mut writer = aarch64::Interpreter::new();
    let initial = Registers::new(CODE, 0);
    runner.reset(&initial)?;
    runner.map_shared(CODE, READ | EXECUTE, &page)?;
    writer.map_shared(DATA, READ | WRITE, &page)?;
    assert_eq!(runner.run(2)?.registers[0], 1);
    writer.write_page(DATA, 0, &0xd280_0060u32.to_le_bytes())?;
    runner.restore_registers(&initial, false)?;
    assert_eq!(runner.run(2)?.registers[0], 3);
    Ok(())
}

#[test]
fn rust_shared_write_clears_exclusive_reservations_through_aliases() -> anyhow::Result<()> {
    let page = SharedMemory::in_memory().allocate()?;
    page.write(0, &7u64.to_le_bytes())?;
    let mut initial = Registers::new(CODE, 0);
    initial.x[4] = DATA;
    let mut runner = aarch64::Interpreter::new();
    let mut writer = aarch64::Interpreter::new();
    runner.reset(&initial)?;
    runner.map_page(
        CODE,
        READ | EXECUTE,
        text_page(&[0xc85f_7c85, 0xc809_fc85, 0xd400_0001]),
    )?;
    runner.map_shared(DATA, READ | WRITE, &page)?;
    writer.map_shared(DATA + PAGE as u64, READ | WRITE, &page)?;
    assert_eq!(runner.run(1)?.registers[5], 7);
    writer.write_page(DATA + PAGE as u64, 0, &9u64.to_le_bytes())?;
    assert_eq!(runner.run(2)?.registers[9], 1);
    assert_eq!(runner.read_page(DATA)?[..8], 9u64.to_le_bytes());
    Ok(())
}

#[test]
#[cfg(kakuji_kwemu)]
#[ignore = "CPU throughput measurement"]
fn compare_cpu_throughput() -> anyhow::Result<()> {
    let mut reference = kwemu::Kwemu::start(Path::new(crate::artifacts::CPU_HELPER))?;
    let mut candidate = aarch64::Interpreter::new();
    for (name, words, loops, syscalls) in [
        ("arithmetic", ARITHMETIC, 2_000_000, false),
        ("memory", MEMORY, 1_000_000, false),
        ("syscalls", SYSCALLS, 10_000, true),
    ] {
        let mut baselines = Vec::new();
        let mut samples = Vec::new();
        for sample in 0..8 {
            let (baseline, expected, expected_memory, expected_count) =
                run_case(&mut reference, words, loops, syscalls)?;
            let (elapsed, actual, memory, count) =
                run_case(&mut candidate, words, loops, syscalls)?;
            assert_eq!(actual, expected);
            assert_eq!(memory, expected_memory);
            assert_eq!(count, expected_count);
            if sample != 0 {
                baselines.push(baseline);
                samples.push(elapsed);
            }
        }
        baselines.sort_unstable();
        samples.sort_unstable();
        let reference = baselines[baselines.len() / 2].as_secs_f64() * 1000.0;
        let candidate = samples[samples.len() / 2].as_secs_f64() * 1000.0;
        eprintln!(
            "{name} ({loops} iterations): kwemu {reference:.2} ms, Rust {candidate:.2} ms, {:.2}×",
            reference / candidate
        );
    }
    let mut baselines = Vec::new();
    let mut samples = Vec::new();
    for sample in 0..8 {
        let baseline = page_transfers(&mut reference)?;
        let elapsed = page_transfers(&mut candidate)?;
        if sample != 0 {
            baselines.push(baseline);
            samples.push(elapsed);
        }
    }
    baselines.sort_unstable();
    samples.sort_unstable();
    eprintln!(
        "map/write/read (512 pages): kwemu {:.2} ms, Rust {:.2} ms",
        baselines[3].as_secs_f64() * 1000.0,
        samples[3].as_secs_f64() * 1000.0,
    );
    Ok(reference.finish()?)
}

#[test]
fn rust_pair_preserves_both_registers_and_memory_across_faults() -> anyhow::Result<()> {
    let boundary = DATA + PAGE as u64;
    let mut initial = Registers::new(CODE, 0);
    initial.x[0] = 0x0706_0504_0302_0100;
    initial.x[1] = 0x0f0e_0d0c_0b0a_0908;
    initial.x[4] = boundary - 7;
    let mut engine = aarch64::Interpreter::new();
    engine.reset(&initial)?;
    engine.map_page(
        CODE,
        READ | EXECUTE,
        text_page(&[
            0xa881_0480, // stp x0, x1, [x4], #16
            0xa9ff_0c82, // ldp x2, x3, [x4, #-16]!
            0xd400_0001,
        ]),
    )?;
    engine.map_page(DATA, READ | WRITE, [0xff; PAGE])?;
    engine.map_page(boundary, READ, [0xff; PAGE])?;
    assert_eq!(
        engine.run(1)?.stop,
        Stop::Fault {
            address: boundary,
            access: Access::Write
        }
    );
    assert_eq!(engine.save_registers()?, initial);
    assert_eq!(engine.read_page(DATA)?, [0xff; PAGE]);
    assert_eq!(engine.read_page(boundary)?, [0xff; PAGE]);
    let second = boundary..boundary + PAGE as u64;
    engine.protect(second.clone(), READ | WRITE)?;
    assert_eq!(engine.run(1)?.registers[4], boundary + 9);
    assert_eq!(&engine.read_page(DATA)?[PAGE - 7..], &[0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(
        &engine.read_page(boundary)?[..9],
        &[7, 8, 9, 10, 11, 12, 13, 14, 15]
    );
    let before_load = engine.save_registers()?;
    engine.protect(second.clone(), 0)?;
    assert_eq!(
        engine.run(1)?.stop,
        Stop::Fault {
            address: boundary,
            access: Access::Read
        }
    );
    assert_eq!(engine.save_registers()?, before_load);
    engine.protect(second, READ)?;
    let event = engine.run(2)?;
    assert_eq!(event.stop, Stop::Syscall);
    assert_eq!(event.registers[2..4], initial.x[0..2]);
    assert_eq!(event.registers[4], initial.x[4]);
    Ok(())
}

#[test]
fn rust_pair_respects_the_memory_budget_and_copy_on_write() -> anyhow::Result<()> {
    use crate::guest::memory_budget::MemoryBudget;
    let budget = MemoryBudget::new(2 * PAGE as u64);
    let original = budget.allocate(&[0xff; PAGE])?;
    let occupied = budget.allocate(&[0; PAGE])?;
    let mut engine = aarch64::Interpreter::new();
    let mut initial = Registers::new(CODE, DATA + PAGE as u64);
    initial.x[6] = 1;
    initial.x[7] = 2;
    engine.reset(&initial)?;
    engine.map_page(
        CODE,
        READ | EXECUTE,
        text_page(&[
            0xa9bf_7fff, // stp xzr, xzr, [sp, #-16]!
            0xa8c1_1fe6, // ldp x6, x7, [sp], #16
            0xd400_0001,
        ]),
    )?;
    engine.map_managed(DATA, READ | WRITE, original.clone())?;
    assert_eq!(engine.run(1)?.stop, Stop::OutOfMemory);
    assert_eq!(engine.save_registers()?, initial);
    assert_eq!(engine.read_page(DATA)?, [0xff; PAGE]);
    drop(occupied);
    let event = engine.run(3)?;
    assert_eq!(event.stop, Stop::Syscall);
    assert_eq!(event.registers[6..8], [0, 0]);
    assert_eq!(event.sp, initial.sp);
    assert_eq!(&engine.read_page(DATA)?[PAGE - 16..], &[0; 16]);
    assert_eq!(*original.bytes(), [0xff; PAGE]);
    assert_eq!(budget.used(), 2 * PAGE as u64);
    engine.unmap(DATA..DATA + PAGE as u64)?;
    assert_eq!(budget.used(), PAGE as u64);
    drop(original);
    assert_eq!(budget.used(), 0);
    Ok(())
}

#[test]
fn a_store_to_a_shared_alias_replaces_the_next_instruction() -> anyhow::Result<()> {
    let page = SharedMemory::in_memory().allocate()?;
    page.write(
        0,
        &text_page(&[
            0xb900_0041, // str w1, [x2]
            0xd280_0020, // mov x0, #1
            0xd400_0001, // svc #0
        ]),
    )?;
    let mut registers = Registers::new(CODE, 0);
    registers.x[1] = 0xd280_0060; // mov x0, #3
    registers.x[2] = DATA + 4;
    let mut engine = aarch64::Interpreter::new();
    engine.reset(&registers)?;
    engine.map_shared(CODE, READ | EXECUTE, &page)?;
    engine.map_shared(DATA, READ | WRITE, &page)?;
    let event = engine.run(3)?;
    assert_eq!(event.stop, Stop::Syscall);
    assert_eq!(event.instructions, 3);
    assert_eq!(event.registers[0], 3);
    Ok(())
}
