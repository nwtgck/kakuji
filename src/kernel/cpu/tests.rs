use std::path::Path;
use std::time::{Duration, Instant};

use crate::guest::shared_memory::SharedMemory;

use super::{Access, EXECUTE, Engine, PAGE, READ, Registers, Stop, WRITE, aarch64, kwemu};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x3_0000;
const ARITHMETIC: &[u32] = &[
    0x9100_0400, // add x0, x0, #1
    0x9b03_0042, // madd x2, x2, x3, x0
    0xf100_0421, // subs x1, x1, #1
    0x54ff_ffa1, // b.ne to the first instruction
    0xd400_0001, // svc #0
];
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
    0xd400_0001, // svc #0
];
const MEMORY: &[u32] = &[
    0xf940_0080, // ldr x0, [x4]
    0x9100_0400, // add x0, x0, #1
    0xf900_0080, // str x0, [x4]
    0xf100_0421, // subs x1, x1, #1
    0x54ff_ff81, // b.ne to the first instruction
    0xd400_0001, // svc #0
];
const SYSCALLS: &[u32] = &[
    0xd280_1588, // mov x8, #172
    0xd400_0001, // svc #0
    0x8b00_0042, // add x2, x2, x0
    0xf100_0421, // subs x1, x1, #1
    0x54ff_ff81, // b.ne to the first instruction
    0xd280_0ba8, // mov x8, #93
    0xd400_0001, // svc #0
];
const VECTOR: &[u32] = &[
    0x4f07_a7e1, // movi v1.8h, #0xff, lsl #8
    0x0e21_4022, // addhn v2.8b, v1.8h, v1.8h
    0x0c00_7082, // st1 {v2.8b}, [x4]
    0x4d40_849f, // ld1 {v31.d}[1], [x4]
    0x4e18_3fe0, // mov x0, v31.d[1]
    0xd400_0001, // svc #0
];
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
    0xd400_0001, // svc #0
];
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
fn rust_engine_matches_kwemu_on_arithmetic_memory_and_syscalls() -> anyhow::Result<()> {
    let mut reference = kwemu::Kwemu::start(Path::new(crate::artifacts::CPU_HELPER))?;
    let mut candidate = aarch64::Interpreter::new();
    for (words, syscalls) in [
        (ARITHMETIC, false),
        (CRC, false),
        (MEMORY, false),
        (SYSCALLS, true),
        (VECTOR, false),
        (EXTRACT, false),
        (PERMUTE, false),
        (FIXED_POINT, false),
        (VECTOR_FLOAT, false),
        (EXCLUSIVE, false),
    ] {
        let (_, expected, expected_memory, expected_count) =
            run_case(&mut reference, words, 257, syscalls)?;
        let (_, actual, memory, count) = run_case(&mut candidate, words, 257, syscalls)?;
        assert_eq!(actual, expected);
        assert_eq!(memory, expected_memory);
        assert_eq!(count, expected_count);
    }
    reference.finish()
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
    reference.finish()
}
