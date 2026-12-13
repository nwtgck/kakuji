use super::*;

fn translate(ir: &str, returns: &'static str) -> anyhow::Result<String> {
    let spec = FunctionSpec {
        name: "probe",
        returns,
        params: &["i32"],
        takes_memblock: false,
    };
    let mut output = Vec::new();
    translate_module(ir.as_bytes(), &mut output, &[spec], None, Emission::Plain)?;
    Ok(String::from_utf8(output)?)
}

#[test]
fn unsigned_division_requires_a_nonzero_constant() -> anyhow::Result<()> {
    let source = "define i64 @probe(i32 %x) {
        entry:
          %wide = zext i32 %x to i64
          %ticks = udiv i64 %wide, 10000000
          ret i64 %ticks
        }";
    assert!(translate(source, "i64")?.contains("v_ticks = v_wide / 10000000u64;"));
    for divisor in ["0", "%wide"] {
        assert!(translate(&source.replace("10000000", divisor), "i64").is_err());
    }
    Ok(())
}

#[test]
fn zero_extension_does_not_keep_the_sign_bits_of_a_phi_literal() -> anyhow::Result<()> {
    let output = translate(
        "define i32 @probe(i32 %x) {
        entry:
          %cond = icmp ne i32 %x, 0
          br i1 %cond, label %a, label %b
        a:
          br label %merge
        b:
          br label %merge
        merge:
          %byte = phi i8 [ -1, %a ], [ 0, %b ]
          %wide = zext i8 %byte to i32
          ret i32 %wide
        }",
        "i32",
    )?;
    assert!(output.contains("Block::v_a => 255u64,"));
    Ok(())
}

#[test]
fn zero_extension_of_a_negative_literal_uses_the_source_width() -> anyhow::Result<()> {
    let output = translate(
        "define i32 @probe(i32 %x) {
        entry:
          %wide = zext i16 -2 to i32
          ret i32 %wide
        }",
        "i32",
    )?;
    assert!(output.contains("v_wide = 65534u64;"));
    Ok(())
}

#[test]
fn negative_one_is_a_single_bit_before_boolean_operations_and_sign_extension() -> anyhow::Result<()>
{
    let output = translate(
        "define i64 @probe(i32 %x) {
        entry:
          %cond = icmp ne i32 %x, 0
          %left = select i1 %cond, i1 -1, i1 false
          %bit = xor i1 %left, -1
          %signed = sext i1 -1 to i64
          %v = select i1 %bit, i64 %signed, i64 0
          ret i64 %v
        }",
        "i64",
    )?;
    assert!(output.contains("if v_cond != 0 { 1u64 } else { 0u64 }"));
    assert!(output.contains("v_bit = v_left ^ 1u64;"));
    assert!(output.contains("v_signed = 0u64.wrapping_sub(1u64);"));
    Ok(())
}

#[test]
fn signed_comparisons_use_the_actual_sign_bit() -> anyhow::Result<()> {
    let output = translate(
        "define i1 @probe(i32 %x) {
        entry:
          %v = trunc i32 %x to i3
          %neg = icmp slt i3 %v, 0
          %positive = icmp sgt i1 %neg, false
          ret i1 %positive
        }",
        "i1",
    )?;
    // i3 7 and i1 true both represent -1.
    assert!(output.contains("((v_v << 5) as i8) < ((0u64 << 5) as i8)"));
    assert!(output.contains("((v_neg << 7) as i8) > ((0u64 << 7) as i8)"));
    Ok(())
}

#[test]
fn switch_masks_both_the_selector_and_the_case_to_three_bits() -> anyhow::Result<()> {
    let output = translate(
        "define i32 @probe(i32 %x) {
        entry:
          %v = trunc i32 %x to i3
          switch i3 %v, label %miss [
            i3 -1, label %found
          ]
        found:
          ret i32 127
        miss:
          ret i32 0
        }",
        "i32",
    )?;
    assert!(output.contains("match v_v & 7 {"));
    assert!(output.contains("7 => Block::v_found,"));
    Ok(())
}

#[test]
fn truncating_a_64_bit_value_to_a_byte_preserves_only_the_low_bits() -> anyhow::Result<()> {
    let output = translate(
        "define i8 @probe(i32 %x) {
        entry:
          %wide = zext i32 %x to i64
          %low = trunc i64 %wide to i8
          ret i8 %low
        }",
        "i8",
    )?;
    assert!(output.contains("v_low = u64::from(v_wide as u8)"));
    Ok(())
}

#[test]
fn arm64_atomic_add_return_stores_and_returns_the_sum() -> anyhow::Result<()> {
    let ir = r#"define i64 @probe(ptr %counter, i64 %delta) {
        entry:
          %pair = call { i64, i64 } asm sideeffect "// atomic64_add_return\0A\09prfm\09pstl1strm, $2\0A1:\09ldxr\09$0, $2\0A\09add\09$0, $0, $3\0A\09stlxr\09${1:w}, $0, $2\0A\09cbnz\09${1:w}, 1b\0A\09dmb ish", "=&r,=&r,=*Q,Ir,*Q,~{memory}"(ptr elementtype(i64) %counter, i64 %delta, ptr elementtype(i64) %counter)
          %sum = extractvalue { i64, i64 } %pair, 0
          ret i64 %sum
        }"#;
    let emit = |ir: &str| -> anyhow::Result<String> {
        let spec = FunctionSpec {
            name: "probe",
            returns: "i64",
            params: &["ptr", "i64"],
            takes_memblock: false,
        };
        let mut output = Vec::new();
        translate_module(ir.as_bytes(), &mut output, &[spec], None, Emission::Syscall)?;
        Ok(String::from_utf8(output)?)
    };
    let output = emit(ir)?;
    assert!(
        output.contains("v_pair = read_u64(memory, v_counter)?.wrapping_add(v_delta);"),
        "{output}"
    );
    assert!(output.contains("write_u64(memory, v_counter, v_pair)?;"));
    assert!(output.contains("v_sum = v_pair;"));
    assert!(emit(&ir.replace("%counter)", "%other)")).is_err());
    assert!(emit(&ir.replace(r"\09add\09", r"\09sub\09")).is_err());
    Ok(())
}
