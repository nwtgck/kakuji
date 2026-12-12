use super::{arguments, structure_fields};

#[test]
fn nested_attributes_and_constant_expressions_stay_in_their_arguments() -> anyhow::Result<()> {
    let args = arguments(
        "ptr byval({ i64, ptr }) %x, ptr getelementptr ([4 x i8], ptr @a, i64 0, i64 2)) #1",
    )?;
    assert_eq!(
        args,
        [
            "ptr byval({ i64, ptr }) %x",
            "ptr getelementptr ([4 x i8], ptr @a, i64 0, i64 2)"
        ]
    );
    Ok(())
}

#[test]
fn nested_structure_fields_keep_their_indices() -> anyhow::Result<()> {
    let fields =
        structure_fields(r#"{ i32, [2 x { i8, i64 }], <{ i16, ptr }>, %"name,with,commas" }"#)?;
    assert_eq!(
        fields,
        [
            "i32",
            "[2 x { i8, i64 }]",
            "<{ i16, ptr }>",
            r#"%"name,with,commas""#
        ]
    );
    Ok(())
}

#[test]
fn empty_lists_have_no_fields() -> anyhow::Result<()> {
    assert!(arguments(") #1")?.is_empty());
    assert!(structure_fields("{}")?.is_empty());
    Ok(())
}

#[test]
fn invalid_delimiters_and_missing_fields_are_rejected() {
    for invalid in [
        "i32 %a,)",
        ", i64 %b)",
        "ptr byval([3 x i8}) %x)",
        "ptr %x",
        "ptr %\"a)",
    ] {
        assert!(arguments(invalid).is_err(), "{invalid}");
    }
    for invalid in ["{ i8,, ptr }", "{ [2 x i8 }", "{ ptr } more", "opaque"] {
        assert!(structure_fields(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn structure_return_attribute_does_not_end_the_parameter_list() -> anyhow::Result<()> {
    let args = arguments(
        "ptr sret(%struct.open_how) align 8 %out, i32 %flags, i16 %mode) local_unnamed_addr #0 {",
    )?;
    assert_eq!(
        args,
        [
            "ptr sret(%struct.open_how) align 8 %out",
            "i32 %flags",
            "i16 %mode"
        ]
    );
    Ok(())
}
