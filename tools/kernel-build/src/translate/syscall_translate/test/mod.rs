use std::collections::BTreeSet;

use super::UNITS;

#[test]
fn switch_tables_preserve_negative_errno_and_check_lengths() -> anyhow::Result<()> {
    let table = "private unnamed_addr constant [2 x i64] [i64 99, i64 -22], align 8";
    assert_eq!(
        super::i64_table(table)?,
        [99i64.to_le_bytes(), (-22i64).to_le_bytes()].concat()
    );
    assert!(super::i64_table(&table.replace("2 x", "3 x")).is_err());
    assert!(super::i64_table(&table.replace("i64 99", "i32 99")).is_err());
    Ok(())
}

#[test]
fn syscall_units_have_distinct_output_names() {
    let mut seen = BTreeSet::new();
    for unit in UNITS {
        assert!(
            seen.insert(unit.name),
            "Duplicate syscall module {}",
            unit.name
        );
    }
}

#[test]
fn translated_calls_resolve_to_one_module() {
    // The emitter resolves translated callees by name and argument count.
    let mut seen = BTreeSet::new();
    for unit in UNITS {
        for function in unit.functions {
            let signature = (function.name, function.params.len());
            assert!(
                seen.insert(signature),
                "Ambiguous syscall callee {signature:?}"
            );
        }
    }
}

#[test]
fn peer_access_is_limited_to_dispatch_and_filesystem_operations() {
    for name in [
        "do_el0_svc",
        "vfs_statx",
        "do_sys_openat2",
        "__arm64_sys_lseek",
        "__arm64_sys_getdents64",
    ] {
        assert!(super::uses_peers(name), "{name}");
    }
    for name in [
        "__arm64_sys_getpid",
        "__arm64_sys_read",
        "__arm64_sys_write",
        "do_sys_poll",
        "do_mmap",
    ] {
        assert!(!super::uses_peers(name), "{name}");
    }
}
