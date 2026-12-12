use std::collections::BTreeSet;

use super::UNITS;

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
