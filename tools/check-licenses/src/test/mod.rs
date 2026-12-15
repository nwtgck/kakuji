use super::*;

const ROOT: &str = "0|kakuji v0.1.0 (/local/checkout)||\n";

fn runtime(rows: &str) -> String {
    let tree = parse(&format!("{ROOT}{rows}")).unwrap();
    findings(&tree, &tree).unwrap()
}

#[test]
fn losing_the_mit_option_requires_review() {
    let before = runtime("1|codec v1.0.0|MIT OR Apache-2.0|std");
    assert!(before.is_empty());
    let after = runtime("1|codec v1.1.0|Apache-2.0|std");
    assert!(after.contains("codec v1.1.0"));
    assert!(check(&after, &before, false).is_err());
}

#[test]
fn removing_a_direct_dependency_keeps_the_transitive_finding() {
    let direct = "1|ring v0.17.14|Apache-2.0 AND ISC|alloc\n";
    let transitive =
        "1|rustls v0.23.48|MIT OR Apache-2.0|ring\n2|ring v0.17.14|Apache-2.0 AND ISC|alloc";
    let before = runtime(&format!("{direct}{transitive}"));
    let after = runtime(transitive);
    assert!(before.contains("kakuji -> ring v0.17.14"));
    assert!(after.contains("kakuji -> rustls v0.23.48 -> ring v0.17.14"));
    assert!(check(&after, &before, false).is_err());
    assert!(check(&after, &after, true).is_err());
}

#[test]
fn pending_is_a_snapshot_only() {
    let pending = runtime("1|codec v1.0.0|Apache-2.0|std");
    assert!(check(&pending, &pending, false).is_ok());
    assert!(check(&pending, &pending, true).is_err());
    assert!(check("", &pending, true).is_ok());
    for changed in [
        pending.replace("1.0.0", "1.1.0"),
        pending.replace("std", "alloc"),
        pending.replace("Apache-2.0", "LicenseRef-Custom"),
        String::new(),
    ] {
        assert!(check(&changed, &pending, false).is_err());
    }
}

#[test]
fn missing_or_unrecognized_licenses_require_review() {
    for license in [
        "",
        "LicenseRef-MIT",
        "MIT AND LicenseRef-Other",
        "CDLA-Permissive-2.0",
    ] {
        assert!(!reviewed(license, false));
        assert!(!reviewed(license, true));
    }
}

#[test]
fn distinguish_build_and_runtime_uses() {
    let all = parse(&format!("{ROOT}1|helper v1.0.0|LicenseRef-Custom|std")).unwrap();
    assert!(
        findings(&Tree::new(), &all)
            .unwrap()
            .contains("build helper")
    );
    assert!(findings(&all, &all).unwrap().contains("runtime helper"));
    assert!(findings(&all, &Tree::new()).is_err());
    let unicode = "(MIT OR Apache-2.0) AND Unicode-3.0";
    assert!(reviewed(unicode, true));
    assert!(!reviewed(unicode, false));
}

#[test]
fn invalid_trees_fail_the_check() {
    assert!(parse("").is_err());
    assert!(parse(&format!("{ROOT}{ROOT}")).is_err());
    assert!(parse(&format!("{ROOT}2|crate v1.0.0|MIT|std")).is_err());
    assert!(parse(&format!("{ROOT}1|crate v1.0.0|MIT")).is_err());
}
