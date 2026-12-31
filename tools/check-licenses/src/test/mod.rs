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
fn zstd_requires_the_reviewed_library_and_notices() {
    let data = "1|zstd-sys v2.2.1+zstd.1.6.0|BSD-3-Clause AND BSD-2-Clause|std";
    assert!(runtime(data).is_empty());
    for changed in [
        data.replace("zstd-sys", "other"),
        data.replace("2.2.1", "2.2.2"),
        data.replace("1.6.0", "1.6.1"),
        data.replace(" AND BSD-2-Clause", ""),
        data.replace("|std", "|legacy,std"),
    ] {
        assert!(!runtime(&changed).is_empty());
    }
}

#[test]
fn only_the_reviewed_certificate_table_is_covered() {
    let data = "1|webpki-roots v1.0.12|CDLA-Permissive-2.0|";
    assert!(runtime(data).is_empty());
    for changed in [
        data.replace("webpki-roots", "other"),
        data.replace("1.0.12", "1.0.13"),
        data.replace("CDLA-Permissive-2.0", "LicenseRef-Other"),
        format!("{data}extra"),
    ] {
        assert!(!runtime(&changed).is_empty());
    }
}

#[test]
fn graviola_requires_the_reviewed_files_and_local_provider() {
    let row = "1|graviola v0.4.6|Apache-2.0 OR ISC OR MIT-0|default";
    let upstream = row.replace("graviola", "rustls-graviola");
    let provider = upstream.replace(
        "0.4.6",
        "0.4.6 (/local/checkout/third-party/rustls-graviola)",
    );
    assert!(runtime(&format!("{row}\n{provider}")).is_empty());
    for changed in [
        row.replace("graviola", "other"),
        row.replace("0.4.6", "0.4.7"),
        row.replace("Apache-2.0 OR ISC OR MIT-0", "MIT"),
        upstream,
        provider.replace("/local/checkout", "/different"),
        provider.replace("0.4.6", "0.4.7"),
        provider.replace(" OR ISC", " AND ISC"),
        format!("{provider},extra"),
    ] {
        assert!(!runtime(&changed).is_empty());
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
