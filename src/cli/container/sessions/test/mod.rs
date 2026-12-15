use super::*;
use std::os::unix::fs::{PermissionsExt as _, symlink};

#[test]
fn namespace_key_uses_the_first_16_sha256_bytes_of_the_raw_path() {
    let path = Path::new(std::ffi::OsStr::from_bytes(b"/home/test/\xff/kakuji"));
    assert_eq!(namespace_key(path), "f4584df4bd5e00ed0a6426ec73a63bef");
}

#[test]
fn refuse_symlinks_and_permissive_registry_directories() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("registry");
    let guard = lock(&root)?;
    assert_eq!(guard.metadata()?.mode() & 0o777, 0o700);
    drop(guard);
    let link = tmp.path().join("redirect");
    symlink(&root, &link)?;
    assert!(lock(&link).is_err());
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
    assert!(lock(&root).is_err());
    Ok(())
}

#[test]
fn a_locked_record_reserves_a_name_before_launch_and_is_reclaimed_after_exit() -> anyhow::Result<()>
{
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("registry");
    let _guard = lock(&root)?;
    let paths = Paths::new(&root, &"f".repeat(64));
    let mut owner = File::create_new(&paths.record)?;
    owner.lock()?;
    writeln!(owner, "test\nalpine:3")?;
    let entries = records(&root)?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].info.name.as_deref(), Some("test"));
    assert!(!entries[0].running());
    writeln!(owner, "1 2 3 4")?;
    // A replaced path must not turn a stale record into a live container,
    // and cleanup must not delete unrelated files.
    symlink(&paths.record, &paths.control)?;
    fs::write(&paths.stop, "keep")?;
    assert!(!records(&root)?[0].running());
    drop(owner);
    assert!(records(&root)?.is_empty());
    assert!(!paths.record.exists());
    assert!(paths.control.is_symlink());
    assert_eq!(fs::read(&paths.stop)?, b"keep");
    Ok(())
}

#[test]
fn only_a_complete_publication_can_mark_a_guest_ready() {
    assert_eq!(ready("1 2 3 4\n"), Some([(1, 2), (3, 4)]));
    for partial in ["", "1 2 3 4", "1 2\n", "1 2 3 -4\n", "1 2 3 4 5\n"] {
        assert!(ready(partial).is_none());
    }
}

#[test]
fn a_short_name_takes_precedence_over_an_id_prefix_but_ambiguous_ids_fail() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("registry");
    let _guard = lock(&root)?;
    let mut owners = Vec::new();
    for (prefix, name) in [("aa", ""), ("ab", ""), ("ff", "a")] {
        let id = prefix.repeat(32);
        let mut owner = File::create_new(root.join(id))?;
        owner.lock()?;
        writeln!(owner, "{name}\nalpine:3")?;
        owners.push(owner);
    }
    assert_eq!(select(records(&root)?, "a")?.info.id, "ff".repeat(32));
    assert_eq!(select(records(&root)?, "aa")?.info.id, "aa".repeat(32));
    owners.pop();
    assert!(select(records(&root)?, "a").is_err());
    assert!(select(records(&root)?, "").is_err());
    Ok(())
}
