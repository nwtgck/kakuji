use super::*;
use std::os::unix::fs::{PermissionsExt as _, symlink};

#[test]
fn registration_names_are_bounded_single_line_identifiers() {
    let longest = "a".repeat(255);
    for name in ["a", "0.test-name_1", longest.as_str()] {
        assert_eq!(name.parse::<ContainerName>().unwrap().as_str(), name);
    }
    for name in ["", "-name", "a/b", "a\nb", "a\rb", "a\0b", &"a".repeat(256)] {
        assert!(name.parse::<ContainerName>().is_err(), "{name:?}");
    }
}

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
    assert_eq!(guard.file.metadata()?.mode() & 0o777, 0o700);
    drop(guard);
    let link = tmp.path().join("redirect");
    symlink(&root, &link)?;
    assert!(lock(&link).is_err());
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
    assert!(lock(&root).is_err());
    Ok(())
}

#[test]
fn cleanup_uses_the_open_registry_even_if_its_path_changes() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("registry");
    let moved = tmp.path().join("moved");
    let guard = lock(&root)?;
    let id = "f".repeat(64);
    let mut registration = Registration::reserve(guard, &id)?;
    registration.release_directory()?;
    fs::rename(&root, &moved)?;
    fs::create_dir(&root)?;
    fs::write(root.join(&id), "other")?;
    drop(registration);
    assert!(!moved.join(&id).exists());
    assert_eq!(fs::read(root.join(&id))?, b"other");
    Ok(())
}

#[test]
fn failed_setup_does_not_remove_a_replacement_record() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("registry");
    let guard = lock(&root)?;
    let id = "a".repeat(64);
    let registration = Registration::reserve(guard, &id)?;
    fs::rename(&registration.paths.record, root.join("moved"))?;
    fs::write(&registration.paths.record, "other")?;
    drop(registration);
    assert_eq!(fs::read(root.join(id))?, b"other");
    Ok(())
}

#[test]
fn a_locked_record_reserves_a_name_before_launch_and_is_reclaimed_after_exit() -> anyhow::Result<()>
{
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("registry");
    let guard = lock(&root)?;
    let paths = Paths::new(&root, &"f".repeat(64));
    let mut owner = File::create_new(&paths.record)?;
    owner.lock()?;
    writeln!(owner, "test\nalpine:3")?;
    let entries = records(&guard)?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].info.name.as_deref(), Some("test"));
    assert!(!entries[0].running());
    writeln!(owner, "1 2 3 4")?;
    // A replaced path must not turn a stale record into a live container,
    // and cleanup must not delete unrelated files.
    symlink(&paths.record, &paths.control)?;
    fs::write(&paths.stop, "keep")?;
    assert!(!records(&guard)?[0].running());
    drop(owner);
    assert!(records(&guard)?.is_empty());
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
    let guard = lock(&root)?;
    let mut owners = Vec::new();
    for (prefix, name) in [("aa", ""), ("ab", ""), ("ff", "a")] {
        let id = prefix.repeat(32);
        let mut owner = File::create_new(root.join(id))?;
        owner.lock()?;
        writeln!(owner, "{name}\nalpine:3")?;
        owners.push(owner);
    }
    assert_eq!(select(records(&guard)?, "a")?.info.id, "ff".repeat(32));
    assert_eq!(select(records(&guard)?, "aa")?.info.id, "aa".repeat(32));
    owners.pop();
    assert!(select(records(&guard)?, "a").is_err());
    assert!(select(records(&guard)?, "").is_err());
    Ok(())
}
