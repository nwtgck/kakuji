use super::*;
use std::fs as host;
use std::os::unix::fs::PermissionsExt;

const USER: GuestOwner = [100, 0, 0, 0, 42, 0, 0, 0];

#[test]
fn owners_follow_aliases_and_expire_when_the_watch_is_lost() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("file");
    let file = File::create_new(&path)?;
    let mut records = Records::default();
    if !local(&file) {
        assert!(!records.insert(1, &file, USER));
        assert!(records.queue.is_none());
        return Ok(());
    }
    assert!(records.insert(1, &file, USER));
    drop(file);
    let alias = root.path().join("alias");
    host::hard_link(&path, &alias)?;
    host::remove_file(&path)?;
    host::set_permissions(&alias, host::Permissions::from_mode(0o200))?;
    let st = fs::stat(&alias)?;
    assert_eq!(records.lookup(1, &st), USER);
    assert_eq!(records.lookup(2, &st), ROOT_OWNER);
    let new_file = File::create_new(&path)?;
    assert_eq!(records.lookup(1, &fs::fstat(&new_file)?), ROOT_OWNER);
    let wd = *records.watches.first_key_value().unwrap().0;
    assert!(records.insert(1, &new_file, USER));
    inotify::remove_watch(records.queue.as_ref().unwrap(), wd)?;
    assert_eq!(records.lookup(1, &st), ROOT_OWNER);
    assert_eq!(records.lookup(1, &fs::fstat(&new_file)?), USER);
    assert_eq!(records.owners.len(), 1);
    drop(new_file);
    host::remove_file(&path)?;
    let replacement = File::create_new(&path)?;
    assert_eq!(records.lookup(1, &fs::fstat(&replacement)?), ROOT_OWNER);
    records.drain();
    assert!(records.owners.is_empty() && records.watches.is_empty());
    Ok(())
}

#[test]
fn mkdir_cannot_assign_a_creator_to_a_replacement_directory() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let parent = File::open(root.path())?;
    if !local(&parent) {
        assert!(Creation::begin(&parent).is_none());
        return Ok(());
    }
    let path = root.path().join("new");
    let guard = Creation::begin(&parent).unwrap();
    host::create_dir(&path)?;
    host::rename(&path, root.path().join("moved"))?;
    host::create_dir(&path)?;
    assert!(guard.finish(&parent, b"new").is_none());
    Ok(())
}
