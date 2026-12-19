use super::*;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;

#[test]
fn replacing_a_file_and_aborting_a_replacement_preserve_other_entries() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let output = dir.path().join("result");
    let other = dir.path().join(".kakuji-other");
    fs::write(&other, b"other")?;
    fs::write(&output, b"old")?;
    for mut stage in [
        StagedFile::new_in(dir.path())?,
        StagedFile::Named(named(dir.path())?),
    ] {
        stage.file().write_all(b"complete")?;
        stage.publish(&output)?;
        assert_eq!(fs::read(&output)?, b"complete");
        assert_eq!(fs::metadata(&output)?.permissions().mode() & 0o077, 0);
        let mut abandoned = StagedFile::new_in(dir.path())?;
        abandoned.file().write_all(b"partial")?;
        drop(abandoned);
        assert_eq!(fs::read(&output)?, b"complete");
    }
    assert_eq!(fs::read(&other)?, b"other");
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn an_interrupted_write_needs_no_destructor_on_tmpfile_filesystems() -> io::Result<()> {
    use rustix::fs::{Mode, OFlags, open};
    let dir = tempfile::tempdir()?;
    let flags = OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC;
    if open(dir.path(), flags, Mode::RUSR | Mode::WUSR).is_err() {
        return Ok(());
    }
    let mut stage = StagedFile::new_in(dir.path())?;
    stage.file().write_all(b"in progress")?;
    assert_eq!(fs::read_dir(dir.path())?.count(), 0);
    let target = dir.path().join("directory");
    fs::create_dir(&target)?;
    assert!(stage.publish(&target).is_err());
    assert!(target.is_dir());
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn an_unlinkable_file_is_copied_from_the_start() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let mut file = named(dir.path())?.into_file();
    file.write_all(b"whole image")?;
    let output = dir.path().join("output");
    StagedFile::Anonymous(file).publish(&output)?;
    assert_eq!(fs::read(output)?, b"whole image");
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}
