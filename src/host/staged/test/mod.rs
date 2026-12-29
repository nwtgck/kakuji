use super::*;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;

#[test]
fn writable_output_directory_does_not_need_listing_permission() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("result");
    // Keep a handle for cleanup, even on filesystems where looking up a
    // directory by path also requires being able to read it.
    let cleanup = File::open(dir.path())?;
    cleanup.set_permissions(fs::Permissions::from_mode(0o300))?;
    let result = (|| -> io::Result<()> {
        let mut stage = Publisher::replace(path.clone())?;
        stage.file().write_all(b"complete")?;
        stage.publish()?;
        Destination::bind(path.clone())?.existing_disk()?;
        Destination::bind(dir.path().join("events"))?.new_log()?;
        Ok(())
    })();
    cleanup.set_permissions(fs::Permissions::from_mode(0o700))?;
    result?;
    assert_eq!(fs::read(path)?, b"complete");
    assert!(dir.path().join("events").is_file());
    Ok(())
}

#[test]
fn replacing_a_file_and_aborting_a_replacement_preserve_other_entries() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let output = dir.path().join("result");
    let other = dir.path().join(".kakuji-other");
    fs::write(&other, b"other")?;
    fs::write(&output, b"old")?;
    for mut stage in [
        Publisher::replace(output.clone())?,
        Publisher::named(Destination::bind(output.clone())?)?,
    ] {
        stage.file().write_all(b"complete")?;
        stage.publish()?;
        assert_eq!(fs::read(&output)?, b"complete");
        assert_eq!(fs::metadata(&output)?.permissions().mode() & 0o077, 0);
        let mut abandoned = Publisher::replace(output.clone())?;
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
    let target = dir.path().join("directory");
    let mut stage = Publisher::replace(target.clone())?;
    stage.file().write_all(b"in progress")?;
    assert_eq!(fs::read_dir(dir.path())?.count(), 0);
    fs::create_dir(&target)?;
    assert!(stage.publish().is_err());
    assert!(target.is_dir());
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn an_unlinkable_file_is_copied_from_the_start() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let mut file = tempfile::NamedTempFile::new_in(dir.path())?.into_file();
    file.write_all(b"whole image")?;
    let output = dir.path().join("output");
    link_finished(file, Destination::bind(output.clone())?)?;
    assert_eq!(fs::read(output)?, b"whole image");
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}

#[test]
fn publication_and_cleanup_stay_in_the_selected_directory() -> io::Result<()> {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir()?;
    let original = root.path().join("original");
    let elsewhere = root.path().join("elsewhere");
    let link = root.path().join("choice");
    fs::create_dir(&original)?;
    fs::create_dir(&elsewhere)?;
    fs::write(elsewhere.join("out"), "keep")?;
    symlink(&original, &link)?;
    let mut writer = Publisher::replace(link.join("out"))?;
    let abandoned = Publisher::named(Destination::bind(link.join("another"))?)?;
    writer.file().write_all(b"complete")?;
    fs::remove_file(&link)?;
    symlink(&elsewhere, &link)?;
    writer.publish()?;
    drop(abandoned);
    assert_eq!(fs::read(original.join("out"))?, b"complete");
    assert_eq!(fs::read(elsewhere.join("out"))?, b"keep");
    for directory in [original, elsewhere] {
        assert_eq!(fs::read_dir(directory)?.count(), 1);
    }
    Ok(())
}

#[test]
fn replacing_a_staging_name_does_not_publish_or_remove_the_replacement() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let output = dir.path().join("out");
    let writer = Publisher::named(Destination::bind(output.clone())?)?;
    let temporary = dir.path().read_dir()?.next().unwrap()?.path();
    fs::remove_file(&temporary)?;
    fs::write(&temporary, b"unrelated")?;
    assert!(writer.publish().is_err());
    assert!(!output.try_exists()?);
    assert_eq!(fs::read(temporary)?, b"unrelated");
    Ok(())
}

#[test]
fn a_directory_spelling_is_never_reduced_to_a_file_name() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    for spelling in ["image/", "image/.", ".", "..", "image/.."] {
        let path = dir.path().join(spelling);
        assert_eq!(
            validate_output_path(&path).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(Destination::bind(path).is_err());
    }
    validate_output_path(&dir.path().join("missing/./image"))?;
    Ok(())
}
