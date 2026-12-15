use super::{KAKUJI_BIN, container_sessions::Fixture};
use anyhow::ensure;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::process::Command;

#[test]
fn requires_one_container_and_one_local_path() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    for pair in [
        ["src", "dst"],
        ["a:/src", "b:/dst"],
        ["a:/src", "-"],
        ["a:", "dst"],
    ] {
        let out = Command::new(KAKUJI_BIN)
            .env("HOME", home.path())
            .env("XDG_DATA_HOME", home.path())
            .current_dir(home.path())
            .args(["cont", "cp"])
            .args(pair)
            .output()?;
        assert!(!out.status.success(), "{pair:?}");
        assert!(out.stdout.is_empty() && !out.stderr.is_empty());
    }
    assert!(!home.path().join("dst").exists());
    Ok(())
}

fn copy(
    fixture: &Fixture,
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
) -> anyhow::Result<()> {
    let out = fixture
        .cli()
        .args(["cont", "cp"])
        .arg(source.as_ref())
        .arg(destination.as_ref())
        .output()?;
    ensure!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a tagged linux/arm64 Docker image tar with a POSIX shell and common utilities"]
fn files_and_directories_round_trip_through_a_running_container() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let fixture = Fixture::new()?;
    let _guest = fixture.start(Some("box"), "sleep 90")?;
    let tree = home.path().join("src");
    let file = tree.join("nested/data.bin");
    fs::create_dir_all(tree.join("nested/empty"))?;
    let bytes: Vec<u8> = (0u8..=255).cycle().take(128 * 1024 + 91).collect();
    fs::write(&file, &bytes)?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o751))?;
    fs::write(tree.join("empty"), b"")?;

    // Existing directory, relative guest path, renamed directory, contents only.
    copy(&fixture, &tree, "box:tmp")?;
    let dest = home.path().join("renamed");
    copy(&fixture, "box:/tmp/src", &dest)?;
    assert!(dest.join("nested/empty").is_dir());
    assert_eq!(fs::read(dest.join("empty"))?, b"");
    assert_eq!(fs::read(dest.join("nested/data.bin"))?, bytes);
    assert_eq!(
        fs::metadata(dest.join("nested/data.bin"))?
            .permissions()
            .mode()
            & 0o777,
        0o751
    );
    fs::write(&file, b"replacement")?;
    copy(&fixture, tree.join("."), "box:/tmp/src")?;
    copy(&fixture, "box:/tmp/src/.", &dest)?;
    assert!(!dest.join("src").exists());
    assert_eq!(fs::read(dest.join("nested/data.bin"))?, b"replacement");

    copy(&fixture, &file, "box:/tmp/new")?;
    copy(&fixture, "box:/tmp/new", home.path())?;
    assert_eq!(fs::read(home.path().join("new"))?, b"replacement");
    for bad in [
        "box:/tmp/no-dir/",
        "box:/tmp/no-dir/file",
        "box:/tmp/src/empty/",
    ] {
        let out = fixture
            .cli()
            .args(["container", "cp"])
            .arg(&file)
            .arg(bad)
            .output()?;
        assert!(!out.status.success(), "{bad}");
    }
    Ok(())
}

#[test]
#[ignore = "requires a tagged linux/arm64 Docker image tar with a POSIX shell and common utilities"]
fn neither_guest_nor_destination_links_redirect_a_copy() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let fixture = Fixture::new()?;
    let _guest = fixture.start(Some("box"), "sleep 90")?;
    let setup = fixture
        .cli()
        .args([
            "cont",
            "exec",
            "box",
            "sh",
            "-ec",
            "mkdir -p /tmp/src/child; echo new >/tmp/src/child/file; ln -s /tmp/src /tmp/link",
        ])
        .output()?;
    ensure!(
        setup.status.success(),
        "{}",
        String::from_utf8_lossy(&setup.stderr)
    );

    let outside = home.path().join("outside");
    let dest = home.path().join("dest");
    fs::create_dir(&outside)?;
    fs::create_dir(&dest)?;
    fs::write(outside.join("file"), b"keep")?;
    symlink(&outside, dest.join("child"))?;
    for source in ["box:/tmp/src/.", "box:/tmp/link", "box:/tmp/link/."] {
        let out = fixture
            .cli()
            .args(["cont", "cp", source])
            .arg(&dest)
            .output()?;
        assert!(!out.status.success(), "{source}");
    }
    assert_eq!(fs::read(outside.join("file"))?, b"keep");
    assert!(fs::symlink_metadata(dest.join("child"))?.is_symlink());
    assert_eq!(fs::read_dir(&dest)?.count(), 1);
    Ok(())
}
