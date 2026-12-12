use std::fs::{self, File};
use std::process::Command;

use super::KAKUJI_BIN;

fn archive() -> anyhow::Result<Vec<u8>> {
    let mut tar = tar::Builder::new(Vec::new());
    for (path, bytes) in [
        (
            "manifest.json",
            br#"[{"Config":"config.json","Layers":[]}]"#.as_slice(),
        ),
        (
            "config.json",
            br#"{"architecture":"arm64","os":"linux","config":{}}"#.as_slice(),
        ),
    ] {
        let mut header = tar::Header::new_ustar();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, path, bytes)?;
    }
    Ok(tar.into_inner()?)
}

#[test]
fn prepared_bytes_match_on_pipes_and_files() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("image");
    let named = dir.path().join("named");
    fs::write(&input, archive()?)?;
    let mut prepare = Command::new(KAKUJI_BIN);
    prepare.arg("prepare").arg(&input);
    let pipe = prepare.output()?;
    assert!(pipe.status.success(), "{pipe:?}");
    assert!(pipe.stderr.is_empty());
    assert!(pipe.stdout.starts_with(b"KAKUJI\0"));
    let file = prepare.arg("-o").arg(&named).output()?;
    assert!(file.status.success(), "{file:?}");
    assert!(file.stdout.is_empty() && file.stderr.is_empty());
    assert_eq!(fs::read(named)?, pipe.stdout);
    Ok(())
}

#[test]
fn prepare_errors_never_enter_the_binary_stream() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("bad-image");
    let path = dir.path().join("merged");
    let mut prepare = Command::new(KAKUJI_BIN);
    prepare.arg("prepare").arg(&input);
    // Exercise both launcher and worker errors, including shell-style 2>&1.
    for exists in [false, true] {
        if exists {
            fs::write(&input, b"invalid")?;
        }
        let individual = prepare.output()?;
        assert!(!individual.status.success());
        assert!(individual.stdout.is_empty());
        assert!(!individual.stderr.is_empty());
        let merged = File::create(&path)?;
        let status = Command::new(KAKUJI_BIN)
            .arg("prepare")
            .arg(&input)
            .stdout(merged.try_clone()?)
            .stderr(merged)
            .status()?;
        assert_eq!(status.code(), individual.status.code());
        assert_eq!(fs::metadata(&path)?.len(), 0);
    }
    Ok(())
}
