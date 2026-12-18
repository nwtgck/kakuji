use std::fs::{self, File};
use std::io::Read as _;
use std::process::Command;

use anyhow::Context as _;

use super::KAKUJI_BIN;

pub(super) fn archive() -> anyhow::Result<Vec<u8>> {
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
fn in_place_never_creates_or_replaces_an_image() -> anyhow::Result<()> {
    use std::io::Write;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("image.img");
    let output = dir.path().join("events");
    let attempt = || {
        Command::new(KAKUJI_BIN)
            .args(["run", "--in-place", "--event-log"])
            .arg(&output)
            .arg(&path)
            .output()
    };
    assert!(!attempt()?.status.success());
    assert!(!path.try_exists()?);
    let tar = archive()?;
    fs::write(&path, &tar)?;
    let prepared = Command::new(KAKUJI_BIN)
        .arg("prepare")
        .arg(&path)
        .output()?;
    assert!(prepared.status.success());
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(&tar)?;
    let zstd = zstd::stream::encode_all(tar.as_slice(), 1)?;
    for source in [tar, gzip.finish()?, zstd, prepared.stdout, vec![0; 4096]] {
        fs::write(&path, &source)?;
        let result = attempt()?;
        assert!(!result.status.success());
        assert!(String::from_utf8(result.stderr)?.contains("--in-place requires a raw"));
        assert_eq!(fs::read(&path)?, source);
        assert!(!output.try_exists()?);
    }
    Ok(())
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
    fs::write(&named, b"old output")?;
    let file = prepare.arg("-o").arg(&named).output()?;
    assert!(file.status.success(), "{file:?}");
    assert!(file.stdout.is_empty() && file.stderr.is_empty());
    assert_eq!(fs::read(named)?, pipe.stdout);
    Ok(())
}

#[test]
fn prepare_preserves_input_even_through_aliases_and_redirection() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("image");
    let alias = dir.path().join("alias");
    let bytes = archive()?;
    fs::write(&input, &bytes)?;
    fs::hard_link(&input, &alias)?;
    for target in [&input, &alias] {
        let result = Command::new(KAKUJI_BIN)
            .arg("prepare")
            .arg(&input)
            .arg("-o")
            .arg(target)
            .output()?;
        assert!(!result.status.success());
        assert!(String::from_utf8(result.stderr)?.contains("different file"));
        assert_eq!(fs::read(target)?, bytes);
    }
    let redirected = Command::new(KAKUJI_BIN)
        .args(["prepare", "-o"])
        .arg(&input)
        .stdin(File::open(&input)?)
        .output()?;
    assert!(!redirected.status.success());
    let appended = Command::new(KAKUJI_BIN)
        .arg("prepare")
        .arg(&input)
        .stdout(File::options().append(true).open(&alias)?)
        .output()?;
    assert!(!appended.status.success());
    assert_eq!(fs::read(input)?, bytes);
    assert_eq!(fs::read(alias)?, bytes);
    Ok(())
}

#[test]
fn prepare_explains_how_to_save_binary_output_on_a_terminal() -> anyhow::Result<()> {
    let pair = portable_pty::native_pty_system().openpty(Default::default())?;
    let mut reader = pair.master.try_clone_reader()?;
    let path = pair.master.tty_name().context("Missing PTY path")?;
    let tty = File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    let status = Command::new(KAKUJI_BIN)
        .arg("prepare")
        .stdin(std::process::Stdio::null())
        .stdout(tty.try_clone()?)
        .stderr(tty)
        .status()?;
    assert!(!status.success());
    drop(pair.slave);
    let mut message = String::new();
    reader.read_to_string(&mut message)?;
    assert!(
        message.contains("-o") && message.contains("redirect"),
        "{message:?}"
    );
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

#[test]
fn rejected_image_leaves_tty_input_untouched() -> anyhow::Result<()> {
    use std::io::{Seek as _, Write as _};

    let dir = tempfile::tempdir()?;
    let image = dir.path().join("image");
    let mut tar = tar::Builder::new(File::create(&image)?);
    for (path, data) in [
        (
            "manifest.json",
            br#"[{"Config":"cfg","Layers":["missing"]}]"#.as_slice(),
        ),
        (
            "cfg",
            br#"{"architecture":"arm64","os":"linux","config":{"Cmd":["sh"]}}"#.as_slice(),
        ),
    ] {
        let mut header = tar::Header::new_ustar();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, path, data)?;
    }
    let archive = tar.into_inner()?;
    for large in [false, true] {
        // Padding also exercises concurrent extraction on multicore hosts.
        if large {
            archive.set_len(8 << 20)?;
        }
        let mut input = tempfile::tempfile()?;
        input.write_all(b"do not consume\n")?;
        input.rewind()?;
        let out = Command::new(KAKUJI_BIN)
            .args(["run", "--tty"])
            .arg(&image)
            .stdin(input.try_clone()?)
            .output()?;
        assert_eq!(out.status.code(), Some(125), "{out:?}");
        let diagnostic = String::from_utf8_lossy(&out.stdout);
        assert!(
            diagnostic.contains("Missing image member missing"),
            "{out:?}"
        );
        assert_eq!(input.stream_position()?, 0);
    }
    Ok(())
}
