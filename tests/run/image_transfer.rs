use super::KAKUJI_BIN;
use anyhow::{Context as _, ensure};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn cli(home: &Path) -> Command {
    let mut cmd = Command::new(KAKUJI_BIN);
    cmd.env("HOME", home).env("XDG_DATA_HOME", home);
    cmd
}

fn image_store(home: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support/kakuji/images")
    } else {
        home.join("kakuji/images")
    }
}

fn success(output: Output) -> anyhow::Result<Vec<u8>> {
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

fn archive(entries: &[(&str, &[&str], &str)]) -> anyhow::Result<Vec<u8>> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut append = |path: &str, bytes: &[u8]| {
        let mut header = tar::Header::new_ustar();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, path, bytes)
    };
    let mut manifest = Vec::new();
    for (n, (arch, tags, label)) in entries.iter().enumerate() {
        let config = json!({
            "architecture": arch, "os":"linux",
            "config":{"Cmd":[label], "Labels":{"extra": label}},
            "rootfs":{"type":"layers","diff_ids":[]}
        });
        let path = format!("c{n}.json");
        append(&path, &serde_json::to_vec(&config)?)?;
        // No external input can assert local registry provenance.
        manifest.push(json!({"Config":path, "RepoTags":tags, "Layers":[],
            "KakujiPull":{"reference":"unrelated:other", "digest":"forged"}
        }));
    }
    append("manifest.json", &serde_json::to_vec(&manifest)?)?;
    Ok(tar.into_inner()?)
}

fn manifest(tar: &[u8]) -> anyhow::Result<Value> {
    let mut archive = tar::Archive::new(tar);
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.path_bytes() == b"manifest.json".as_slice() {
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            return Ok(serde_json::from_slice(&bytes)?);
        }
    }
    anyhow::bail!("Missing manifest");
}

#[test]
fn compressed_archives_work_with_files_and_stdin_and_fail_before_publication() -> anyhow::Result<()>
{
    let dir = tempfile::tempdir()?;
    let home = dir.path();
    let path = home.join("no-extension");
    let bytes = archive(&[("arm64", &["demo:1"], "first")])?;
    fs::write(&path, &bytes)?;
    let expected = success(cli(home).arg("prepare").arg(&path).output()?)?;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(&bytes)?;
    let zstd = zstd::stream::encode_all(bytes.as_slice(), 1)?;
    for encoded in [gzip.finish()?, zstd] {
        fs::write(&path, &encoded)?;
        assert_eq!(
            success(cli(home).arg("prepare").arg(&path).output()?)?,
            expected
        );
        assert_eq!(
            success(
                cli(home)
                    .args(["prepare", "-"])
                    .stdin(File::open(&path)?)
                    .output()?
            )?,
            expected
        );
        let load = || cli(home).args(["cont", "load", "-qi"]).arg(&path).output();
        assert_eq!(success(load()?)?, b"Loaded image: demo:1\n");
        assert_eq!(
            success(
                cli(home)
                    .args(["cont", "load", "-q"])
                    .stdin(File::open(&path)?)
                    .output()?
            )?,
            b"Loaded image: demo:1\n"
        );
        fs::write(&path, &encoded[..encoded.len() - 1])?;
        for failed in [
            load()?,
            cli(home).arg("prepare").arg(&path).output()?,
            cli(home).arg("run").arg(&path).output()?,
        ] {
            assert!(!failed.status.success());
            assert!(failed.stdout.is_empty());
            assert!(!failed.stderr.is_empty());
        }
        assert_eq!(
            success(
                cli(home)
                    .args(["prepare", "--image", "demo:1", "--pull=never"])
                    .output()?
            )?,
            expected
        );
    }
    Ok(())
}

#[test]
fn transfer_restores_arm64_tags_and_keeps_the_original_config() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path();
    let input = home.join("input");
    fs::write(
        &input,
        archive(&[
            ("amd64", &["demo:1"], "other"),
            ("arm64", &["demo:1", "demo:one"], "first"),
            ("arm64", &["demo:2"], "second"),
            ("arm64", &["localhost:5000/demo:3"], "third"),
        ])?,
    )?;
    let result = cli(home)
        .args(["cont", "load", "--platform=linux/arm64", "-qi"])
        .arg(&input)
        .output()?;
    assert!(result.stderr.is_empty());
    assert_eq!(success(result)?, b"Loaded image: demo:1\nLoaded image: demo:one\nLoaded image: demo:2\nLoaded image: localhost:5000/demo:3\n");
    let all = success(
        cli(home)
            .args(["container", "save", "demo", "demo:1"])
            .output()?,
    )?;
    let names = manifest(&all)?;
    assert_eq!(names.as_array().context("manifest")?.len(), 2);
    assert_eq!(names[0]["RepoTags"], json!(["demo:1", "demo:one"]));
    assert!(names[0].get("KakujiPull").is_none());
    assert_eq!(names[1]["RepoTags"], json!(["demo:2"]));
    let output = home.join("bundle.tar");
    assert!(
        success(
            cli(home)
                .args(["cont", "save", "demo:one", "localhost:5000/demo:3", "-o"])
                .arg(&output)
                .output()?
        )?
        .is_empty()
    );
    let bundle = fs::read(&output)?;
    let names = manifest(&bundle)?;
    assert_eq!(names[0]["RepoTags"], json!(["demo:one"]));
    assert_eq!(names[1]["RepoTags"], json!(["localhost:5000/demo:3"]));
    let mut archive = tar::Archive::new(&bundle[..]);
    let config = archive.entries()?.next().context("config")??;
    let config: Value = serde_json::from_reader(config)?;
    assert_eq!(config["config"]["Labels"]["extra"], "first");

    let second = home.join("other");
    success(
        cli(&second)
            .args(["container", "load"])
            .stdin(File::open(&output)?)
            .output()?,
    )?;
    let restored = success(
        cli(&second)
            .args(["cont", "save", "demo", "localhost:5000/demo"])
            .output()?,
    )?;
    assert_eq!(bundle, restored);
    assert!(
        !cli(&second)
            .args(["cont", "save", "demo:1"])
            .output()?
            .status
            .success()
    );
    Ok(())
}

#[test]
fn save_reports_the_missing_image_without_creating_the_store() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path();
    let store = image_store(home);
    for empty_store in [false, true] {
        if empty_store {
            fs::create_dir_all(&store)?;
        }
        for (name, expected) in [
            ("demo", "docker.io/library/demo"),
            ("demo:1", "docker.io/library/demo:1"),
        ] {
            // The first missing input must win even when the next sorts first.
            let output = cli(home).args(["cont", "save", name, "a:2"]).output()?;
            assert_eq!(output.status.code(), Some(125), "{output:?}");
            assert!(output.stdout.is_empty());
            let message = String::from_utf8(output.stderr)?;
            assert!(
                message.contains(&format!(
                    "No local archive for {expected}. Pull or load it first"
                )),
                "{message}"
            );
            if !empty_store {
                assert!(fs::read_dir(home)?.next().is_none());
            }
        }
    }
    Ok(())
}

#[test]
fn large_transfers_work_with_a_small_descriptor_limit() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path();
    let input = home.join("images.tar");
    // Lower only the child process's limit. Other tests run concurrently.
    let limited = || {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", r#"ulimit -n 32 && exec "$@""#, "sh", KAKUJI_BIN])
            .env("HOME", home)
            .env("XDG_DATA_HOME", home)
            .env("TMPDIR", home);
        cmd
    };

    // One file with many names, plus enough distinct archives to reach
    // the 64-image limit. A tag and a prepared image each have a file.
    let aliases: Vec<_> = (0..193).map(|i| format!("alias:t{i:03}")).collect();
    let tags: Vec<_> = aliases.iter().map(String::as_str).collect();
    let distinct: Vec<_> = (0..63).map(|i| format!("demo:t{i:02}")).collect();
    let names: Vec<_> = distinct.iter().map(|s| [s.as_str()]).collect();
    let mut entries = vec![("arm64", tags.as_slice(), "same")];
    entries.extend(names.iter().map(|name| ("arm64", name.as_slice(), name[0])));
    fs::write(&input, archive(&entries)?)?;
    let loaded = success(
        limited()
            .args(["cont", "load", "-qi"])
            .arg(input)
            .output()?,
    )?;
    assert_eq!(String::from_utf8(loaded)?.lines().count(), 256);

    // All aliases fit in one descriptor, so no temporary tar is needed.
    let absent = home.join("absent");
    let aliases = success(
        limited()
            .env("TMPDIR", &absent)
            .args(["cont", "save", "alias"])
            .output()?,
    )?;
    assert_eq!(manifest(&aliases)?[0]["RepoTags"], json!(tags));

    let all = success(limited().args(["cont", "save", "alias", "demo"]).output()?)?;
    assert_eq!(manifest(&all)?.as_array().context("manifest")?.len(), 64);
    // -o should use its existing private destination, even for large sets.
    let saved = home.join("saved.tar");
    success(
        limited()
            .env("TMPDIR", &absent)
            .args(["cont", "save", "alias", "demo", "-o"])
            .arg(&saved)
            .output()?,
    )?;
    assert_eq!(fs::read(saved)?, all);
    Ok(())
}

#[test]
fn failed_transfers_preserve_existing_tags_and_output() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path();
    let input = home.join("input");
    let existing = home.join("existing");
    let load = || {
        cli(home)
            .args(["container", "load", "-i"])
            .arg(&input)
            .output()
    };
    let save = || cli(home).args(["cont", "save", "app:old"]).output();
    fs::write(&input, archive(&[("arm64", &["app:old"], "original")])?)?;
    success(load()?)?;
    let first = success(save()?)?;
    for invalid in [
        archive(&[("amd64", &["app:old"], "wrong")])?,
        archive(&[("arm64", &[], "untagged")])?,
        archive(&[
            ("arm64", &["app:old"], "first"),
            ("arm64", &["app:old"], "duplicate"),
        ])?,
        archive(&[
            ("arm64", &["app:old", "app:alias"], "first"),
            ("arm64", &["../escape:1"], "unsafe"),
        ])?,
    ] {
        fs::write(&input, invalid)?;
        assert!(!load()?.status.success());
        assert_eq!(
            success(cli(home).args(["cont", "save", "app"]).output()?)?,
            first
        );
        for entry in fs::read_dir(image_store(home))? {
            assert!(
                !entry?
                    .file_name()
                    .as_encoded_bytes()
                    .starts_with(b".kakuji-")
            );
        }
    }
    fs::write(&existing, b"keep")?;
    let result = cli(home)
        .args(["cont", "save", "app:old", "missing:latest", "-o"])
        .arg(&existing)
        .output()?;
    assert!(!result.status.success());
    assert_eq!(fs::read(existing)?, b"keep");
    Ok(())
}

#[test]
fn old_cache_rebuilds_offline_while_corruption_is_reported() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path();
    let input = home.join("input.tar.gz");
    let mut gzip =
        flate2::write::GzEncoder::new(File::create(&input)?, flate2::Compression::fast());
    gzip.write_all(&archive(&[("arm64", &["app:old", "app:copy"], "test")])?)?;
    gzip.finish()?;
    success(
        cli(home)
            .args(["cont", "load"])
            .stdin(File::open(input)?)
            .output()?,
    )?;
    let prepare = || {
        cli(home)
            .args(["prepare", "--image", "--pull=never", "app:old"])
            .output()
    };
    let expected = success(prepare()?)?;
    let mut images = Vec::new();
    for entry in fs::read_dir(image_store(home))? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "kakuji") {
            images.push(path);
        }
    }
    assert_eq!(images.len(), 2);
    assert_eq!(images[0].metadata()?.ino(), images[1].metadata()?.ino());
    fs::write(&images[0], b"broken!!")?;
    assert!(!prepare()?.status.success());
    fs::write(&images[0], b"KAKUJI\0\x01")?;
    assert_eq!(success(prepare()?)?, expected);
    for path in &images {
        fs::write(path, b"stale!!!")?;
        File::create_new(path.with_extension("updating"))?;
    }
    assert_eq!(success(prepare()?)?, expected);
    for path in images {
        fs::remove_file(path)?;
    }
    assert_eq!(success(prepare()?)?, expected);
    Ok(())
}

#[test]
fn images_and_rmi_distinguish_tags_from_ids() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let home = directory.path();
    let tar = home.join("tags.tar");
    fs::write(
        &tar,
        archive(&[
            ("arm64", &["demo:latest", "demo:other"], "a"),
            ("arm64", &["localhost:5000/demo:v1"], "b"),
        ])?,
    )?;
    let run = |args: &[&str]| cli(home).args(args).output();
    let names = |repo: &str| run(&["cont", "images", "-q", repo]);
    let load = || cli(home).args(["cont", "load", "-i"]).arg(&tar).output();
    success(load()?)?;
    let id = String::from_utf8(success(names("demo:other")?)?)?;
    let id = id.trim();
    assert_eq!(id.len(), 12);
    assert_eq!(
        String::from_utf8(success(names("demo")?)?)?,
        format!("{id}\n{id}\n")
    );
    let full = String::from_utf8(success(run(&[
        "container",
        "images",
        "-q",
        "--no-trunc",
        "demo:latest",
    ])?)?)?;
    assert_eq!(full.trim().len(), 71);
    assert!(full.starts_with(&format!("sha256:{id}")));
    let table = String::from_utf8(success(run(&["container", "images", "--digests"])?)?)?;
    assert_eq!(table.lines().count(), 4);
    assert!(table.contains("DIGEST") && table.contains("<none>") && !table.contains("forged"));
    assert!(!run(&["cont", "rmi", id])?.status.success());
    assert!(!run(&["cont", "rmi", "demo", "absent"])?.status.success());
    assert_eq!(
        success(run(&["cont", "rmi", "demo"])?)?,
        b"Untagged: demo:latest\n"
    );
    assert!(success(names("demo:latest")?)?.is_empty());
    let removed = success(run(&["container", "rmi", full.trim()])?)?;
    assert_eq!(
        String::from_utf8(removed)?,
        format!("Untagged: demo:other\nDeleted: {full}")
    );
    assert!(success(names("demo")?)?.is_empty());
    assert!(!success(names("localhost:5000/demo")?)?.is_empty());
    success(load()?)?;
    success(run(&[
        "cont",
        "rmi",
        "--force",
        id,
        "localhost:5000/demo:v1",
    ])?)?;
    assert!(success(run(&["cont", "images", "-q"])?)?.is_empty());
    Ok(())
}

#[test]
fn ambiguous_id_is_rejected_even_with_force() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let home = directory.path();
    let tar = home.join("images.tar");
    let names: Vec<_> = (0..17).map(|i| [format!("demo:v{i}")]).collect();
    let refs: Vec<_> = names.iter().map(|tag| [tag[0].as_str()]).collect();
    let entries: Vec<_> = refs
        .iter()
        .map(|tags| ("arm64", tags.as_slice(), tags[0]))
        .collect();
    fs::write(&tar, archive(&entries)?)?;
    success(
        cli(home)
            .args(["container", "load", "-i"])
            .arg(tar)
            .output()?,
    )?;
    let list = || cli(home).args(["container", "images", "-q"]).output();
    let all = String::from_utf8(success(list()?)?)?;
    let mut seen = std::collections::HashSet::new();
    let prefix = all
        .lines()
        .map(|id| &id[..1])
        .find(|p| !seen.insert(*p))
        .context("Two of 17 IDs must start with the same hex digit")?;
    let result = cli(home)
        .args(["container", "rmi", "-f", prefix])
        .output()?;
    assert!(
        !result.status.success()
            && String::from_utf8(result.stderr)?.contains("Ambiguous image ID")
    );
    assert_eq!(success(list()?)?, all.as_bytes());
    Ok(())
}

#[test]
fn rmi_checks_archive_paths_before_removing_any_tag() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let home = directory.path();
    let tar = home.join("input.tar");
    fs::write(&tar, archive(&[("arm64", &["demo:one"], "v1")])?)?;
    success(cli(home).args(["cont", "load", "-i"]).arg(&tar).output()?)?;
    let images = image_store(home);
    let mut repo = None;
    for entry in fs::read_dir(images)? {
        let path = entry?.path();
        if path.is_dir() {
            repo = Some(path);
        }
    }
    let repo = repo.context("Missing archive directory")?;
    let original = fs::read_dir(&repo)?
        .next()
        .context("Missing archive")??
        .path();
    let unrelated = repo.join(format!("{}.tar", "0".repeat(64)));
    fs::copy(&original, &unrelated)?;
    let result = cli(home).args(["cont", "rmi", "-f", "demo:one"]).output()?;
    assert!(!result.status.success());
    assert!(original.is_file() && unrelated.is_file());
    Ok(())
}
