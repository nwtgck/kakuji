use super::{KAKUJI_BIN, image};
use anyhow::{Context as _, ensure};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Output};

fn cli(home: &Path) -> Command {
    let mut command = Command::new(KAKUJI_BIN);
    command
        .env("HOME", home)
        .env("XDG_DATA_HOME", home)
        .arg("cont");
    command
}

fn success(output: Output) -> anyhow::Result<Vec<u8>> {
    ensure!(output.status.success(), "{output:?}");
    Ok(output.stdout)
}

#[test]
fn copy_context_respects_ignores_and_preserves_previous_tag_on_failure() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path();
    let root = home.join("context");
    fs::create_dir_all(root.join("private"))?;
    fs::write(root.join("private/ignored"), "secret")?;
    fs::write(root.join("private/visible"), "ok")?;
    fs::write(root.join("file with spaces"), "text")?;
    fs::write(root.join(".dockerignore"), "private\n!private/visible\n")?;
    let recipe = root.join("Dockerfile");
    let build = || {
        cli(home)
            .args(["build", "-t", "demo:1"])
            .arg(&root)
            .output()
    };
    let save = || cli(home).args(["save", "demo:1"]).output();
    fs::write(
        &recipe,
        r#"FROM scratch
WORKDIR /data
COPY . .
COPY --chmod=0600 ["file with spaces", "/renamed"]
CMD ["/renamed"]
"#,
    )?;
    success(build()?)?;
    let bytes = success(save()?)?;
    let mut members = Vec::new();
    for entry in tar::Archive::new(bytes.as_slice()).entries()? {
        let mut entry = entry?;
        let mut body = Vec::new();
        entry.read_to_end(&mut body)?;
        if body.get(257..262) != Some(b"ustar") {
            continue;
        }
        for item in tar::Archive::new(body.as_slice()).entries()? {
            let item = item?;
            if item.path()?.as_ref() == Path::new("renamed") {
                assert_eq!(item.header().mode()?, 0o600);
            }
            members.push(item.path()?.into_owned());
        }
    }
    for path in ["data/private/visible", "data/file with spaces", "renamed"] {
        assert!(members.contains(&path.into()), "{members:?}");
    }
    assert!(!members.contains(&"data/private/ignored".into()));
    fs::write(home.join("outside"), "private")?;
    symlink(home, root.join("link"))?;
    for bad in [
        "COPY ../outside /copy",
        "COPY link/outside /copy",
        "COPY private/ignored /copy",
        "COPY target /copy\nunsupported x",
    ] {
        fs::write(&recipe, format!("FROM scratch\n{bad}"))?;
        let result = build()?;
        assert!(!result.status.success());
        let line = if bad.contains('\n') { 3 } else { 2 };
        assert!(String::from_utf8(result.stderr)?.contains(&format!("Dockerfile:{line}:")));
        assert_eq!(success(save()?)?, bytes);
    }
    fs::write(root.join("Dockerfile.dockerignore"), "file*")?;
    fs::write(&recipe, "FROM scratch\nCOPY \"file with spaces\" /copy")?;
    assert!(!build()?.status.success());
    Ok(())
}

#[test]
#[ignore = "requires KAKUJI_TEST_IMAGE with a tagged arm64 Docker archive and sh, cat, ln, rm, dd and wc"]
fn run_persists_guest_layers_across_build_save_and_load() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path();
    let loaded = success(cli(home).args(["load", "-qi"]).arg(image()?).output()?)?;
    let loaded = String::from_utf8(loaded)?;
    let base = loaded
        .lines()
        .next()
        .and_then(|s| s.strip_prefix("Loaded image: "))
        .context("Missing image tag")?;
    let file = home.join("recipe");
    fs::write(
        &file,
        r#"ARG BASE
FROM $BASE
WORKDIR /work
ENV RESULT="hello world"
COPY <<EOF input
deleteme
EOF
RUN <<'EOF'
set -eu
echo "$RESULT" > answer
ln answer other
rm input
dd if=/dev/zero of=one bs=4096 count=1
printf x >> one
dd if=/dev/zero of=many bs=65536 count=1
printf y >> many
EOF
RUN ["sh", "-ec", "test ! -e input; test answer -ef other; test $(wc -c < one) -eq 4097; test $(wc -c < many) -eq 65537"]
CMD ["cat", "answer", "one", "many"]
"#,
    )?;
    let build = || {
        cli(home)
            .args([
                "build",
                "--build-arg",
                &format!("BASE={base}"),
                "-t",
                "demo",
                "-",
            ])
            .stdin(File::open(&file)?)
            .output()
    };
    assert_eq!(success(build()?)?, b"");
    fs::write(&file, "ARG BASE\nFROM $BASE\nRUN exit 7\n")?;
    let failed = build()?;
    assert!(!failed.status.success());
    assert!(String::from_utf8(failed.stderr)?.contains("status 7"));
    let image = success(cli(home).args(["save", "demo"]).output()?)?;
    let other = tempfile::tempdir()?;
    fs::write(&file, zstd::stream::encode_all(image.as_slice(), 1)?)?;
    success(cli(other.path()).args(["load", "-i"]).arg(&file).output()?)?;
    // Crossing a page boundary used to abort the guest during RUN export.
    let mut expected = b"hello world\n".to_vec();
    expected.extend([0; 4096]);
    expected.push(b'x');
    expected.extend([0; 65536]);
    expected.push(b'y');
    assert_eq!(
        success(
            cli(other.path())
                .args(["run", "--pull=never", "demo"])
                .output()?
        )?,
        expected
    );
    Ok(())
}

#[test]
fn destinations_and_users_are_resolved_inside_the_image() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path();
    let ctx = home.join("ctx");
    let root = ctx.join("files");
    for path in ["usr/bin", "etc", "var", "run"] {
        fs::create_dir_all(root.join(path))?;
    }
    symlink("usr/bin", root.join("bin"))?;
    symlink("/run", root.join("var/run"))?;
    symlink("../bin", root.join("var/bin"))?;
    symlink("loop", root.join("loop"))?;
    symlink("/etc/passwd", root.join("usr/bin/foo"))?;
    fs::write(root.join("etc/passwd"), "alice:x:501:502::/:/bin/sh\n")?;
    fs::write(root.join("etc/group"), "team:x:503:\n")?;
    fs::write(ctx.join("foo"), "hello")?;
    let build = |tag: &str, source: &str| {
        fs::write(ctx.join("Dockerfile"), source)?;
        cli(home).args(["build", "-t", tag]).arg(&ctx).output()
    };
    success(build("base", "FROM scratch\nCOPY files /")?)?;
    success(build(
        "demo",
        r#"FROM base
USER alice:team
WORKDIR /var/run
WORKDIR /app/sub
COPY foo /bin
WORKDIR /second
COPY foo /var/bin/bar
COPY <<MSG /bin/baz
hello
MSG
COPY <<ACCOUNT /etc/passwd
bob:x:504:505::/:/bin/sh
ACCOUNT
USER bob
WORKDIR /app
WORKDIR /work
USER 801:802
WORKDIR /tmp/numeric
"#,
    )?)?;
    let save = || cli(home).args(["save", "demo"]).output();
    let bytes = success(save()?)?;
    let mut members = std::collections::BTreeMap::new();
    for entry in tar::Archive::new(bytes.as_slice()).entries()? {
        let mut body = Vec::new();
        entry?.read_to_end(&mut body)?;
        if body.get(257..262) != Some(b"ustar") {
            continue;
        }
        for item in tar::Archive::new(body.as_slice()).entries()? {
            let item = item?;
            let header = item.header();
            let metadata = (header.entry_type(), header.uid()?, header.gid()?);
            members.insert(item.path()?.into_owned(), metadata);
        }
    }
    for (name, uid, gid) in [
        ("run", 0, 0),
        ("app", 501, 503),
        ("app/sub", 501, 503),
        ("second", 501, 503),
        ("work", 504, 505),
        ("tmp", 801, 802),
        ("tmp/numeric", 801, 802),
    ] {
        assert_eq!(
            members[Path::new(name)],
            (tar::EntryType::Directory, uid, gid),
            "{name}"
        );
    }
    for link in ["bin", "var/run", "var/bin"] {
        assert!(members[Path::new(link)].0.is_symlink());
    }
    for name in ["usr/bin/foo", "usr/bin/bar", "usr/bin/baz"] {
        assert!(members[Path::new(name)].0.is_file());
    }
    for bad in [
        "WORKDIR /etc/passwd",
        "WORKDIR /etc/passwd/sub",
        "COPY foo /etc/passwd/",
        "COPY foo /etc/passwd/sub",
        "COPY files /etc/passwd",
        "COPY foo /loop",
        "WORKDIR /loop",
    ] {
        let result = build("demo", &format!("FROM base\n{bad}"))?;
        assert!(!result.status.success(), "unexpected success for {bad}");
        assert!(String::from_utf8(result.stderr)?.contains("Dockerfile:2:"));
        assert_eq!(success(save()?)?, bytes);
    }
    Ok(())
}
