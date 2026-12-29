use super::*;
use serde_json::{Value, json};
use std::os::unix::fs::symlink;
use std::process::Command;

fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(repo)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}

#[test]
fn git_hashes_committed_bytes_modes_and_paths() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    git(root, &["init", "-q", "--object-format=sha1"]);
    git(root, &["commit", "--allow-empty", "-qm", "empty"]);
    assert_eq!(tree::fingerprint(root)?.sha256, digest([]));
    fs::write(root.join("file\t\n"), [0, 255, 1])?;
    symlink("file\t\n", root.join("link"))?;
    git(root, &["add", "file\t\n", "link"]);
    git(root, &["update-index", "--chmod=+x", "file\t\n"]);
    git(root, &["commit", "-qm", "modes"]);
    fs::write(root.join("file\t\n"), "dirty")?;
    fs::write(root.join("untracked"), "other")?;
    let expected = format!(
        "100755\0file\t\n\0{}\x00120000\0link\0{}\0",
        digest([0, 255, 1]),
        digest("file\t\n")
    );
    assert_eq!(tree::fingerprint(root)?.sha256, digest(expected));
    Ok(())
}

#[test]
fn gitlinks_check_the_checkout_and_work_with_a_bare_linux_tree() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let linux = root.join("linux");
    git(root, &["init", "-q", "--object-format=sha1"]);
    git(root, &["init", "-q", "--object-format=sha1", "linux"]);
    // A nested gitlink records the pinned ID. Its repository is never read.
    let nested = "a".repeat(40);
    git(
        &linux,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{nested},testdata"),
        ],
    );
    git(&linux, &["commit", "-qm", "pinned"]);
    let pinned = git(&linux, &["rev-parse", "HEAD"]);
    git(
        root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{pinned},linux"),
        ],
    );
    git(root, &["commit", "-qm", "link"]);
    let child = digest(format!("160000\0testdata\0{}\0", digest(nested)));
    let expected = digest(format!("160000\0linux\0{child}\0"));
    assert_eq!(tree::fingerprint(root)?.sha256, expected);
    git(&linux, &["commit", "--allow-empty", "-qm", "other"]);
    assert!(tree::fingerprint(root).is_err());
    fs::rename(&linux, root.join("checkout"))?;
    assert!(tree::fingerprint(root).is_err());
    git(root, &["clone", "-q", "--bare", "checkout", "linux"]);
    assert_eq!(tree::fingerprint(root)?.sha256, expected);
    Ok(())
}

struct Fixture {
    root: tempfile::TempDir,
    run: Run,
}

impl Fixture {
    fn create(repo: &str) -> io::Result<Self> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        fs::create_dir(dir.join("platforms"))?;
        let id = "d".repeat(40);
        let linux = "a".repeat(40);
        let crosvm = "b".repeat(40);
        let graviola = "c".repeat(40);
        let mingw = "e".repeat(40);
        let wland = wland_commit()?;
        let modules: Vec<_> = [
            ("kernel/linux", &linux),
            ("third-party/crosvm", &crosvm),
            ("third-party/graviola", &graviola),
        ]
        .into_iter()
        .map(|(path, commit)| json!({"path":path,"commit":commit,"tree_sha256":digest(path)}))
        .collect();
        fs::write(
            dir.join("tree.json"),
            json!({"commit":id,"sha256":digest(b"tree"),"submodules":modules}).to_string(),
        )?;
        let revisions = format!(
            "Kakuji {id}\nLinux {linux}\nGraviola {graviola}\ncrosvm {crosvm}\nMinGW-w64 {mingw}\nwland {wland}\n"
        );
        fs::write(dir.join("REVISIONS"), &revisions)?;
        fs::write(dir.join("version"), "0.3.2-dev\n")?;
        for name in [
            "board-el2.dtb",
            "board-kvm-v2.dtb",
            "board-kvm-v3.dtb",
            "board.dtb",
            "format",
            "guest-init",
            "kakuji-display",
            "kernel.release",
            "kernel.rs",
            "linux.bin",
            "linux.config",
            "observation.rs",
            "operands.bin",
            "sites.bin",
        ] {
            fs::write(dir.join(name), name)?;
        }
        let inventory = Command::new("bash").args(["guest.sh"]).arg(dir).output()?;
        assert!(inventory.status.success());
        fs::write(dir.join("guest.sha256"), &inventory.stdout)?;
        let run = Run {
            repo: repo.into(),
            git_ref: "refs/heads/test\"branch".into(),
            commit: id,
            id: "42".into(),
            attempt: 2,
            rust: "1.100.1".into(),
            inventory: digest(inventory.stdout),
        };
        let report = |name: &str, artifact_id: usize| {
            json!({
                "repository":run.repo,"git_ref":run.git_ref,"commit":run.commit,"run_id":run.id,"attempt":1,
                "inventory":run.inventory,"revisions":digest(&revisions),"name":name,"size":2,
                "sha256":digest(name),"artifact_id":artifact_id
            })
        };
        fs::write(dir.join("source.json"), report(SOURCE, 6).to_string())?;
        for (i, (name, target)) in TARGETS.into_iter().enumerate() {
            let mut upload = report(&format!("{name}.zip"), i + 1);
            let ext = if target.contains("windows") {
                ".exe"
            } else {
                ""
            };
            upload["target"] = json!(target);
            upload["executable"] =
                json!({"path":format!("{name}/kakuji{ext}"),"size":1,"sha256":digest(name)});
            let path = dir.join(format!("platforms/platform-{name}"));
            fs::create_dir(&path)?;
            fs::write(path.join("result.json"), upload.to_string())?;
        }
        Ok(Self { root, run })
    }

    fn assemble(&self) -> io::Result<()> {
        let path = self.root.path();
        collect(&self.run, path, &path.join("platforms"), path)
    }
}

#[test]
fn checksums_link_the_manifest_to_the_source_and_unpacked_executables() -> io::Result<()> {
    let fixture = Fixture::create("nwtgck/kakuji")?;
    fixture.assemble()?;
    let dir = fixture.root.path();
    let sums = fs::read_to_string(dir.join("SHA256SUMS"))?;
    let yaml = fs::read_to_string(dir.join(MANIFEST))?;
    let subjects = fs::read_to_string(dir.join("subjects.sha256"))?;
    assert_eq!(sums.lines().count(), 6);
    assert_eq!(subjects.lines().count(), 13);
    assert!(subjects.starts_with(&format!(
        "{sums}{}  SHA256SUMS\n{}  {MANIFEST}\n",
        digest(&sums),
        digest(&yaml)
    )));
    assert!(subjects.contains("  kakuji-windows-arm64/kakuji.exe\n"));
    assert!(yaml.contains("release_tag: null\n"));
    assert!(yaml.contains("ref: \"refs/heads/test\\\"branch\""));
    assert!(yaml.contains(&format!("config_sha256: \"{}\"", digest("linux.config"))));
    assert!(yaml.contains(&format!("wland_commit: \"{}\"", wland_commit()?)));
    assert!(yaml.contains(&format!("mingw_w64_commit: \"{}\"", "e".repeat(40))));
    assert!(yaml.contains(&format!(
        "    kakuji-display: \"{}\"",
        digest("kakuji-display")
    )));
    assert!(yaml.contains(&digest(sums)));
    assert_eq!(fs::read_to_string(dir.join("artifact-ids"))?, "1,2,3,4,5,6");
    Ok(())
}

#[test]
fn fork_manifest_keeps_the_official_verification_example() -> io::Result<()> {
    fn attestation(yaml: &str) -> &str {
        let (_, verification) = yaml.split_once("verification:\n").unwrap();
        verification.split_once("  artifacts: |").unwrap().0
    }

    let fixture = Fixture::create("example-owner/kakuji")?;
    fixture.assemble()?;
    let yaml = fs::read_to_string(fixture.root.path().join(MANIFEST))?;
    assert!(yaml.contains("repository: \"https://github.com/example-owner/kakuji\""));
    let example = include_str!("../../../docs/distribution/attestation-example.yaml");
    assert_eq!(attestation(&yaml), attestation(example));
    Ok(())
}

#[test]
fn reject_mixed_attempts_with_different_inputs_and_inconsistent_uploads() -> io::Result<()> {
    let fixture = Fixture::create("nwtgck/kakuji")?;
    let dir = fixture.root.path();
    let result = dir.join("platforms/platform-kakuji-linux-arm64/result.json");
    let good: Value = read_json(&result)?;
    for (field, bad) in [
        ("attempt", json!(3)),
        ("run_id", json!("1")),
        ("commit", json!("0".repeat(40))),
        ("revisions", json!(digest("wrong"))),
        ("inventory", json!(digest("wrong"))),
        ("artifact_id", json!(2)),
        ("target", json!(TARGETS[1].1)),
        ("name", json!("unexpected.zip")),
        ("sha256", json!("bad")),
        ("executable", json!(null)),
        (
            "executable",
            json!({"path":"kakuji","sha256":digest("k"),"size":1}),
        ),
    ] {
        let mut upload = good.clone();
        upload[field] = bad;
        fs::write(&result, upload.to_string())?;
        assert!(fixture.assemble().is_err(), "{field}");
        assert!(!dir.join("subjects.sha256").exists());
    }
    fs::remove_file(result)?;
    assert!(fixture.assemble().is_err());
    Ok(())
}

#[test]
fn reject_changed_guest_metadata() -> io::Result<()> {
    let fixture = Fixture::create("nwtgck/kakuji")?;
    for name in [
        "kernel.release",
        "format",
        "REVISIONS",
        "guest.sha256",
        "tree.json",
    ] {
        let path = fixture.root.path().join(name);
        let original = fs::read(&path)?;
        fs::write(&path, "changed")?;
        assert!(fixture.assemble().is_err(), "{name}");
        fs::write(&path, original)?;
    }
    Ok(())
}

#[test]
fn revisions_require_each_source_in_order_and_the_noticed_wland_commit() -> io::Result<()> {
    let fixture = Fixture::create("nwtgck/kakuji")?;
    let dir = fixture.root.path();
    let path = dir.join("REVISIONS");
    let original = fs::read_to_string(&path)?;
    let viewer = format!("wland {}\n", wland_commit()?);
    for line in original.lines() {
        let (label, _) = line.split_once(' ').unwrap();
        // MinGW has no gitlink. Its ID must be lowercase hexadecimal.
        let wrong = if label == "MinGW-w64" { "G" } else { "0" }.repeat(40);
        fs::write(&path, original.replace(line, &format!("{label} {wrong}")))?;
        assert!(Guest::load(dir, &fixture.run).is_err(), "{label}");
    }
    let prefix = original.strip_suffix(&viewer).unwrap();
    let (before_mingw, mingw) = prefix.split_once("MinGW-w64 ").unwrap();
    for bad in [
        prefix.to_owned(),
        format!("{original}{viewer}"),
        format!("{before_mingw}{viewer}MinGW-w64 {mingw}"),
        original.trim_end().to_owned(),
    ] {
        fs::write(&path, &bad)?;
        assert!(Guest::load(dir, &fixture.run).is_err(), "{bad}");
    }
    Ok(())
}

#[test]
fn guest_inventory_requires_one_regular_nonempty_display_server() -> io::Result<()> {
    let mut fixture = Fixture::create("nwtgck/kakuji")?;
    let dir = fixture.root.path();
    let inventory = dir.join("guest.sha256");
    let good = fs::read_to_string(&inventory)?;
    let display = format!("{}  kakuji-display\n", digest("kakuji-display"));
    for bad in [
        good.replace(&display, ""),
        format!("{good}{display}"),
        format!("{good}{}  unexpected\n", digest("extra")),
    ] {
        // Recompute the digest to exercise the collector's input list itself.
        fixture.run.inventory = digest(&bad);
        fs::write(&inventory, bad)?;
        assert!(Guest::load(dir, &fixture.run).is_err());
    }

    let file = dir.join("kakuji-display");
    let inventory_fails = || -> io::Result<bool> {
        Ok(!Command::new("bash")
            .arg("guest.sh")
            .arg(dir)
            .output()?
            .status
            .success())
    };
    fs::write(&file, "")?;
    assert!(inventory_fails()?);
    fs::remove_file(&file)?;
    assert!(inventory_fails()?);
    symlink("guest-init", file)?;
    assert!(inventory_fails()?);
    Ok(())
}
