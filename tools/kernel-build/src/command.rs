use crate::error::{BuildError, BuildResult, ensure};
use std::env;
use std::path::Path;
use std::process::Command;

use anyhow::Context as _;

pub(crate) fn compile_guest_init(repo: &Path, output: &Path) -> BuildResult<()> {
    // PID 1 ships inside every host executable and runs before the image
    // supplies a userspace. Use the same self-contained musl target on all hosts.
    const INIT_TARGET: &str = "aarch64-unknown-linux-musl";
    let target = repo.join("target/guest-init");
    checked(
        Command::new(env!("CARGO"))
            .args(["rustc", "--release", "--locked", "--manifest-path"])
            .arg(repo.join("guest/init/Cargo.toml"))
            .args(["--target", INIT_TARGET, "--"])
            .args(["-C", "linker=rust-lld", "-C", "strip=symbols"])
            .env("CARGO_TARGET_DIR", &target),
    )?;
    std::fs::copy(target.join(INIT_TARGET).join("release/kakuji-init"), output)?;
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn worker_hardening_is_optional_and_independent() -> anyhow::Result<()> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/host/linux/test/sandbox.c");
    let directory = tempfile::tempdir()?;
    let binary = directory.path().join("sandbox-test");
    checked(
        Command::new(env::var_os("CLANG").unwrap_or_else(|| "clang".into()))
            .args(["-std=c17", "-O2", "-Wall", "-Wextra", "-Werror"])
            .arg(source)
            .arg("-o")
            .arg(&binary),
    )?;
    checked(Command::new(binary).env_clear())?;
    Ok(())
}

fn checked(command: &mut Command) -> BuildResult<()> {
    let status = command
        .status()
        .with_context(|| format!("Starting {command:?}"))
        .map_err(BuildError::Anyhow)?;
    ensure!(status.success(), "{command:?} failed with {status}");
    Ok(())
}

pub(crate) fn linux_source(repo: &Path, work: &Path) -> BuildResult<std::path::PathBuf> {
    // Git preserves names that differ only by case. The release archive
    // already contains that tree and records its revision without Git.
    let checkout = repo.join(".git").try_exists()?;
    let id = if checkout {
        let commit = Command::new("git")
            .current_dir(repo)
            .args(["rev-parse", "HEAD:kernel/linux"])
            .output()?;
        ensure!(commit.status.success(), "Cannot resolve the Linux gitlink");
        std::str::from_utf8(&commit.stdout)?.trim().to_owned()
    } else {
        std::fs::read_to_string(repo.join("REVISIONS"))?
            .lines()
            .find_map(|line| line.strip_prefix("Linux "))
            .unwrap_or_default()
            .to_owned()
    };
    ensure!(
        id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid kernel revision"
    );
    // Keep the two source origins distinct, even at the same Linux revision.
    // Older tools must not reuse a tree with the shared-file notification patch.
    let (origin, unpatched) = if checkout {
        ("archive-v3", "archive-v2")
    } else {
        ("source-package-v2", "source-package")
    };
    let identity = format!("{origin} {id}");
    let stamp = work.join("source-id");
    let source = work.join("linux");
    if source.try_exists()? || work.join("out").try_exists()? {
        ensure!(
            source.is_dir()
                && !source.is_symlink()
                && !source.join(".git").try_exists()?
                && stamp.is_file(),
            "Expected a private Linux source tree. Choose a fresh build directory"
        );
        let previous = std::fs::read_to_string(&stamp)?;
        if previous.trim() == format!("{unpatched} {id}") {
            std::fs::write(stamp, identity)?;
        } else {
            ensure!(
                previous.trim() == identity,
                "Incompatible Linux source tree. Choose a fresh build directory"
            );
        }
        return Ok(source);
    }
    let temp = tempfile::tempdir_in(work)?;
    let mut pack = if checkout {
        let mut git = Command::new("git");
        git.args(["archive", &id]);
        git
    } else {
        let mut tar = Command::new("tar");
        tar.args(["-cf", "-", "."]);
        tar
    };
    let mut archive = pack
        .current_dir(repo.join("kernel/linux"))
        .stdout(std::process::Stdio::piped())
        .spawn()?;
    let pipe = archive.stdout.take().expect("archive output was piped");
    let unpacked = Command::new("tar")
        .args(["-xf", "-", "-C"])
        .arg(temp.path())
        .stdin(pipe)
        .status();
    let result = archive.wait()?;
    ensure!(
        unpacked?.success() && result.success(),
        "Extracting pinned Linux failed"
    );
    std::fs::write(stamp, identity)?;
    std::fs::rename(temp.path(), &source)?;
    Ok(source)
}

#[test]
fn source_package_needs_no_git_metadata() -> anyhow::Result<()> {
    let package = tempfile::tempdir()?;
    let repo = package.path();
    let tree = repo.join("kernel/linux");
    std::fs::create_dir_all(&tree)?;
    std::fs::write(tree.join("Makefile"), "original")?;
    let work = tempfile::tempdir()?;
    let revisions = repo.join("REVISIONS");
    std::fs::write(&revisions, "Linux invalid\n")?;
    assert!(linux_source(repo, work.path()).is_err());
    std::fs::write(&revisions, format!("Linux {}\n", "1".repeat(40)))?;
    let copy = linux_source(repo, work.path())?;
    assert_eq!(std::fs::read_to_string(copy.join("Makefile"))?, "original");
    std::fs::write(copy.join("Makefile"), "configured")?;
    assert_eq!(std::fs::read_to_string(tree.join("Makefile"))?, "original");
    assert_eq!(linux_source(repo, work.path())?, copy);
    std::fs::write(&revisions, format!("Linux {}\n", "2".repeat(40)))?;
    assert!(linux_source(repo, work.path()).is_err());
    Ok(())
}

#[test]
fn source_package_patches_only_its_own_build_tree_once() -> anyhow::Result<()> {
    let package = tempfile::tempdir()?;
    let repo = package.path();
    let id = "1".repeat(40);
    std::fs::write(repo.join("REVISIONS"), format!("Linux {id}\n"))?;
    std::fs::create_dir_all(repo.join("kernel/linux"))?;
    let input = repo.join("kernel/linux/Makefile");
    std::fs::write(&input, "original\n")?;
    let notice = repo.join("kernel/linux/NOTICE");
    std::fs::write(&notice, "original\n")?;
    let config = repo.join("kernel/linux/Kconfig");
    std::fs::write(&config, "hardware\n")?;
    std::fs::create_dir_all(repo.join("kernel/patches"))?;
    std::fs::write(
        repo.join("kernel/patches/share-watch.patch"),
        "--- a/Makefile\n+++ b/Makefile\n@@ -1 +1 @@\n-original\n+patched\n",
    )?;
    std::fs::write(
        repo.join("kernel/patches/share-watch-notices.patch"),
        "--- a/NOTICE\n+++ b/NOTICE\n@@ -1 +1 @@\n-original\n+updated\n",
    )?;
    std::fs::write(
        repo.join("kernel/patches/software-perf.patch"),
        "--- a/Kconfig\n+++ b/Kconfig\n@@ -1 +1 @@\n-hardware\n+software\n",
    )?;

    let loop_driver = repo.join("kernel/linux/loop.c");
    std::fs::write(&loop_driver, "loop driver\n")?;
    std::fs::write(
        repo.join("kernel/patches/loop-shutdown.patch"),
        "--- a/loop.c\n+++ b/loop.c\n@@ -1 +1 @@\n-loop driver\n+with shutdown\n",
    )?;

    let work = tempfile::tempdir()?;
    let source = linux_source(repo, work.path())?;
    let stamp = work.path().join("source-id");
    std::fs::write(&stamp, format!("archive-v2 {id}"))?;
    assert!(linux_source(repo, work.path()).is_err());
    std::fs::write(&stamp, format!("source-package {id}"))?;
    for _ in 0..2 {
        let copy = linux_source(repo, work.path())?;
        assert_eq!(copy, source);
        apply_kernel_patches(repo, &copy)?;
        assert_eq!(std::fs::read_to_string(copy.join("Makefile"))?, "patched\n");
        assert_eq!(std::fs::read_to_string(copy.join("Kconfig"))?, "software\n");
        assert_eq!(std::fs::read_to_string(copy.join("NOTICE"))?, "updated\n");
        assert_eq!(
            std::fs::read_to_string(copy.join("loop.c"))?,
            "with shutdown\n"
        );
    }
    // Reuse a build tree that predates the separate notice patch.
    std::fs::copy(&notice, source.join("NOTICE"))?;
    apply_kernel_patches(repo, &source)?;
    assert_eq!(std::fs::read_to_string(source.join("NOTICE"))?, "updated\n");
    assert_eq!(
        std::fs::read_to_string(stamp)?,
        format!("source-package-v2 {id}")
    );
    assert_eq!(std::fs::read_to_string(input)?, "original\n");
    assert_eq!(std::fs::read_to_string(config)?, "hardware\n");
    assert_eq!(std::fs::read_to_string(loop_driver)?, "loop driver\n");
    assert_eq!(std::fs::read_to_string(notice)?, "original\n");
    Ok(())
}

pub(crate) fn apply_kernel_patches(repo: &Path, source: &Path) -> BuildResult<()> {
    // Keep the notices separate so existing build trees still match the original patch.
    let patches = repo.join("kernel/patches");
    for name in [
        "share-watch.patch",
        "share-watch-notices.patch",
        "software-perf.patch",
        "loop-shutdown.patch",
    ] {
        apply_patch_once(source, &patches.join(name))?;
    }
    Ok(())
}

// Patch only the private kernel archive. Do not inherit a surrounding Git
// worktree when the build directory lies under the Kakuji checkout.
fn apply_patch_once(source: &Path, patch: &Path) -> BuildResult<()> {
    let apply = || {
        let mut git = Command::new("git");
        git.current_dir(source)
            .env("GIT_CEILING_DIRECTORIES", source.parent().unwrap_or(source))
            .arg("apply");
        git
    };
    let applied = apply().args(["--check", "--reverse"]).arg(patch).output()?;
    if !applied.status.success() {
        checked(apply().arg("--whitespace=error").arg(patch))?;
    }
    Ok(())
}

pub(crate) fn linux(source: &Path, build: &Path) -> BuildResult<()> {
    // Build modules alongside vmlinux for matching symbol information. Leave
    // the .ko files and Module.symvers in the build tree, outside the CLI.
    for targets in [
        &["olddefconfig"][..],
        &["vmlinux", "modules"],
        &["arch/kakuji/observation.o"],
    ] {
        checked(
            Command::new("make")
                .arg("-C")
                .arg(source)
                .args([
                    "-s",
                    "-j4",
                    "ARCH=kakuji",
                    "CC=clang",
                    "CLANG_TARGET_FLAGS_kakuji=aarch64-linux-gnu",
                ])
                .arg(format!("O={}", build.display()))
                .args(targets)
                .env("KBUILD_BUILD_USER", "kakuji")
                .env("KBUILD_BUILD_HOST", "kakuji")
                .env("KBUILD_BUILD_TIMESTAMP", "2026-12-10")
                .env("KBUILD_BUILD_VERSION", "1"),
        )?;
    }
    Ok(())
}

pub(crate) fn translate(repo: &Path, kernel: &Path, dir: &Path) -> BuildResult<()> {
    checked(
        Command::new("objcopy")
            .args(["-O", "binary"])
            .arg(kernel.join("vmlinux"))
            .arg(dir.join("linux.bin")),
    )?;
    for board in ["board", "board-el2", "board-kvm-v2", "board-kvm-v3"] {
        checked(
            Command::new(kernel.join("scripts/dtc/dtc"))
                .args(["-I", "dts", "-O", "dtb", "-o"])
                .arg(dir.join(format!("{board}.dtb")))
                .arg(repo.join(format!("kernel/{board}.dts"))),
        )?;
    }
    let translator = dir.join("translate");
    checked(
        Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args(["--edition=2024", "--cfg", "kakuji_probe", "-O"])
            .arg(repo.join("tools/kernel-build/probes/machine/main.rs"))
            .arg("-o")
            .arg(&translator),
    )?;
    checked(
        Command::new(translator)
            .current_dir(dir)
            .arg("--emit-kernel"),
    )
}
