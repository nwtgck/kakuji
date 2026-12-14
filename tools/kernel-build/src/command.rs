use crate::error::{BuildError, BuildResult, ensure};
use std::env;
use std::path::Path;
use std::process::Command;

use anyhow::Context as _;

pub(crate) fn compile_guest_init(repo: &Path, output: &Path) -> BuildResult<()> {
    let target = repo.join("target/guest-init");
    checked(
        Command::new(env!("CARGO"))
            .args(["rustc", "--release", "--locked", "--manifest-path"])
            .arg(repo.join("guest/init/Cargo.toml"))
            .args(["--target", "aarch64-unknown-linux-gnu", "--"])
            .args(["-C", "target-feature=+crt-static", "-C", "strip=symbols"])
            .env("CARGO_TARGET_DIR", &target),
    )?;
    std::fs::copy(
        target.join("aarch64-unknown-linux-gnu/release/kakuji-init"),
        output,
    )?;
    Ok(())
}

fn worker_compiler() -> Command {
    let mut command = clang();
    command.args(["-std=c17", "-O2", "-Wall", "-Wextra", "-Werror"]);
    command
}

pub(crate) fn compile_worker_sandbox(repo: &Path, output: &Path) -> BuildResult<()> {
    checked(
        worker_compiler()
            .arg("-c")
            .arg(repo.join("src/host/linux/sandbox.c"))
            .arg("-o")
            .arg(output),
    )
}

#[cfg(all(test, target_os = "linux", target_arch = "aarch64"))]
#[test]
fn worker_hardening_is_optional_and_independent() -> anyhow::Result<()> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/host/linux/test/sandbox.c");
    let directory = tempfile::tempdir()?;
    let binary = directory.path().join("sandbox-test");
    checked(worker_compiler().arg(source).arg("-o").arg(&binary))?;
    checked(Command::new(binary).env_clear())?;
    Ok(())
}

fn clang() -> Command {
    Command::new(env::var_os("CLANG").unwrap_or_else(|| "clang".into()))
}

fn checked(command: &mut Command) -> BuildResult<()> {
    let status = command
        .status()
        .with_context(|| format!("Starting {command:?}"))
        .map_err(BuildError::Anyhow)?;
    ensure!(status.success(), "{command:?} failed with {status}");
    Ok(())
}

// Use Git's tree even on hosts where the submodule checkout cannot
// represent two names that differ only in case.
pub(crate) fn linux_source(repo: &Path, work: &Path) -> BuildResult<std::path::PathBuf> {
    let commit = Command::new("git")
        .current_dir(repo)
        .args(["rev-parse", "HEAD:kernel/linux"])
        .output()?;
    ensure!(commit.status.success(), "Cannot resolve the Linux gitlink");
    let id = std::str::from_utf8(&commit.stdout)?.trim();
    ensure!(
        id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid kernel revision"
    );
    // Older builds modified the extracted sources without changing the Git
    // revision. Never reuse their source tree or its Kbuild output.
    let identity = format!("archive-v2 {id}");
    let stamp = work.join("source-id");
    let source = work.join("linux");
    if source.try_exists()? || work.join("out").try_exists()? {
        ensure!(
            source.is_dir() && !source.is_symlink() && !source.join(".git").try_exists()?,
            "Expected a private Linux source tree. Choose a fresh build directory"
        );
        ensure!(
            stamp.try_exists()? && std::fs::read_to_string(&stamp)?.trim() == identity,
            "Incompatible Linux source tree. Choose a fresh build directory"
        );
        return Ok(source);
    }
    let temp = tempfile::tempdir_in(work)?;
    let mut archive = Command::new("git")
        .current_dir(repo.join("kernel/linux"))
        .args(["archive", id])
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

pub(crate) fn linux(source: &Path, build: &Path) -> BuildResult<()> {
    for target in ["olddefconfig", "vmlinux", "arch/kakuji/observation.o"] {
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
                .arg(target)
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
    checked(
        Command::new(kernel.join("scripts/dtc/dtc"))
            .args(["-I", "dts", "-O", "dtb", "-o"])
            .arg(dir.join("board.dtb"))
            .arg(repo.join("kernel/board.dts")),
    )?;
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
