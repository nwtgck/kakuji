use crate::error::{BuildError, BuildResult, ensure};
use std::env;
use std::path::Path;
use std::process::Command;

use anyhow::Context as _;

pub(crate) fn compile_ir(input: &Path, output: &Path, options: &[&str]) -> BuildResult<()> {
    checked(
        clang()
            .args(["--target=aarch64-unknown-linux-gnu", "-x", "ir", "-c"])
            .args(options)
            .arg(input)
            .arg("-o")
            .arg(output),
    )
}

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

pub(crate) fn compile_cpu(
    repo: &Path,
    upstream: &Path,
    prefix: &Path,
    output: &Path,
) -> BuildResult<()> {
    let cpu = repo.join("cpu/kwemu");
    let mut source = std::ffi::OsString::from("-Dupstream=");
    source.push(upstream);
    let cache = repo.join("target/kwemu-cache");
    checked(
        Command::new(env::var_os("ZIG").unwrap_or_else(|| "zig".into()))
            .arg("build")
            .arg("--build-file")
            .arg(cpu.join("build.zig"))
            .arg(source)
            .arg("--prefix")
            .arg(prefix)
            .env("ZIG_GLOBAL_CACHE_DIR", cache.join("global"))
            .env("ZIG_LOCAL_CACHE_DIR", cache.join("local")),
    )?;
    checked(
        clang()
            .args(["-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-I"])
            .arg(upstream.join("include"))
            .arg(cpu.join("helper.c"))
            .arg(repo.join("src/host/linux/sandbox.c"))
            .arg(prefix.join("lib/libkwemu.a"))
            .arg("-o")
            .arg(output),
    )
}

pub(crate) fn compile_worker_sandbox(repo: &Path, output: &Path) -> BuildResult<()> {
    checked(
        clang()
            .args([
                "-std=c17",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-DKAKUJI_WORKER",
                "-c",
            ])
            .arg(repo.join("src/host/linux/sandbox.c"))
            .arg("-o")
            .arg(output),
    )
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
