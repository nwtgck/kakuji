#![forbid(unsafe_code)]
//! Build the virtual board, translate the linked kernel, and package the guest programs.
mod command;
#[path = "../../../src/diagnostic/error.rs"]
mod diagnostic;
mod error;
mod observation;
mod sections;

use diagnostic::Required as _;
use error::{BuildResult, ensure};
use object::Object;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn configure(repo: &Path, source: &Path) -> BuildResult<()> {
    let arch = source.join("arch/kakuji");
    fs::create_dir_all(arch.join("include/asm"))?;
    for name in [
        "arch/kakuji/Kconfig",
        "arch/kakuji/Makefile",
        "arch/kakuji/observation.c",
        "fs/fuse/kakuji_watch.c",
        "lib/raid/xor/kakuji/xor_arch.h",
        "lib/raid/raid6/kakuji/pq_arch.h",
    ] {
        let input = fs::read(repo.join("kernel/overlay").join(name))?;
        let dest = source.join(name);
        let dir = dest.parent().or_invariant("Missing overlay directory")?;
        ensure!(!dir.is_symlink(), "Expected a private overlay directory");
        fs::create_dir_all(dir)?;
        if fs::read(&dest).ok().as_ref() != Some(&input) {
            fs::write(dest, input)?;
        }
    }
    command::apply_kernel_patches(repo, source)?;
    // Keep the pinned arm64 tree intact. A nested overlay may replace an
    // individual header without maintaining a fork of the other headers.
    for name in ["", "include", "include/asm"] {
        for file in fs::read_dir(source.join("arch/arm64").join(name))? {
            let file = file?;
            let target = arch.join(name).join(file.file_name());
            if !target.is_symlink() && !target.exists() {
                symlink(file.path(), target)?;
            }
        }
    }
    // Kbuild still compiles the arm64 XOR object, even when it is not selected.
    let neon = source.join("lib/raid/xor/kakuji/xor-neon.h");
    if !neon.is_symlink() {
        symlink("../arm64/xor-neon.h", neon)?;
    }
    if !source.join("lib/crypto/kakuji").is_symlink() {
        symlink("arm64", source.join("lib/crypto/kakuji"))?;
    }
    Ok(())
}

fn sections(build: &Path, output: &Path, artifacts: &Path) -> BuildResult<()> {
    let bytes = fs::read(build.join("vmlinux"))?;
    let elf = object::File::parse(bytes.as_slice())?;
    ensure!(
        elf.architecture() == object::Architecture::Aarch64
            && elf.is_little_endian()
            && elf.kind() == object::ObjectKind::Executable,
        "Expected a linked arm64 Linux kernel"
    );
    observation::generate(build, &elf, artifacts)?;
    sections::write(&elf, output)
}

fn inputs(args: &[OsString]) -> BuildResult<(&Path, &Path, bool)> {
    let (tracing, dirs) = match args {
        [flag, dirs @ ..] if flag == "--tracing" => (true, dirs),
        dirs => (false, dirs),
    };
    ensure!(
        dirs.len() == 2 && !dirs.iter().any(|p| p.as_encoded_bytes().starts_with(b"--")),
        "Usage: kakuji-kernel-build [--tracing] <build directory> <new artifact directory>"
    );
    Ok((Path::new(&dirs[0]), Path::new(&dirs[1]), tracing))
}

fn configure_build(repo: &Path, work: &Path, tracing: bool) -> std::io::Result<()> {
    let dir = repo.join("kernel/config");
    let mode = if tracing {
        "tracing.config"
    } else {
        "no-tracing.config"
    };
    let mut config = fs::read(dir.join("kakuji.config"))?;
    config.push(b'\n');
    config.extend(fs::read(dir.join(mode))?);
    // Include the selected fragment in the stamp when reusing a build tree.
    let stamp = work.join("input.config");
    let output = work.join("out/.config");
    if !output.exists() || fs::read(&stamp).ok().as_ref() != Some(&config) {
        fs::write(output, &config)?;
        fs::write(stamp, config)?;
    }
    Ok(())
}

fn main() -> BuildResult<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (work, output, tracing) = inputs(&args)?;
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "aarch64")),
        "The kernel build tool requires Linux AArch64"
    );
    let repo = Path::new(REPO).canonicalize()?;
    let work = std::path::absolute(work)?;
    let output = std::path::absolute(output)?;
    ensure!(
        !output.try_exists()?,
        "Artifact directory already exists: {}",
        output.display()
    );
    let parent = output
        .parent()
        .ok_or_else(|| std::io::Error::other("Invalid artifact directory"))?;
    fs::create_dir_all(parent)?;
    let scratch = tempfile::Builder::new()
        .prefix(".kakuji-build-")
        .tempdir_in(parent)?;
    let artifacts = scratch.path().join("artifacts");
    fs::create_dir(&artifacts)?;
    // Validate the pinned GUI package before spending time on a kernel build.
    command::extract_guest_relay(&repo, &artifacts.join("wlandr"))?;
    fs::create_dir_all(&work)?;
    let work = work.canonicalize()?;
    let source = command::linux_source(&repo, &work)?;
    configure(&repo, &source)?;
    let kernel = work.join("out");
    fs::create_dir_all(&kernel)?;
    configure_build(&repo, &work, tracing)?;
    command::linux(&source, &kernel)?;
    sections(&kernel, &scratch.path().join("sections.txt"), &artifacts)?;
    command::translate(&repo, &kernel, scratch.path())?;
    for name in [
        "kernel.rs",
        "sites.bin",
        "operands.bin",
        "linux.bin",
        "board.dtb",
        "board-el2.dtb",
        "board-kvm-v2.dtb",
        "board-kvm-v3.dtb",
    ] {
        fs::rename(scratch.path().join(name), artifacts.join(name))?;
    }
    command::compile_guest_init(&repo, &artifacts.join("guest-init"))?;
    fs::write(artifacts.join("format"), "linux-aarch64-machine-v41\n")?;
    fs::rename(&artifacts, &output)?;
    println!("{}", output.display());
    Ok(())
}

#[test]
fn tracing_is_an_explicit_build_option() -> anyhow::Result<()> {
    let work = Path::new("build");
    let output = Path::new("artifacts");
    let args = ["build", "artifacts"].map(OsString::from);
    assert_eq!(inputs(&args)?, (work, output, false));
    let args = ["--tracing", "build", "artifacts"].map(OsString::from);
    assert_eq!(inputs(&args)?, (work, output, true));
    assert!(inputs(&args[..2]).is_err());
    assert!(inputs(&["--unknown".into(), "build".into()]).is_err());
    Ok(())
}

#[test]
fn reused_builds_switch_between_guest_kernel_configurations() -> anyhow::Result<()> {
    let repo = Path::new(REPO);
    let build = tempfile::tempdir()?;
    let work = build.path();
    fs::create_dir(work.join("out"))?;
    let output = work.join("out/.config");
    configure_build(repo, work, false)?;
    let normal = fs::read_to_string(&output)?;
    assert!(normal.contains("# CONFIG_FTRACE is not set"));
    fs::write(&output, "Kbuild output")?;
    configure_build(repo, work, false)?;
    assert_eq!(fs::read_to_string(&output)?, "Kbuild output");
    configure_build(repo, work, true)?;
    let tracing = fs::read_to_string(&output)?;
    assert!(tracing.contains("CONFIG_FTRACE_SYSCALLS=y"));
    assert!(!tracing.contains("# CONFIG_FTRACE is not set"));
    configure_build(repo, work, false)?;
    assert_eq!(fs::read_to_string(output)?, normal);
    Ok(())
}
