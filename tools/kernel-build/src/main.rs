#![forbid(unsafe_code)]
//! Build the virtual board, translate the linked kernel, and package /init.
mod command;
#[path = "../../../src/diagnostic/error.rs"]
mod diagnostic;
mod error;
mod observation;

use diagnostic::Required as _;
use error::{BuildResult, ensure};
use object::{Object, ObjectSection, SectionFlags, elf};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

fn configure(repo: &Path, source: &Path) -> BuildResult<()> {
    let arch = source.join("arch/kakuji");
    fs::create_dir_all(arch.join("include/asm"))?;
    for name in ["Kconfig", "Makefile", "observation.c"] {
        let input = fs::read(repo.join("kernel/overlay/arch/kakuji").join(name))?;
        let dest = arch.join(name);
        if fs::read(&dest).ok().as_ref() != Some(&input) {
            fs::write(dest, input)?;
        }
    }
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
    if !source.join("lib/crypto/kakuji").is_symlink() {
        symlink("arm64", source.join("lib/crypto/kakuji"))?;
    }
    Ok(())
}

fn sections(build: &Path, output: &Path, artifacts: &Path) -> BuildResult<()> {
    use std::io::Write as _;
    let bytes = fs::read(build.join("vmlinux"))?;
    let elf = object::File::parse(bytes.as_slice())?;
    ensure!(
        elf.architecture() == object::Architecture::Aarch64
            && elf.is_little_endian()
            && elf.kind() == object::ObjectKind::Executable,
        "Expected a linked arm64 Linux kernel"
    );
    observation::generate(build, &elf, artifacts)?;
    let base = elf
        .section_by_name(".head.text")
        .or_invariant("Missing kernel header")?
        .address();
    let mut regions = Vec::new();
    for section in elf.sections() {
        let SectionFlags::Elf { sh_flags } = section.flags() else {
            continue;
        };
        let flags = u64::from(elf::SHF_EXECINSTR | elf::SHF_ALLOC);
        if sh_flags & flags == flags && section.size() != 0 {
            ensure!(
                section.address() >= base && (section.address() | section.size()) & 3 == 0,
                "Bad executable kernel section"
            );
            regions.push((section.address() - base, section.size()));
        }
    }
    regions.sort_unstable();
    ensure!(
        regions.first().is_some_and(|s| s.0 == 0),
        "Missing executable entry section"
    );
    let mut out = fs::File::create(output)?;
    for (offset, size) in regions {
        writeln!(&mut out, "{offset:x} {size:x}")?;
    }
    Ok(())
}

fn main() -> BuildResult<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 2,
        "Usage: kakuji-kernel-build <build directory> <new artifact directory>"
    );
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "aarch64")),
        "The kernel build tool requires Linux AArch64"
    );
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let work = std::path::absolute(&args[0])?;
    let output = std::path::absolute(&args[1])?;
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
    fs::create_dir_all(&work)?;
    let work = work.canonicalize()?;
    let source = command::linux_source(&repo, &work)?;
    configure(&repo, &source)?;
    let kernel = work.join("out");
    fs::create_dir_all(&kernel)?;
    let config = fs::read(repo.join("kernel/config/kakuji.config"))?;
    let stamp = work.join("input.config");
    if !kernel.join(".config").exists() || fs::read(&stamp).ok().as_ref() != Some(&config) {
        fs::write(kernel.join(".config"), &config)?;
        fs::write(&stamp, config)?;
    }
    command::linux(&source, &kernel)?;
    sections(&kernel, &scratch.path().join("sections.txt"), &artifacts)?;
    command::translate(&repo, &kernel, scratch.path())?;
    for name in [
        "kernel.rs",
        "sites.bin",
        "operands.bin",
        "linux.bin",
        "board.dtb",
    ] {
        fs::rename(scratch.path().join(name), artifacts.join(name))?;
    }
    command::compile_guest_init(&repo, &artifacts.join("guest-init"))?;
    command::compile_worker_sandbox(&repo, &artifacts.join("worker-sandbox.o"))?;
    fs::write(artifacts.join("format"), "linux-aarch64-machine-v20\n")?;
    fs::rename(&artifacts, &output)?;
    println!("{}", output.display());
    Ok(())
}
