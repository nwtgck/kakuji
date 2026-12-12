#![forbid(unsafe_code)]

mod command;
mod translate;

use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, ensure};

const SYSCALL_UNITS: &[(&str, &str)] = &[
    ("svc", "arch/arm64/kernel/syscall.ll"),
    ("arch", "arch/arm64/kernel/sys.ll"),
    ("brk", "mm/mmap.ll"),
    ("util", "mm/util.ll"),
    ("vma", "mm/vma.ll"),
    ("mprotect", "mm/mprotect.ll"),
    ("fork", "kernel/fork.ll"),
    ("futex", "kernel/futex/syscalls.ll"),
    ("unimplemented", "kernel/sys_ni.ll"),
    ("limit", "kernel/sys.ll"),
    ("random", "drivers/char/random.ll"),
    ("iter", "lib/iov_iter.ll"),
    ("clock", "kernel/time/posix-timers.ll"),
    ("time", "kernel/time/time.ll"),
    ("cwd", "fs/d_path.ll"),
    ("stat", "fs/stat.ll"),
    ("open", "fs/open.ll"),
    ("io", "fs/read_write.ll"),
    ("readdir", "fs/readdir.ll"),
    ("poll", "fs/select.ll"),
    ("signal", "kernel/signal.ll"),
    ("exit", "kernel/exit.ll"),
    ("exec-svc", "fs/exec.ll"),
];

fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [kernel, rest @ ..] = args.as_slice() else {
        anyhow::bail!(
            "Usage: kakuji-kernel-build <Linux Kbuild output> [<unkernel source> | -] [artifact directory]"
        );
    };
    ensure!(rest.len() <= 2, "Expected at most one artifact directory");
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "aarch64")),
        "The kernel build tool requires Linux AArch64"
    );

    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let kernel = Path::new(kernel)
        .canonicalize()
        .context("Opening Linux Kbuild output")?;
    // Supplying the optional upstream source opts into the kwemu diagnostic helper.
    let upstream = rest
        .first()
        .filter(|path| *path != "-")
        .map(std::fs::canonicalize)
        .transpose()
        .context("Opening unkernel source")?;
    let output = rest
        .get(1)
        .map_or_else(|| repo.join("target/kakuji-artifacts"), PathBuf::from);
    let output = std::path::absolute(output)?;
    ensure!(
        !output.exists(),
        "Artifact directory already exists: {}",
        output.display()
    );
    let parent = output
        .parent()
        .context("Missing artifact parent directory")?;
    fs::create_dir_all(parent)?;
    let scratch = tempfile::Builder::new()
        .prefix(".kakuji-build-")
        .tempdir_in(parent)?;
    let artifacts = scratch.path().join("artifacts");
    fs::create_dir(&artifacts)?;

    generate_kernel(&kernel, scratch.path(), &artifacts)?;
    command::compile_guest_init(&repo, &artifacts.join("guest-init"))?;
    if let Some(upstream) = upstream {
        command::compile_cpu(
            &repo,
            &upstream,
            &scratch.path().join("kwemu"),
            &artifacts.join("kakuji-cpu"),
        )?;
    }
    command::compile_worker_sandbox(&repo, &artifacts.join("worker-sandbox.o"))?;
    fs::write(artifacts.join("format"), "linux-aarch64-v7\n")?;
    fs::rename(&artifacts, &output)
        .with_context(|| format!("Publishing artifacts to {}", output.display()))?;
    println!("{}", output.display());
    Ok(())
}

fn generate_kernel(kernel: &Path, work: &Path, artifacts: &Path) -> anyhow::Result<()> {
    let main = kernel.join("init/main.ll");
    let version = kernel.join("init/version.ll");
    let fork = kernel.join("kernel/fork.ll");
    let string = kernel.join("lib/string.ll");
    let tasks = layout("task", "task-layout-ir", &fork, work)?;
    generate(
        "boot",
        &main,
        &[&version, &fork, &string, &tasks],
        &artifacts.join("boot.rs"),
    )?;
    fs::copy(
        kernel.join("init/init_task.o"),
        artifacts.join("init_task.o"),
    )?;
    fs::copy(kernel.join("init/version.o"), artifacts.join("version.o"))?;
    let memblock = kernel.join("mm/memblock.ll");
    command::compile_ir(
        &memblock,
        &artifacts.join("memblock.o"),
        &["-ffunction-sections", "-fdata-sections"],
    )?;

    for (unit, mode, source) in [
        ("memblock", "layout-ir", "mm/memblock.ll"),
        ("initramfs", "initramfs-layout-ir", "init/initramfs.ll"),
        ("elf", "elf-layout-ir", "fs/binfmt_elf.ll"),
    ] {
        let input = kernel.join(source);
        let object = layout(unit, mode, &input, work)?;
        generate(
            unit,
            &input,
            &[&object],
            &artifacts.join(format!("{unit}.rs")),
        )?;
    }
    let exec = kernel.join("fs/exec.ll");
    let script = kernel.join("fs/binfmt_script.ll");
    let exec_layout = layout("exec", "exec-layout-ir", &exec, work)?;
    generate(
        "exec",
        &exec,
        &[&exec_layout, &script],
        &artifacts.join("exec.rs"),
    )?;
    generate(
        "init-process",
        &main,
        &[],
        &artifacts.join("init-process.rs"),
    )?;
    for (unit, source) in SYSCALL_UNITS {
        layout(
            unit,
            &format!("{unit}-layout-ir"),
            &kernel.join(source),
            work,
        )?;
    }
    generate("svc", kernel, &[work], &artifacts.join("syscalls.rs"))
}

fn layout(unit: &str, mode: &str, input: &Path, work: &Path) -> anyhow::Result<PathBuf> {
    let ir = work.join(format!("{unit}-layout.ll"));
    let object = work.join(format!("{unit}-layout.o"));
    generate(mode, input, &[], &ir)?;
    command::compile_ir(&ir, &object, &[])?;
    Ok(object)
}

fn generate(mode: &str, input: &Path, layout: &[&Path], output: &Path) -> anyhow::Result<()> {
    let file = File::create(output).with_context(|| format!("Creating {}", output.display()))?;
    translate::generate(mode, input, layout, BufWriter::new(file))
        .with_context(|| format!("Generating {}", output.display()))
}
