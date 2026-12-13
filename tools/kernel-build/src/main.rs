#![forbid(unsafe_code)]

use crate::diagnostic::Required as _;
use crate::error::{BuildError, BuildResult, ensure};
mod command;
#[path = "../../../src/diagnostic/error.rs"]
mod diagnostic;
mod error;
mod translate;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context as _;

fn main() -> BuildResult<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [kernel, rest @ ..] = args.as_slice() else {
        crate::error::bail!(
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
        .context("Opening Linux Kbuild output")
        .map_err(BuildError::Anyhow)?;
    // Supplying the optional upstream source opts into the kwemu diagnostic helper.
    let upstream = rest
        .first()
        .filter(|path| *path != "-")
        .map(std::fs::canonicalize)
        .transpose()
        .context("Opening unkernel source")
        .map_err(BuildError::Anyhow)?;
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
        .or_invariant("Missing artifact parent directory")?;
    fs::create_dir_all(parent)?;
    let scratch = tempfile::Builder::new()
        .prefix(".kakuji-build-")
        .tempdir_in(parent)?;
    let artifacts = scratch.path().join("artifacts");
    fs::create_dir(&artifacts)?;

    translate::generate(&kernel, scratch.path(), &artifacts)?;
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
    fs::write(artifacts.join("format"), "linux-aarch64-v31\n")?;
    fs::rename(&artifacts, &output)
        .with_context(|| format!("Publishing artifacts to {}", output.display()))
        .map_err(BuildError::Anyhow)?;
    println!("{}", output.display());
    Ok(())
}
