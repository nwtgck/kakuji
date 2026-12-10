#![forbid(unsafe_code)]

use std::env;
use std::io;
use std::path::PathBuf;

const ARTIFACT_FORMAT: &str = "linux-aarch64-v7";
const ARTIFACTS_DIR_ENV: &str = "KAKUJI_ARTIFACTS_DIR";

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-env-changed={ARTIFACTS_DIR_ENV}");
    let root = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR")
            .ok_or_else(|| io::Error::other("Missing package directory"))?,
    );
    let gui_module = root.join("assets/gui/node_modules/wland/dist/client.mjs");
    println!("cargo:rerun-if-changed={}", gui_module.display());
    if !gui_module.is_file() {
        return Err(io::Error::other(
            "Missing wland GUI assets. Run npm ci --prefix assets/gui --ignore-scripts from the repository root.",
        ));
    }
    let artifact_dir = env::var_os(ARTIFACTS_DIR_ENV)
        .map(|value| root.join(value))
        .unwrap_or_else(|| root.join("target/kakuji-artifacts"));
    let stamp = artifact_dir.join("format");
    println!("cargo:rerun-if-changed={}", stamp.display());
    let format = std::fs::read_to_string(&stamp).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "Could not read the Kakuji artifact format at {}. This build requires \
                 {ARTIFACT_FORMAT}. {error}. Generate artifacts with tools/kernel-build \
                 or set KAKUJI_ARTIFACTS_DIR to a compatible directory.",
                stamp.display(),
            ),
        )
    })?;
    let format = format.trim_end();
    if format != ARTIFACT_FORMAT {
        return Err(io::Error::other(format!(
            "Kakuji artifacts in {} have format {}. This build requires \
             {ARTIFACT_FORMAT}. Choose compatible artifacts with KAKUJI_ARTIFACTS_DIR \
             or generate them in a fresh directory with tools/kernel-build.",
            artifact_dir.display(),
            format.escape_default(),
        )));
    }
    let sandbox = artifact_dir.join("worker-sandbox.o");
    if !sandbox.is_file() {
        return Err(io::Error::other(format!(
            "Missing worker sandbox object {}",
            sandbox.display()
        )));
    }
    println!("cargo:rerun-if-changed={}", sandbox.display());
    println!("cargo:rustc-link-arg-bin=kakuji={}", sandbox.display());

    println!(
        "cargo:rustc-env={ARTIFACTS_DIR_ENV}={}",
        artifact_dir.display()
    );
    for file in [
        "boot.rs",
        "memblock.rs",
        "initramfs.rs",
        "elf.rs",
        "syscalls.rs",
        "exec.rs",
        "init-process.rs",
        "memblock.o",
        "init_task.o",
        "version.o",
        "guest-init",
        "kakuji-cpu",
    ] {
        let path = artifact_dir.join(file);
        if !path.is_file() {
            return Err(io::Error::other(format!(
                "Missing Kakuji build artifact {}",
                path.display()
            )));
        }
        println!("cargo:rerun-if-changed={}", path.display());
    }
    Ok(())
}
