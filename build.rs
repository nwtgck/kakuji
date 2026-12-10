#![forbid(unsafe_code)]

use std::env;
use std::io;
use std::path::PathBuf;

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-env-changed=KAKUJI_ARTIFACTS_DIR");
    let root = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR")
            .ok_or_else(|| io::Error::other("Missing package directory"))?,
    );
    let artifact_dir = env::var_os("KAKUJI_ARTIFACTS_DIR")
        .map(|value| root.join(value))
        .unwrap_or_else(|| root.join("target/kakuji-artifacts"));
    let stamp = artifact_dir.join("format");
    println!("cargo:rerun-if-changed={}", stamp.display());
    if std::fs::read_to_string(&stamp).as_deref().ok() != Some("linux-aarch64-v2\n") {
        return Err(io::Error::other(format!(
            "Missing or incompatible Kakuji artifacts in {}. Build them with tools/kernel-build.",
            artifact_dir.display()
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
        "cargo:rustc-env=KAKUJI_ARTIFACTS_DIR={}",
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
