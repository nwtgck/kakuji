#![forbid(unsafe_code)]

use std::env;
use std::io;
use std::path::PathBuf;

const ARTIFACT_FORMAT: &str = "linux-aarch64-machine-v42";
const ARTIFACTS_DIR_ENV: &str = "KAKUJI_ARTIFACTS_DIR";

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-env-changed={ARTIFACTS_DIR_ENV}");
    let target_os = env::var("CARGO_CFG_TARGET_OS").map_err(io::Error::other)?;
    for setting in [
        "kernel_translation",
        "kakuji_probe",
        "no_page_cache",
        "no_decode_cache",
        "host_kvm",
        "host_hvf",
    ] {
        println!("cargo:rustc-check-cfg=cfg({setting})");
    }
    println!("cargo:rustc-cfg=kernel_translation");
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64") {
        if target_os == "linux" {
            println!("cargo:rustc-cfg=host_kvm");
        } else if target_os == "macos" {
            println!("cargo:rustc-cfg=host_hvf");
            // The virtual GIC requires macOS 15. Older systems must still be
            // able to load the executable and use the default software CPU.
            println!("cargo:rustc-link-arg=-Wl,-weak_framework,Hypervisor");
        }
    }
    let root = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR")
            .ok_or_else(|| io::Error::other("Missing package directory"))?,
    );
    if target_os != "windows" {
        let gui_module = root.join("assets/gui/node_modules/wland/dist/client.mjs");
        println!("cargo:rerun-if-changed={}", gui_module.display());
        if !gui_module.is_file() {
            return Err(io::Error::other(
                "Missing wland GUI assets. Run npm ci --prefix assets/gui --ignore-scripts from the repository root.",
            ));
        }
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
    if target_os == "linux" {
        // The worker uses the host ABI. Only the guest artifacts are shared
        // across targets. Link the object directly so its constructor runs.
        let source = "src/host/linux/sandbox.c";
        println!("cargo:rerun-if-changed=src/host/linux/kvm_filter.h");
        println!("cargo:rerun-if-changed={source}");
        let objects = cc::Build::new()
            .file(source)
            .std("c17")
            .try_compile_intermediates()
            .map_err(io::Error::other)?;
        for object in objects {
            println!("cargo:rustc-link-arg-bin=kakuji={}", object.display());
        }
        // rustc puts explicit object arguments after its system libraries.
        // Link glibc again for references introduced by the worker, including
        // the stack protector guard provided by the AArch64 dynamic loader.
        if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
            println!("cargo:rustc-link-arg-bin=kakuji=-lc");
        }
    }

    println!(
        "cargo:rustc-env={ARTIFACTS_DIR_ENV}={}",
        artifact_dir.display()
    );
    for file in [
        "kernel.rs",
        "observation.rs",
        "linux.bin",
        "sites.bin",
        "operands.bin",
        "board.dtb",
        "board-el2.dtb",
        "board-kvm-v2.dtb",
        "board-kvm-v3.dtb",
        "guest-init",
    ] {
        require_artifact(&artifact_dir, file)?;
    }
    if target_os != "windows" {
        require_artifact(&artifact_dir, "kakuji-display")?;
    }
    Ok(())
}

fn require_artifact(dir: &std::path::Path, file: &str) -> io::Result<PathBuf> {
    let path = dir.join(file);
    if !path.is_file() {
        return Err(io::Error::other(format!(
            "Missing Kakuji build artifact {}",
            path.display()
        )));
    }
    println!("cargo:rerun-if-changed={}", path.display());
    Ok(path)
}
