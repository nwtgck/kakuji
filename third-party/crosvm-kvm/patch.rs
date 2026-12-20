#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs, io};

fn main() -> io::Result<()> {
    let name = env!("CARGO_PKG_NAME");
    let src = Path::new("../../crosvm").join(name).join("src");
    let patch = Path::new("source.patch");
    println!("cargo:rerun-if-changed={}", src.display());
    println!("cargo:rerun-if-changed={}", patch.display());
    if !src.is_dir() {
        return Err(io::Error::other(
            "Missing crosvm sources. Run git submodule update --init third-party/crosvm.",
        ));
    }
    let out =
        PathBuf::from(env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("Missing OUT_DIR"))?);
    let copy = out.join("source");
    if copy.exists() {
        fs::remove_dir_all(&copy)?;
    }
    if name == "snapshot" {
        // KVM only uses the erased snapshot value, never snapshot storage.
        fs::create_dir(&copy)?;
        fs::copy(src.join("any_snapshot.rs"), copy.join("lib.rs"))?;
    } else {
        copy_tree(&src, &copy)?;
    }
    // Stop git at the build directory even if it sits inside a checkout.
    let status = Command::new("git")
        .current_dir(&copy)
        .env("GIT_CEILING_DIRECTORIES", &out)
        .args(["apply", "--whitespace=error"])
        .arg(fs::canonicalize(patch)?)
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("Failed to patch crosvm {name}")));
    }
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}
