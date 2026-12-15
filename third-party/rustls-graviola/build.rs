#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs, io};

const SOURCE: &str = "../graviola/rustls-graviola/src";
const PATCH: &str = "x86_64-kx.patch";

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-changed={SOURCE}");
    println!("cargo:rerun-if-changed={PATCH}");
    let source = Path::new(SOURCE);
    if !source.join("lib.rs").is_file() {
        return Err(io::Error::other(
            "Missing rustls-graviola sources. Run git submodule update --init third-party/graviola from the Kakuji repository root.",
        ));
    }

    let out =
        PathBuf::from(env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("Missing OUT_DIR"))?);
    let provider = out.join("rustls-graviola");
    if provider.exists() {
        fs::remove_dir_all(&provider)?;
    }
    copy_tree(source, &provider.join("src"))?;

    // Keep Git inside the private copy even when OUT_DIR is in the checkout.
    let status = Command::new("git")
        .current_dir(&provider)
        .env("GIT_CEILING_DIRECTORIES", &out)
        .args(["apply", "--whitespace=error"])
        .arg(fs::canonicalize(PATCH)?)
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("Failed to apply {PATCH}")));
    }

    // A module preserves upstream's inner attributes and module documentation.
    fs::write(
        out.join("provider.rs"),
        "#[path = \"rustls-graviola/src/lib.rs\"] mod upstream;\n",
    )
}

fn copy_tree(source: &Path, destination: &Path) -> io::Result<()> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}
