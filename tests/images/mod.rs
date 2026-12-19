//! The caller supplies local fixtures. Never download images from a test.
use std::path::PathBuf;

fn fixture(name: &str) -> anyhow::Result<PathBuf> {
    let directory = std::env::var_os("KAKUJI_TEST_IMAGES")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/test-images"));
    let path = std::path::absolute(directory.join(name))?;
    anyhow::ensure!(
        path.is_file(),
        "Missing {}. See docs/development.md#tests for setup.",
        path.display()
    );
    Ok(path)
}

/// Images saved as published by a registry, without adding any test tools.
pub mod registry {
    use super::{PathBuf, fixture};

    pub fn python() -> anyhow::Result<PathBuf> {
        fixture("python.tar")
    }

    pub fn alpine() -> anyhow::Result<PathBuf> {
        fixture("alpine.tar")
    }
}

/// Images assembled specifically for Kakuji tests.
pub mod custom {
    use super::{PathBuf, fixture};

    pub fn debian_tools() -> anyhow::Result<PathBuf> {
        fixture("debian-tools.tar")
    }

    pub fn tracing() -> anyhow::Result<PathBuf> {
        fixture("tracing.tar")
    }
}

pub fn exfat_module() -> anyhow::Result<PathBuf> {
    fixture("exfat.ko")
}
