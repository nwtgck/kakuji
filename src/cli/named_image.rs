use crate::cli::{CliError, CliResult};
use crate::diagnostic::ensure;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use clap::ValueEnum;

use crate::host::process;
use crate::image::registry::{ImageReference, ImageStore};

pub(super) fn pull(image: &ImageReference, progress: &mut dyn io::Write) -> CliResult<String> {
    let executable = process::current_executable()?;
    ImageStore::open()?
        .pull(&executable, image, progress)
        .map_err(CliError::Image)
}

// `run --image` and `prepare --image` share Kakuji's CLI. Docker-compatible
// commands define their own values so the two interfaces can evolve separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum PullPolicy {
    Missing,
    Always,
    Never,
}

impl PullPolicy {
    pub(super) fn resolve_name(self, executable: &Path, name: &OsStr) -> CliResult<PathBuf> {
        let name = name
            .to_str()
            .context("Expected a UTF-8 image name")
            .map_err(CliError::Anyhow)?;
        let fetch = match self {
            Self::Missing => Fetch::IfMissing,
            Self::Always => Fetch::Refresh,
            Self::Never => Fetch::LocalOnly,
        };
        fetch.resolve(executable, &name.parse()?)
    }
}

pub(super) enum Fetch {
    IfMissing,
    Refresh,
    LocalOnly,
}

impl Fetch {
    pub(super) fn resolve(self, executable: &Path, image: &ImageReference) -> CliResult<PathBuf> {
        let store = ImageStore::open()?;
        if !matches!(self, Self::Refresh) {
            store.refresh_cache(executable, image)?;
        }
        let path = store.path(image);
        if self.should_pull(image, &path)? {
            store.pull(executable, image, &mut io::stderr())?;
        }
        Ok(path)
    }

    fn should_pull(self, image: &ImageReference, path: &Path) -> CliResult<bool> {
        match self {
            Self::Refresh => Ok(true),
            Self::IfMissing => Ok(!path.try_exists()?),
            Self::LocalOnly => {
                ensure!(path.try_exists()?, "Image is not stored locally: {image}");
                Ok(false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pull_policy_distinguishes_stored_and_absent_images() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("image.kakuji");
        let image = "ubuntu".parse()?;
        assert!(Fetch::IfMissing.should_pull(&image, &path)?);
        assert!(Fetch::Refresh.should_pull(&image, &path)?);
        assert!(Fetch::LocalOnly.should_pull(&image, &path).is_err());

        std::fs::write(&path, b"stored")?;
        assert!(!Fetch::IfMissing.should_pull(&image, &path)?);
        assert!(Fetch::Refresh.should_pull(&image, &path)?);
        assert!(!Fetch::LocalOnly.should_pull(&image, &path)?);
        Ok(())
    }
}
