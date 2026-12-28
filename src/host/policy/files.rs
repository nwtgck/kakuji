#[cfg(windows)]
use super::FileCreateHostPolicy;
use super::FileReadHostPolicy;
#[cfg(unix)]
use super::FileReplaceHostPolicy;
#[cfg(unix)]
use std::io;
use std::path::{Path, PathBuf};

impl FileReadHostPolicy {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(unix)]
impl FileReplaceHostPolicy {
    pub(crate) fn new(path: PathBuf) -> io::Result<Self> {
        crate::host::validate_output_path(&path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("Expected an output file name in {}", path.display()),
            )
        })?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    pub(in crate::host) fn into_path(self) -> PathBuf {
        self.0
    }
}

#[cfg(windows)]
impl FileCreateHostPolicy {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}
