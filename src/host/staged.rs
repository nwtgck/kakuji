//! Write complete images before replacing their destination. A signal can
//! terminate the launcher without running any Rust destructors.
use std::fs::File;
use std::io;
use std::path::Path;

use tempfile::{NamedTempFile, TempPath};

pub(crate) enum StagedFile {
    #[cfg(target_os = "linux")]
    Anonymous(File),
    Named(NamedTempFile),
}

impl StagedFile {
    pub(crate) fn new_in(directory: &Path) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{Mode, OFlags, open};
            // No directory entry can survive interruption during a large
            // write. O_EXCL would prevent linking the finished file.
            let flags = OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC;
            if let Ok(fd) = open(directory, flags, Mode::RUSR | Mode::WUSR) {
                return Ok(Self::Anonymous(fd.into()));
            }
        }
        // Keep atomic replacement on other hosts and filesystems. A hard
        // interruption there may leave a recognizable staging file.
        named(directory).map(Self::Named)
    }

    pub(crate) fn file(&mut self) -> &mut File {
        match self {
            #[cfg(target_os = "linux")]
            Self::Anonymous(file) => file,
            Self::Named(staged) => staged.as_file_mut(),
        }
    }

    pub(crate) fn publish(self, path: &Path) -> io::Result<()> {
        let ready: TempPath = match self {
            Self::Named(staged) => staged.into_temp_path(),
            #[cfg(target_os = "linux")]
            Self::Anonymous(file) => link_finished(&file, path)?,
        };
        ready.persist(path).map_err(|error| error.error)
    }
}

fn named(directory: &Path) -> io::Result<NamedTempFile> {
    tempfile::Builder::new()
        .prefix(".kakuji-")
        .tempfile_in(directory)
}

#[cfg(target_os = "linux")]
fn link_finished(mut file: &File, destination: &Path) -> io::Result<TempPath> {
    use rustix::fs::{AtFlags, CWD, linkat};
    use std::io::Seek as _;

    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let linked = tempfile::Builder::new()
        .prefix(".kakuji-")
        .make_in(parent, |name| {
            linkat(file, "", CWD, name, AtFlags::EMPTY_PATH).map_err(io::Error::from)
        });
    match linked {
        Ok(link) => Ok(link.into_temp_path()),
        // Older kernels can create O_TMPFILE but deny AT_EMPTY_PATH to
        // unprivileged callers. Keep publication working without /proc.
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::PermissionDenied
                    | io::ErrorKind::NotFound
                    | io::ErrorKind::Unsupported
                    | io::ErrorKind::InvalidInput
            ) =>
        {
            let mut staged = named(parent)?;
            file.rewind()?;
            io::copy(&mut file, staged.as_file_mut())?;
            Ok(staged.into_temp_path())
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod test;
