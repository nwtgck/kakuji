use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use crate::cli::CliResult;
use crate::diagnostic::{bail, ensure};
use rustix::fs::{self, AtFlags, Mode, OFlags};
use rustix::io::Errno;

use super::{Node, temporary_name};

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

// Only the parent path explicitly provided by the user is resolved by
// pathname. All further descent uses one name at a time under an open FD.
pub(super) fn anchor(path: &Path) -> CliResult<(File, &OsStr)> {
    let (parent, name) = match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if parent.as_os_str().is_empty() => (Path::new("."), name),
        (Some(parent), Some(name)) => (parent, name),
        _ => (path, OsStr::new(".")),
    };
    Ok((
        File::from(fs::open(parent, DIRECTORY, Mode::empty())?),
        name,
    ))
}

pub(super) fn entry_name(record: &[u8]) -> CliResult<&OsStr> {
    let Some(name) = record.strip_suffix(&[0]) else {
        bail!("Incomplete container directory entry");
    };
    ensure!(
        !matches!(name, b"" | b"." | b"..") && !name.contains(&b'/') && !name.contains(&0),
        "Invalid container directory entry"
    );
    Ok(OsStr::from_bytes(name))
}

pub(super) fn chmod(file: &File, mode: u16) -> CliResult<()> {
    fs::fchmod(file, Mode::from_raw_mode(mode.into()))?;
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct Local<'a> {
    dir: &'a File,
    name: &'a OsStr,
}

impl<'a> Local<'a> {
    pub(super) fn new(dir: &'a File, name: &'a OsStr) -> Self {
        Self { dir, name }
    }

    pub(super) fn stat(self) -> CliResult<Option<Node>> {
        match fs::statat(self.dir, self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => Ok(Some(Node::from_mode(st.st_mode as u32)?)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn mkdir(self) -> CliResult<()> {
        fs::mkdirat(self.dir, self.name, Mode::RWXU)?;
        Ok(())
    }

    pub(super) fn open_directory(self) -> CliResult<File> {
        Ok(File::from(fs::openat(
            self.dir,
            self.name,
            DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )?))
    }

    pub(super) fn open_file(self) -> CliResult<File> {
        let file = File::from(fs::openat(
            self.dir,
            self.name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY,
            Mode::empty(),
        )?);
        ensure!(file.metadata()?.is_file(), "Expected a regular file");
        Ok(file)
    }

    pub(super) fn replace(
        self,
        mode: u16,
        write: impl FnOnce(&mut File) -> CliResult<()>,
    ) -> CliResult<()> {
        // Never truncate a destination in place. Besides preserving it on
        // interrupted transfers, rename leaves any other hard links intact.
        let name = temporary_name()?;
        let mut file = File::from(fs::openat(
            self.dir,
            &name,
            OFlags::WRONLY | OFlags::CLOEXEC | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?);
        let result = (|| {
            write(&mut file)?;
            chmod(&file, mode)?;
            file.sync_all()?;
            fs::renameat(self.dir, &name, self.dir, self.name)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::unlinkat(self.dir, &name, AtFlags::empty());
        }
        result
    }
}
