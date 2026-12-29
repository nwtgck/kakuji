use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::marker::PhantomData;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use crate::diagnostic::{bail, ensure};
use crate::host::HostResult;
use crate::host::policy::session::CopyPathHostPolicy;
use rustix::fs::{self, AtFlags, Mode, OFlags};
use rustix::io::Errno;

use super::{Argument, Node, temporary_name};

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

// Copy direction is fixed before opening anything. Carry it through every
// directory descent without a runtime mode check or a raw directory handle
// in the transfer code.
#[derive(Clone, Copy)]
pub(super) enum Source {}
#[derive(Clone, Copy)]
pub(super) enum Destination {}

pub(super) enum CopyRoot<'a> {
    Source(Anchor<'a, Source>),
    Destination(Anchor<'a, Destination>),
}

pub(super) fn open(host_policy: CopyPathHostPolicy<'_>) -> HostResult<CopyRoot<'_>> {
    match host_policy {
        CopyPathHostPolicy::ReadTree(path) => Ok(CopyRoot::Source(anchor(path)?)),
        CopyPathHostPolicy::PublishTree(path) => Ok(CopyRoot::Destination(anchor(path)?)),
    }
}

pub(super) struct Anchor<'a, A> {
    pub(super) argument: Argument<'a>,
    parent: Directory<A>,
    name: &'a OsStr,
}

pub(super) struct Directory<A> {
    file: File,
    access: PhantomData<A>,
}

#[derive(Clone, Copy)]
pub(super) struct Local<'a, A> {
    dir: &'a Directory<A>,
    name: &'a OsStr,
}

// Only the parent path explicitly provided by the user is resolved by
// pathname. All further descent uses one name at a time under an open FD.
fn anchor<A>(path: &Path) -> HostResult<Anchor<'_, A>> {
    let argument = Argument::new(path);
    let path = argument.path;
    let (parent, name) = match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if parent.as_os_str().is_empty() => (Path::new("."), name),
        (Some(parent), Some(name)) => (parent, name),
        _ => (path, OsStr::new(".")),
    };
    let file = File::from(fs::open(parent, DIRECTORY, Mode::empty())?);
    Ok(Anchor {
        argument,
        parent: Directory {
            file,
            access: PhantomData,
        },
        name,
    })
}

impl<A> Anchor<'_, A> {
    pub(super) fn entry(&self) -> Local<'_, A> {
        Local {
            dir: &self.parent,
            name: self.name,
        }
    }
}

fn check_name(name: &OsStr) -> HostResult<()> {
    let bytes = name.as_bytes();
    ensure!(
        !matches!(bytes, b"" | b"." | b"..") && !bytes.contains(&b'/') && !bytes.contains(&0),
        "Invalid container directory entry"
    );
    Ok(())
}

pub(super) fn entry_name(record: &[u8]) -> HostResult<&OsStr> {
    let Some(name) = record.strip_suffix(&[0]) else {
        bail!("Incomplete container directory entry");
    };
    let name = OsStr::from_bytes(name);
    check_name(name)?;
    Ok(name)
}

impl<A> Directory<A> {
    pub(super) fn child<'a>(&'a self, name: &'a OsStr) -> HostResult<Local<'a, A>> {
        check_name(name)?;
        Ok(Local { dir: self, name })
    }
}

impl Directory<Source> {
    pub(super) fn entries(&self) -> HostResult<fs::Dir> {
        Ok(fs::Dir::read_from(&self.file)?)
    }
}

impl Directory<Destination> {
    pub(super) fn listed<'a>(&'a self, record: &'a [u8]) -> HostResult<Local<'a, Destination>> {
        Ok(Local {
            dir: self,
            name: entry_name(record)?,
        })
    }

    pub(super) fn chmod(&self, mode: u16) -> HostResult<()> {
        chmod(&self.file, mode)
    }
}

fn chmod(file: &File, mode: u16) -> HostResult<()> {
    fs::fchmod(file, Mode::from_raw_mode(mode.into()))?;
    Ok(())
}

impl<A> Local<'_, A> {
    pub(super) fn stat(self) -> HostResult<Option<Node>> {
        match fs::statat(&self.dir.file, self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => Ok(Some(Node::from_mode(st.st_mode as u32)?)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn open_directory(self) -> HostResult<Directory<A>> {
        let file = File::from(fs::openat(
            &self.dir.file,
            self.name,
            DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )?);
        Ok(Directory {
            file,
            access: PhantomData,
        })
    }
}

impl Local<'_, Source> {
    pub(super) fn open_file(self) -> HostResult<impl Read> {
        let file = File::from(fs::openat(
            &self.dir.file,
            self.name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY,
            Mode::empty(),
        )?);
        ensure!(file.metadata()?.is_file(), "Expected a regular file");
        Ok(file)
    }
}

impl Local<'_, Destination> {
    pub(super) fn name(&self) -> &OsStr {
        self.name
    }

    pub(super) fn mkdir(self) -> HostResult<()> {
        fs::mkdirat(&self.dir.file, self.name, Mode::RWXU)?;
        Ok(())
    }

    pub(super) fn replace(
        self,
        mode: u16,
        write: impl FnOnce(&mut File) -> HostResult<()>,
    ) -> HostResult<()> {
        // Never truncate a destination in place. Besides preserving it on
        // interrupted transfers, rename leaves any other hard links intact.
        let dir = &self.dir.file;
        let name = temporary_name()?;
        let mut file = File::from(fs::openat(
            dir,
            &name,
            OFlags::WRONLY | OFlags::CLOEXEC | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?);
        let ours = |file: &File| -> HostResult<bool> {
            let held = fs::fstat(file)?;
            let found = fs::statat(dir, &name, AtFlags::SYMLINK_NOFOLLOW)?;
            Ok((held.st_dev, held.st_ino) == (found.st_dev, found.st_ino))
        };
        let result = (|| {
            write(&mut file)?;
            chmod(&file, mode)?;
            file.sync_all()?;
            ensure!(ours(&file)?, "Copy staging file changed during transfer");
            fs::renameat(dir, &name, dir, self.name)?;
            Ok(())
        })();
        // Unix has no portable atomic compare-and-unlink. Leave the name
        // alone when we cannot confirm it still belongs to this copy.
        if result.is_err() && matches!(ours(&file), Ok(true)) {
            let _ = fs::unlinkat(dir, &name, AtFlags::empty());
        }
        result
    }
}
