//! A host output is bound to its parent directory and final name once.
//! The writer cannot supply a different destination when it finishes.
use rustix::fs::{self, AtFlags, Mode, OFlags};
use rustix::io::Errno;
use std::borrow::Borrow;
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

const PRIVATE: Mode = Mode::RUSR.union(Mode::WUSR);
const CREATE: OFlags = OFlags::CREATE
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

// Preview and acquisition must agree on the final name without consulting
// the filesystem. Path::file_name drops trailing separators and /., which
// would otherwise authorize replacing the preceding component.
pub(crate) fn validate_output_path(path: &Path) -> io::Result<()> {
    let bytes = path.as_os_str().as_bytes();
    if path.file_name().is_none() || bytes.ends_with(b"/") || bytes.ends_with(b"/.") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

// Keep the user's spelling for diagnostics, but from now on use only
// its last component under this open directory, including on failure.
pub(super) struct Destination {
    dir: OwnedFd,
    path: PathBuf,
}

impl Destination {
    pub(super) fn bind(path: PathBuf) -> io::Result<Self> {
        Self::bind_with(path, |_, error| error)
    }

    pub(super) fn bind_with<E>(
        path: PathBuf,
        context: impl FnOnce(&Path, io::Error) -> E,
    ) -> Result<Self, E> {
        let dir = Self::open_parent(&path).map_err(|error| context(&path, error))?;
        Ok(Self { dir, path })
    }

    fn open_parent(path: &Path) -> io::Result<OwnedFd> {
        validate_output_path(path)?;
        let parent = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        // Pinning a directory for *at operations needs search permission.
        // A writable drop box need not grant permission to list its contents.
        let open = |access| {
            fs::open(
                parent,
                access | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
        };
        #[cfg(target_os = "linux")]
        let dir = open(OFlags::PATH);
        #[cfg(target_os = "macos")]
        let dir = match open(OFlags::from_bits_retain(nix::libc::O_SEARCH as _)) {
            // Older hosts may not recognize O_SEARCH. Darwin distinguishes
            // ENOTSUP from EOPNOTSUPP. Never retry a permission denial.
            Err(Errno::INVAL | Errno::NOTSUP | Errno::OPNOTSUPP) => open(OFlags::RDONLY),
            result => result,
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let dir = open(OFlags::RDONLY);
        Ok(dir?.into())
    }

    fn name(&self) -> &OsStr {
        self.path.file_name().expect("bound file name")
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn same_entry(&self, other: &Self) -> io::Result<bool> {
        if self.name() != other.name() {
            return Ok(false);
        }
        Ok(identity(&fs::fstat(&self.dir)?) == identity(&fs::fstat(&other.dir)?))
    }

    pub(super) fn stat(&self, flags: AtFlags) -> io::Result<Option<fs::Stat>> {
        match fs::statat(&self.dir, self.name(), flags) {
            Ok(stat) => Ok(Some(stat)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn new_log(&self) -> io::Result<File> {
        let flags = CREATE | OFlags::WRONLY | OFlags::APPEND;
        Ok(fs::openat(&self.dir, self.name(), flags, PRIVATE)?.into())
    }

    pub(super) fn existing_disk(&self) -> io::Result<File> {
        let flags =
            OFlags::RDWR | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY;
        Ok(fs::openat(&self.dir, self.name(), flags, Mode::empty())?.into())
    }

    // The original descriptor and its exclusive lock survive publication.
    // Disks can be very large and sparse, so never copy a disk to publish it.
    pub(super) fn new_disk(
        &self,
        initialize: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<File> {
        let (mut entry, file) = TempEntry::create(self)?;
        initialize(&file)?;
        entry.check()?;
        match fs::renameat_with(
            &self.dir,
            entry.name(),
            &self.dir,
            self.name(),
            fs::RenameFlags::NOREPLACE,
        ) {
            Ok(()) => entry.published = true,
            Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {
                // Older hosts can also publish without replacement by linking
                // the complete file, then removing only our private name.
                fs::linkat(
                    &self.dir,
                    entry.name(),
                    &self.dir,
                    self.name(),
                    AtFlags::empty(),
                )?;
            }
            Err(error) => return Err(error.into()),
        }
        Ok(file)
    }
}

fn identity(stat: &fs::Stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

// The launcher retains this name. The worker gets only a file descriptor.
// A hard interruption may leave a named staging file behind.
struct TempEntry<T: Borrow<Destination>> {
    parent: T,
    bytes: [u8; 32],
    file_id: (u64, u64),
    published: bool,
}

pub(crate) fn temp_name() -> io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(b".kakuji-");
    let mut random = [0; 12];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let hex = b"0123456789abcdef";
    for (byte, pair) in random.into_iter().zip(bytes[8..].chunks_exact_mut(2)) {
        pair[0] = hex[usize::from(byte >> 4)];
        pair[1] = hex[usize::from(byte & 15)];
    }
    Ok(bytes)
}

impl<T: Borrow<Destination>> TempEntry<T> {
    fn create(parent: T) -> io::Result<(Self, File)> {
        let bytes = temp_name()?;
        let file = File::from(fs::openat(
            &parent.borrow().dir,
            bytes.as_slice(),
            CREATE | OFlags::RDWR,
            PRIVATE,
        )?);
        let file_id = identity(&fs::fstat(&file)?);
        Ok((
            Self {
                parent,
                bytes,
                file_id,
                published: false,
            },
            file,
        ))
    }

    fn name(&self) -> &[u8] {
        &self.bytes
    }

    fn check(&self) -> io::Result<()> {
        let stat = fs::statat(
            &self.parent.borrow().dir,
            self.name(),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        if identity(&stat) != self.file_id {
            return Err(io::Error::other("Staging file changed"));
        }
        Ok(())
    }

    fn replace(mut self) -> io::Result<()> {
        self.check()?;
        let target = self.parent.borrow();
        fs::renameat(&target.dir, self.name(), &target.dir, target.name())?;
        self.published = true;
        Ok(())
    }
}

impl<T: Borrow<Destination>> Drop for TempEntry<T> {
    fn drop(&mut self) {
        if !self.published && self.check().is_ok() {
            let _ = fs::unlinkat(&self.parent.borrow().dir, self.name(), AtFlags::empty());
        }
    }
}

enum Pending {
    #[cfg(target_os = "linux")]
    Anonymous(Destination),
    Named(TempEntry<Destination>),
}

pub(crate) struct Publisher {
    pending: Pending,
    file: File,
}

impl Publisher {
    pub(in crate::host) fn replace(path: PathBuf) -> io::Result<Self> {
        Self::bound(Destination::bind(path)?)
    }

    pub(super) fn bound(target: Destination) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            // A signal can terminate the launcher without running destructors.
            // Keep unfinished images anonymous where possible.
            let flags = OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC;
            if let Ok(fd) = fs::openat(&target.dir, ".", flags, PRIVATE) {
                return Ok(Self {
                    pending: Pending::Anonymous(target),
                    file: fd.into(),
                });
            }
        }
        Self::named(target)
    }

    fn named(target: Destination) -> io::Result<Self> {
        let (entry, file) = TempEntry::create(target)?;
        Ok(Self {
            pending: Pending::Named(entry),
            file,
        })
    }

    pub(crate) fn file(&mut self) -> &mut File {
        &mut self.file
    }

    pub(crate) fn publish(self) -> io::Result<()> {
        match self.pending {
            Pending::Named(entry) => entry.replace(),
            #[cfg(target_os = "linux")]
            Pending::Anonymous(target) => link_finished(self.file, target),
        }
    }
}

#[cfg(target_os = "linux")]
fn link_finished(mut file: File, target: Destination) -> io::Result<()> {
    use std::io::Seek as _;
    let bytes = temp_name()?;
    let file_id = identity(&fs::fstat(&file)?);
    match fs::linkat(
        &file,
        "",
        &target.dir,
        bytes.as_slice(),
        AtFlags::EMPTY_PATH,
    ) {
        Ok(()) => TempEntry {
            parent: target,
            bytes,
            file_id,
            published: false,
        }
        .replace(),
        // Older kernels may allow O_TMPFILE but refuse AT_EMPTY_PATH.
        // Copy only the completed image and keep the original destination.
        Err(Errno::PERM | Errno::ACCESS | Errno::NOENT | Errno::OPNOTSUPP | Errno::INVAL) => {
            let (entry, mut staged) = TempEntry::create(target)?;
            file.rewind()?;
            io::copy(&mut file, &mut staged)?;
            entry.replace()
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod test;
