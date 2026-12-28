//! The store is selected by the host. After opening it all stored names are
//! single components, derived from validated references. An image label is
//! never interpreted as a host path. No store handle leaves this module tree.
use std::fs::File;
#[cfg(test)]
use std::path::Path;

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::{ImageReference, ImageStore};
use crate::diagnostic::ensure;
use crate::host::staged::temp_name;
use crate::image::{ImageError, ImageResult, sha256::Sha256};

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);

fn existing(result: Result<rustix::fd::OwnedFd, Errno>) -> ImageResult<Option<File>> {
    match result {
        Ok(fd) => Ok(Some(fd.into())),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(ImageError::Os(error)),
    }
}

pub(super) fn directory(root: &File, name: &str) -> ImageResult<Option<File>> {
    existing(fs::openat(
        root,
        name,
        READ | OFlags::DIRECTORY,
        Mode::empty(),
    ))
}

pub(super) fn regular(root: &File, name: &str) -> ImageResult<Option<File>> {
    let file = existing(fs::openat(root, name, READ, Mode::empty()))?;
    if let Some(file) = &file {
        ensure!(
            file.metadata()?.is_file(),
            "Expected a regular image store file"
        );
    }
    Ok(file)
}

pub(super) fn remove(root: &File, name: &str) -> ImageResult<()> {
    match fs::unlinkat(root, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(error) => Err(ImageError::Os(error)),
    }
}

impl ImageReference {
    pub(super) fn repository_id(&self) -> String {
        Sha256::hex(self.qualified_repository().as_bytes())
    }

    pub(super) fn cache_name(&self) -> String {
        let key = Sha256::hex(self.to_string().as_bytes());
        format!("{key}.kakuji")
    }

    pub(super) fn archive_name(&self) -> String {
        let key = Sha256::hex(self.to_string().as_bytes());
        format!("{key}.tar")
    }

    pub(super) fn marker_name(&self) -> String {
        let key = Sha256::hex(self.to_string().as_bytes());
        format!("{key}.updating")
    }
}

impl ImageStore {
    #[cfg(test)]
    pub(super) fn at(path: &Path) -> ImageResult<Option<Self>> {
        Ok(
            existing(fs::open(path, READ | OFlags::DIRECTORY, Mode::empty()))?
                .map(|root| Self { root }),
        )
    }

    pub(super) fn existing() -> ImageResult<Option<Self>> {
        let data = crate::host::data_dir::persistent().map_err(ImageError::Host)?;
        let Some(parent) = existing(fs::open(data, READ | OFlags::DIRECTORY, Mode::empty()))?
        else {
            return Ok(None);
        };
        Ok(directory(&parent, "images")?.map(|root| Self { root }))
    }

    pub(super) fn create() -> ImageResult<Self> {
        let data = crate::host::data_dir::persistent().map_err(ImageError::Host)?;
        std::fs::create_dir_all(&data)?;
        let parent = File::from(fs::open(data, READ | OFlags::DIRECTORY, Mode::empty())?);
        create_directory(&parent, "images").map(|root| Self { root })
    }

    pub(super) fn lock(&self, write: bool) -> ImageResult<File> {
        // Use a new open file description. Dropping the lock must release it
        // even while the store's directory descriptor stays alive.
        let file = File::from(fs::openat(
            &self.root,
            ".",
            READ | OFlags::DIRECTORY,
            Mode::empty(),
        )?);
        if write {
            file.lock()?;
        } else {
            file.lock_shared()?;
        }
        Ok(file)
    }

    pub(super) fn cache(&self, name: &ImageReference) -> ImageResult<Option<File>> {
        regular(&self.root, &name.cache_name())
    }

    pub(super) fn archive(&self, name: &ImageReference) -> ImageResult<Option<File>> {
        let Some(dir) = directory(&self.root, &name.repository_id())? else {
            return Ok(None);
        };
        regular(&dir, &name.archive_name())
    }

    pub(super) fn marker(&self, name: &ImageReference) -> ImageResult<bool> {
        match fs::statat(&self.root, name.marker_name(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(info) => {
                ensure!(
                    FileType::from_raw_mode(info.st_mode) == FileType::RegularFile,
                    "Invalid image update marker"
                );
                Ok(true)
            }
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(ImageError::Os(error)),
        }
    }

    pub(super) fn mark(&self, name: &ImageReference) -> ImageResult<()> {
        if !self.marker(name)? {
            let _file = create_file(&self.root, name.marker_name().as_bytes())?;
        }
        Ok(())
    }
}

pub(super) fn create_directory(root: &File, name: &str) -> ImageResult<File> {
    match fs::mkdirat(root, name, Mode::RWXU) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(error) => return Err(ImageError::Os(error)),
    }
    Ok(fs::openat(root, name, READ | OFlags::DIRECTORY, Mode::empty())?.into())
}

fn create_file(root: &File, name: &[u8]) -> ImageResult<File> {
    Ok(fs::openat(
        root,
        name,
        OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?
    .into())
}

// Keep the store directory open throughout the operation. Only an active
// writer needs an open file. Finished archives can wait for publication
// without holding two descriptors per image.
pub(super) struct Staged<'a> {
    entry: StagedEntry<'a>,
    pub(super) file: File,
}

pub(super) struct StagedEntry<'a> {
    root: &'a File,
    name: [u8; 32],
    stat: fs::Stat,
    finished: bool,
    published: bool,
}

impl<'a> Staged<'a> {
    pub(super) fn new(root: &'a File) -> ImageResult<Self> {
        let name = temp_name()?;
        let file = create_file(root, &name)?;
        let entry = StagedEntry {
            root,
            name,
            stat: fs::fstat(&file)?,
            finished: false,
            published: false,
        };
        Ok(Self { entry, file })
    }

    pub(super) fn finish(mut self) -> ImageResult<StagedEntry<'a>> {
        self.entry.stat = fs::fstat(&self.file)?;
        self.entry.finished = true;
        self.entry.check()?;
        Ok(self.entry)
    }
}

impl StagedEntry<'_> {
    pub(super) fn size(&self) -> ImageResult<u64> {
        Ok(u64::try_from(self.stat.st_size)?)
    }

    fn matches(&self, other: &fs::Stat) -> bool {
        // Links made for sibling tags change ctime, but not length or mtime.
        self.stat.st_dev == other.st_dev
            && self.stat.st_ino == other.st_ino
            && (!self.finished
                || (self.stat.st_size == other.st_size
                    && self.stat.st_mtime == other.st_mtime
                    && self.stat.st_mtime_nsec == other.st_mtime_nsec))
    }

    pub(super) fn reader(&self) -> ImageResult<File> {
        let file = File::from(fs::openat(
            self.root,
            self.name.as_slice(),
            READ,
            Mode::empty(),
        )?);
        ensure!(
            self.matches(&fs::fstat(&file)?),
            "Staged image was replaced"
        );
        Ok(file)
    }

    pub(super) fn check(&self) -> ImageResult<()> {
        let other = fs::statat(self.root, self.name.as_slice(), AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(self.matches(&other), "Staged image was replaced");
        Ok(())
    }

    pub(super) fn link(&self) -> ImageResult<Self> {
        self.check()?;
        let name = temp_name()?;
        fs::linkat(
            self.root,
            self.name.as_slice(),
            self.root,
            name.as_slice(),
            AtFlags::empty(),
        )?;
        Ok(Self { name, ..*self })
    }

    pub(super) fn publish(mut self, dir: &File, name: &str) -> ImageResult<()> {
        self.check()?;
        fs::renameat(self.root, self.name.as_slice(), dir, name)?;
        self.published = true;
        Ok(())
    }
}

impl Drop for StagedEntry<'_> {
    fn drop(&mut self) {
        if !self.published && self.check().is_ok() {
            let _ = fs::unlinkat(self.root, self.name.as_slice(), AtFlags::empty());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context as _;
    use std::fs;
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::symlink;

    #[test]
    fn publication_and_reads_stay_with_the_open_store() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("images");
        let moved = tmp.path().join("original");
        fs::create_dir(&path)?;
        let store = ImageStore::at(&path)?.context("missing store")?;
        let image = "example:1".parse::<ImageReference>()?;
        let mut staged = Staged::new(&store.root)?;
        staged.file.write_all(b"selected")?;
        let staged = staged.finish()?;
        fs::rename(&path, &moved)?;
        fs::create_dir(&path)?;
        let entry = image.cache_name();
        fs::write(path.join(&entry), b"replacement")?;
        staged.publish(&store.root, &entry)?;

        let mut reader = store.cache(&image)?.context("missing cache")?;
        let flags = rustix::fs::fcntl_getfl(&reader)?;
        assert_eq!(flags & OFlags::ACCMODE, OFlags::RDONLY);
        assert!(flags.contains(OFlags::NONBLOCK));
        fs::remove_file(moved.join(&entry))?;
        fs::write(moved.join(&entry), b"updated")?;
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"selected");
        assert_eq!(fs::read(path.join(&entry))?, b"replacement");
        Ok(())
    }

    #[test]
    fn stored_links_are_never_followed_as_local_inputs() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("images");
        fs::create_dir(&path)?;
        let store = ImageStore::at(&path)?.context("missing store")?;
        let image = "example:1".parse::<ImageReference>()?;
        let outside = tmp.path().join("file");
        fs::write(&outside, b"outside")?;
        symlink(&outside, path.join(image.cache_name()))?;
        symlink(&outside, path.join(image.marker_name()))?;
        symlink(tmp.path(), path.join(image.repository_id()))?;
        assert!(store.cache(&image).is_err());
        assert!(store.marker(&image).is_err());
        assert!(store.archive(&image).is_err());
        assert!(create_directory(&store.root, &image.repository_id()).is_err());
        assert_eq!(fs::read(outside)?, b"outside");
        Ok(())
    }

    #[test]
    fn replaced_staging_name_is_not_published_or_removed() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let store = ImageStore::at(tmp.path())?.context("missing store")?;
        let staged = Staged::new(&store.root)?.finish()?;
        let name = tmp.path().join(std::str::from_utf8(&staged.name)?);
        fs::remove_file(&name)?;
        fs::write(&name, b"replacement")?;
        assert!(staged.reader().is_err());
        assert!(staged.link().is_err());
        assert!(staged.publish(&store.root, "cache").is_err());
        assert_eq!(fs::read(name)?, b"replacement");
        assert_eq!(fs::read_dir(tmp.path())?.count(), 1);
        Ok(())
    }
}
