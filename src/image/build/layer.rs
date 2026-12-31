//! Translate Linux changes and context files to ordinary Docker layers.
//! The stream from the guest is untrusted. Never open a guest-provided path
//! on the host, even for a hard link.
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use tar::{Builder, EntryType, Header};

use crate::diagnostic::{bail, ensure};
use crate::guest::layer as wire;
use crate::image::BuildImage;
use crate::image::ImageResult;
use crate::image::offset::ImageFileOffset;

pub(super) struct Layer<'a> {
    image: &'a mut BuildImage,
    tar: Builder<File>,
    count: usize,
}

fn valid(path: &Path) -> ImageResult<()> {
    ensure!(
        !path.as_os_str().is_empty()
            && path.as_os_str().len() <= 4096
            && !path.as_os_str().as_bytes().contains(&0)
            && path.components().all(|part| {
                matches!(part, Component::Normal(name) if !name.as_bytes().starts_with(b".wh."))
            }),
        "Invalid or reserved layer path {path:?}"
    );
    Ok(())
}

pub(super) fn header(mode: u32, len: u64) -> Header {
    let mut h = Header::new_gnu();
    h.set_mode(mode & 0o7777);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(0);
    h.set_size(len);
    h.set_entry_type(EntryType::Regular);
    h
}

fn read_name(reader: &mut impl Read, size: u64) -> ImageResult<PathBuf> {
    ensure!(size <= 4096, "Build path too long");
    let mut buf = vec![0; size as usize];
    reader.read_exact(&mut buf)?;
    ensure!(!buf.contains(&0), "Invalid build path");
    Ok(OsString::from_vec(buf).into())
}

impl<'a> Layer<'a> {
    pub(super) fn new(image: &'a mut BuildImage) -> ImageResult<Self> {
        Ok(Self {
            image,
            tar: Builder::new(tempfile::tempfile()?),
            count: 0,
        })
    }

    pub(super) fn workdir(&mut self, path: &Path) -> ImageResult<()> {
        let target = self.image.resolve(path)?;
        if self.image.is_dir(&target) {
            return Ok(());
        }
        ensure!(
            !self.image.exists(&target),
            "WORKDIR is not a directory: {path:?}"
        );
        let owner = self.image.workdir_owner()?;
        let mut parent = PathBuf::new();
        for part in target.iter() {
            parent.push(part);
            if !self.image.is_dir(&parent) {
                let mut h = header(0o755, 0);
                h.set_uid(owner.uid.as_raw().into());
                h.set_gid(owner.gid.as_raw().into());
                self.append(&parent, wire::DIR, h, io::empty())?;
            }
        }
        Ok(())
    }

    // Follow links in the explicit destination only. A file copied into
    // a directory replaces a same-named link, not that link's target.
    pub(super) fn copy_target(
        &self,
        dest: &Path,
        basename: Option<&OsStr>,
        into_dir: bool,
    ) -> ImageResult<PathBuf> {
        let target = self.image.resolve(dest)?;
        if let Some(basename) = basename
            && (self.image.is_dir(&target) || into_dir)
        {
            ensure!(
                self.image.is_dir(&target) || !self.image.exists(&target),
                "COPY destination is not a directory: {dest:?}"
            );
            return Ok(target.join(basename));
        }
        Ok(target)
    }

    pub(super) fn copy_file(
        &mut self,
        path: &Path,
        kind: u8,
        h: Header,
        data: impl Read,
    ) -> ImageResult<()> {
        ensure!(
            !self.image.is_dir(path),
            "Cannot replace a directory with a file: {path:?}"
        );
        self.append(path, kind, h, data)
    }

    fn reserve(&mut self, payload: u64) -> ImageResult<()> {
        self.count += 1;
        ensure!(
            self.count <= BuildImage::MAX_ENTRIES,
            "Too many files in a build layer"
        );
        ensure!(
            payload <= BuildImage::MAX_BYTES
                && self.tar.get_mut().stream_position()? + payload <= BuildImage::MAX_BYTES,
            "Build layer is too large"
        );
        Ok(())
    }

    pub(super) fn directory(&mut self, path: &Path, mode: u32) -> ImageResult<()> {
        if !self.image.is_dir(path) {
            ensure!(
                !self.image.exists(path),
                "Cannot replace a file with a directory: {path:?}"
            );
            self.append(path, wire::DIR, header(mode, 0), io::empty())?;
        }
        Ok(())
    }

    pub(super) fn append(
        &mut self,
        path: &Path,
        kind: u8,
        mut h: Header,
        data: impl Read,
    ) -> ImageResult<()> {
        if kind != wire::DIR || path.as_os_str() != "." {
            valid(path)?;
        }
        let len = h.size()?;
        self.reserve(len)?;
        if kind != wire::DIR {
            self.image.remove_tree(path, true);
        }
        for parent in path
            .ancestors()
            .skip(1)
            .take_while(|p| !p.as_os_str().is_empty())
        {
            if self.image.is_dir(parent) {
                break;
            }
            ensure!(!self.image.exists(parent), "Not a directory: {parent:?}");
            self.image.record_directory(parent);
        }
        let mut input = data.take(len);
        match kind {
            wire::FILE => {
                self.tar.append_data(&mut h, path, &mut input)?;
                // Skip possible long-name and PAX headers by measuring
                // backwards from the end of the block-padded body.
                let offset = self
                    .tar
                    .get_mut()
                    .stream_position()?
                    .checked_sub(len.next_multiple_of(512))
                    .ok_or(io::Error::from(io::ErrorKind::UnexpectedEof))?;
                self.image
                    .record_file(path, ImageFileOffset::from_raw(offset), len);
            }
            wire::SYMLINK | wire::HARDLINK => {
                let target = read_name(&mut input, len)?;
                if kind == wire::HARDLINK {
                    valid(&target)?;
                    self.image.record_hardlink(path, &target)?;
                    h.set_entry_type(EntryType::Link);
                } else {
                    h.set_entry_type(EntryType::Symlink);
                }
                h.set_size(0);
                self.tar.append_link(&mut h, path, &target)?;
                if kind == wire::SYMLINK {
                    self.image.record_symlink(path, target);
                }
            }
            wire::DIR if len == 0 => {
                self.image.record_directory(path);
                h.set_entry_type(EntryType::Directory);
                self.tar.append_data(&mut h, path, io::empty())?;
            }
            _ => bail!("Unsupported file type in build layer at {path:?}"),
        }
        ensure!(input.limit() == 0, "Truncated content for {path:?}");
        ensure!(
            self.image.entry_count() <= BuildImage::MAX_ENTRIES,
            "Too many build entries"
        );
        Ok(())
    }

    pub(super) fn changes(&mut self, mut file: File) -> ImageResult<()> {
        file.rewind()?;
        let mut input = BufReader::new(file);
        loop {
            let mut tag = [0];
            input.read_exact(&mut tag)?;
            if tag[0] == wire::END {
                ensure!(
                    input.read(&mut tag)? == 0,
                    "Unexpected bytes after build layer"
                );
                return Ok(());
            }
            let mut record = [0; wire::HEADER];
            input.read_exact(&mut record)?;
            let mut fields = record.as_slice();
            let mut word = || -> io::Result<u32> {
                let mut bytes = [0; 4];
                fields.read_exact(&mut bytes)?;
                Ok(u32::from_le_bytes(bytes))
            };
            let (name_len, mode, uid, gid) = (word()?, word()?, word()?, word()?);
            let mut bytes = [0; 8];
            fields.read_exact(&mut bytes)?;
            let mtime = u64::from_le_bytes(bytes);
            fields.read_exact(&mut bytes)?;
            let len = u64::from_le_bytes(bytes);
            let mut nanos = [0; 4];
            fields.read_exact(&mut nanos)?;
            let nanos = u32::from_le_bytes(nanos);
            ensure!(nanos < 1_000_000_000, "Invalid RUN modification time");
            let path = read_name(&mut input, name_len.into())?;
            if matches!(tag[0], wire::WHITEOUT | wire::OPAQUE) {
                ensure!(len == 0, "Invalid whiteout");
                self.reserve(0)?;
                let marker = if tag[0] == wire::WHITEOUT {
                    valid(&path)?;
                    let mut name = OsString::from(".wh.");
                    let Some(base) = path.file_name() else {
                        bail!("Invalid whiteout")
                    };
                    name.push(base);
                    self.image.remove_tree(&path, true);
                    path.with_file_name(name)
                } else {
                    if !path.as_os_str().is_empty() {
                        valid(&path)?;
                    }
                    self.image.remove_tree(&path, false);
                    path.join(".wh..wh..opq")
                };
                self.tar
                    .append_data(&mut header(0, 0), marker, io::empty())?;
            } else {
                let mut h = header(mode, len);
                h.set_uid(uid.into());
                h.set_gid(gid.into());
                h.set_mtime(mtime);
                if nanos != 0 {
                    let time = format!("{mtime}.{nanos:09}");
                    self.tar
                        .append_pax_extensions([("mtime", time.as_bytes())])?;
                }
                self.append(&path, tag[0], h, &mut input)?;
            }
        }
    }

    pub(super) fn finish(self) -> ImageResult<Option<File>> {
        if self.count == 0 {
            return Ok(None);
        }
        Ok(Some(self.tar.into_inner()?))
    }
}
