//! Directory lookups for WORKDIR and COPY use the guest image alone. Even an
//! absolute symlink target starts at the image root. No path resolved here
//! is ever passed to a host filesystem operation.
use super::BuildImage;
use crate::guest::account::{self, GuestAccount, GuestAccountIds};
use crate::image::offset::ImageFileOffset;
use crate::image::{ImageRootfs, rootfs};
use rustix::process::{Gid, Uid};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf};

#[derive(Clone)]
pub(super) enum Node {
    Directory,
    Symlink(PathBuf),
    // Base files occupy ranges of the prepared image. New layers are plain
    // tar, so their bodies can also be read by offset, including after links.
    File {
        layer: Option<usize>,
        offset: ImageFileOffset,
        len: u64,
    },
}

pub(super) fn from_base(tree: ImageRootfs) -> (BTreeMap<PathBuf, Node>, File) {
    let entries = tree
        .entries
        .into_iter()
        .filter_map(|(name, node)| {
            if name.as_bytes() == b"." {
                return None;
            }
            let node = match node.content {
                rootfs::Content::Empty => Node::Directory,
                rootfs::Content::Symlink(link) => Node::Symlink(OsString::from_vec(link).into()),
                rootfs::Content::File { offset, len } => Node::File {
                    layer: None,
                    offset: tree.data_start.resolve(offset),
                    len,
                },
            };
            Some((PathBuf::from(OsString::from_vec(name.into_bytes())), node))
        })
        .collect();
    (entries, tree.files)
}

impl BuildImage {
    pub(crate) fn is_dir(&self, path: &Path) -> bool {
        path.as_os_str().is_empty() || matches!(self.nodes.get(path), Some(Node::Directory))
    }

    pub(crate) fn exists(&self, path: &Path) -> bool {
        path.as_os_str().is_empty() || self.nodes.contains_key(path)
    }

    // Return a root-relative archive name. Resolve existing links, allowing
    // missing directories to be created. A file cannot have children.
    pub(crate) fn resolve(&self, path: &Path) -> io::Result<PathBuf> {
        let mut pending = path.to_owned();
        for _ in 0..=40 {
            if pending.as_os_str().len() > rootfs::MAX_PATH {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Guest path too long",
                ));
            }
            let mut resolved = PathBuf::new();
            let mut parts = pending.components();
            loop {
                let Some(part) = parts.next() else {
                    return Ok(resolved);
                };
                match part {
                    Component::RootDir => resolved.clear(),
                    Component::CurDir => continue,
                    Component::ParentDir => {
                        resolved.pop();
                    }
                    Component::Normal(name) => resolved.push(name),
                    Component::Prefix(_) => return Err(io::ErrorKind::InvalidInput.into()),
                }
                match self.nodes.get(&resolved) {
                    Some(Node::Symlink(target)) => {
                        resolved.pop();
                        pending = resolved.join(target).join(parts.as_path());
                        break;
                    }
                    Some(Node::File { .. }) if !parts.as_path().as_os_str().is_empty() => {
                        return Err(io::Error::new(
                            io::ErrorKind::NotADirectory,
                            format!("Not a guest directory: /{}", resolved.display()),
                        ));
                    }
                    _ => {}
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Too many guest symlinks in {path:?}"),
        ))
    }

    pub(crate) fn remove_tree(&mut self, path: &Path, include_self: bool) {
        let removed: Vec<_> = self
            .nodes
            .range(path.to_owned()..)
            .take_while(|(name, _)| name.starts_with(path))
            .filter(|(name, _)| include_self || *name != path)
            .map(|(name, _)| name.clone())
            .collect();
        for name in removed {
            self.nodes.remove(&name);
        }
    }

    pub(crate) fn record_directory(&mut self, path: &Path) {
        if path != Path::new(".") {
            self.nodes.insert(path.to_owned(), Node::Directory);
        }
    }

    pub(crate) fn record_symlink(&mut self, path: &Path, target: PathBuf) {
        self.nodes.insert(path.to_owned(), Node::Symlink(target));
    }

    pub(in crate::image) fn record_file(&mut self, path: &Path, offset: ImageFileOffset, len: u64) {
        self.nodes.insert(
            path.to_owned(),
            Node::File {
                layer: Some(self.layers.len()),
                offset,
                len,
            },
        );
    }

    pub(crate) fn record_hardlink(&mut self, path: &Path, target: &Path) -> io::Result<()> {
        let Some(node @ Node::File { .. }) = self.nodes.get(target) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Missing regular hard link target",
            ));
        };
        self.nodes.insert(path.to_owned(), node.clone());
        Ok(())
    }

    pub(crate) fn entry_count(&self) -> usize {
        self.nodes.len()
    }

    pub(crate) fn workdir_owner(&self) -> io::Result<GuestAccountIds> {
        let user = self
            .config
            .get("User")
            .and_then(|s| s.as_str())
            .unwrap_or_default();
        if user.is_empty() {
            return Ok(GuestAccountIds {
                uid: Uid::ROOT,
                gid: Gid::ROOT,
            });
        }
        let GuestAccount { ids, home: _home } = account::resolve(user.as_bytes(), |path| {
            let name = self.resolve(Path::new(path))?;
            let Some(node) = self.nodes.get(&name) else {
                return Err(io::ErrorKind::NotFound.into());
            };
            let Node::File { layer, offset, len } = node else {
                return Err(io::ErrorKind::IsADirectory.into());
            };
            let mut file = match layer {
                None => self.base.as_ref().map(|base| &base.prepared),
                Some(index) => self.layers.get(*index).map(|(_, file)| file),
            }
            .ok_or(io::ErrorKind::InvalidData)?;
            file.seek(SeekFrom::Start(offset.as_raw()))?;
            Ok(file.take(*len))
        })?;
        Ok(ids)
    }
}
