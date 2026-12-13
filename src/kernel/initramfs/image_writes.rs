//! Give mutable image entries the same inode and directory machinery as
//! newly created guest files. No operation writes to the image descriptor.
use super::*;
use crate::kernel::tmpfs::ImageFile;

fn key(path: &[u8]) -> &[u8] {
    if path.is_empty() { b"." } else { path }
}

fn parent(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|&b| b == b'/')
        .map_or(b"", |i| &path[..i])
}

fn overlay_path(path: &[u8]) -> &[u8] {
    if path == b"." { b"" } else { path }
}

fn reserved(path: &[u8]) -> bool {
    matches!(
        path.split(|&b| b == b'/').next(),
        Some(b"proc" | b"sys" | b"dev" | b"tmp")
    )
}

impl ImagePath<'_> {
    pub(in crate::kernel) fn writable(&self) -> bool {
        !reserved(&self.path)
            && matches!(
                self.node.payload,
                Payload::ImageFile { .. } | Payload::Symlink(_) | Payload::Directory
            )
    }
}

impl Rootfs {
    fn image_metadata(&self, path: &[u8]) -> Result<FileMetadata, i32> {
        let id = *self.paths.get(key(path)).ok_or(2)?;
        Ok(self.nodes[id].metadata(id))
    }

    // Retain a descriptor's identity even if another process subsequently
    // changes the inode, moves its name, or replaces it with a different file.
    pub(in crate::kernel) fn image_node(&self, name: &[u8]) -> Result<Option<Rc<TempNode>>, i32> {
        let Some(memory) = self.shared_memory.as_ref() else {
            return Ok(None);
        };
        if reserved(name) {
            return Ok(None);
        }
        let id = *self.paths.get(key(name)).ok_or(2)?;
        let original = &self.nodes[id];
        let meta = original.metadata(id);
        let mut fs = self.temporary.borrow_mut();
        if fs.covered(name) {
            return fs.image_child(name, true).cloned().map(Some).ok_or(2);
        }
        let node = match &original.payload {
            Payload::Directory => return fs.image_directory(overlay_path(name), meta).map(Some),
            Payload::ImageFile { offset, size } => {
                let source = ImageFile {
                    source: self.image.as_ref().ok_or(5)?.clone(),
                    offset: *offset,
                    len: usize::try_from(*size).map_err(|_| 27)?,
                };
                fs.image_file(meta, source, memory.clone())?
            }
            Payload::Symlink(target) => fs.image_symlink(meta, target)?,
            _ => return Ok(None),
        };
        // Import hard links together. Their directory entries have independent
        // lifetimes but share the same inode, locks, permissions and pages.
        if meta.links == 1 {
            let dir = parent(name);
            let directory = fs.image_directory(dir, self.image_metadata(dir)?)?;
            fs.attach_image(name, &directory, &node);
        } else {
            let mut aliases = Vec::new();
            for (alias, &candidate) in &self.paths {
                if candidate == id && !reserved(alias) {
                    let dir = parent(alias);
                    let directory = fs.image_directory(dir, self.image_metadata(dir)?)?;
                    aliases.push((alias, directory));
                }
            }
            fs.check_image_names(aliases.len().saturating_sub(1))?;
            for (alias, directory) in aliases {
                fs.attach_image(alias, &directory, &node);
            }
            return Ok(fs.image_child(name, false).cloned());
        }
        Ok(Some(node))
    }

    pub(super) fn mutable_path<'a>(
        &self,
        path: GuestPath<'a>,
        trailing_slash: bool,
    ) -> Result<GuestPath<'a>, i32> {
        let GuestPath::Image(image) = path else {
            return Ok(path);
        };
        let Some(node) = self.image_node(&image.path)? else {
            return Ok(GuestPath::Image(image));
        };
        // An unchanged image directory has no attached parent yet. In
        // particular, rename(dir, dir) needs its parent for access checks
        // without moving or importing the directory's contents.
        let image_parent = if node.is_directory() && image.path != b"." {
            Some(self.image_metadata(parent(&image.path))?)
        } else {
            None
        };
        Ok(GuestPath::Temporary(TempPath {
            path: overlay_path(&image.path).to_vec(),
            binding: image.binding,
            node: Some(node),
            trailing_slash,
            image_parent,
            host: None,
            mount: b"",
        }))
    }

    // Directory lookups normally merge the two layers by pathname. Before a
    // directory changes names, give its descendants stable directory entries
    // under the same inode. File contents remain backed by the original image.
    pub(in crate::kernel) fn prepare_directory_change(
        &self,
        path: &TempPath,
        identity: FileIdentity<'_>,
        moving: bool,
    ) -> Result<(), i32> {
        if path.path.is_empty()
            || !path.node.as_ref().is_some_and(|node| node.is_directory())
            || self.lower_directory(path).is_none()
        {
            return Ok(());
        }
        // Reject a forbidden operation before walking a potentially large tree.
        self.temporary
            .borrow_mut()
            .writable_parent(path, identity, true)?;
        let mut prefix = path.path.clone();
        prefix.push(b'/');
        let mut directories = vec![path.path.as_slice()];
        for (name, &id) in self.paths.range(prefix.clone()..) {
            if !name.starts_with(&prefix) {
                break;
            }
            if self.temporary.borrow().covered(name) {
                continue;
            }
            if !moving {
                return Err(39); // ENOTEMPTY
            }
            self.image_node(name)?.ok_or(30)?; // EROFS
            if matches!(self.nodes[id].payload, Payload::Directory) {
                directories.push(name);
            }
        }
        let mut fs = self.temporary.borrow_mut();
        for name in directories.into_iter().rev() {
            fs.attach_image_directory(name)?;
        }
        Ok(())
    }

    pub(super) fn lower_directory(&self, path: &TempPath) -> Option<ImagePath<'_>> {
        let fs = self.temporary.borrow();
        let directory = fs.image_dir(&path.path)?;
        if !Rc::ptr_eq(path.node.as_ref()?, directory) {
            return None;
        }
        let name = key(&path.path);
        let id = *self.paths.get(name)?;
        Some(ImagePath {
            node: &self.nodes[id],
            path: name.to_vec(),
            id,
            changed_directory: Some(directory.clone()),
            slave: None,
            binding: path.binding.clone(),
        })
    }
}

#[test]
fn existing_hard_links_are_imported_once() -> anyhow::Result<()> {
    let mut root = Rootfs {
        image: Some(Rc::new(RefCell::new(tempfile::tempfile()?))),
        shared_memory: Some(SharedMemory::in_memory()),
        ..Rootfs::default()
    };
    root.insert(b".", DIRECTORY | 0o755, Payload::Directory);
    root.insert(b"dir", DIRECTORY | 0o755, Payload::Directory);
    let id = root.insert(
        b"dir/a",
        REGULAR | 0o644,
        Payload::ImageFile { offset: 0, size: 0 },
    );
    root.paths.insert(b"b".to_vec(), id);
    root.count_links();
    let open = |path: &[u8]| -> anyhow::Result<Rc<TempNode>> {
        let path = root
            .resolve_for_open(path, true, FileIdentity::ROOT, false)
            .map_err(std::io::Error::from_raw_os_error)?;
        let GuestPath::Temporary(path) = path else {
            anyhow::bail!("missing private inode")
        };
        path.node.context("missing directory entry")
    };
    let a = open(b"/dir/a")?;
    let b = open(b"/b")?;
    assert_eq!(a.metadata().links, 2);
    assert_eq!(a.lock_key(), b.lock_key());
    a.write_at(FileIdentity::ROOT, 0, b"yes")
        .map_err(std::io::Error::from_raw_os_error)?;
    let mut data = [0; 3];
    b.read_at(0, &mut data)
        .map_err(std::io::Error::from_raw_os_error)?;
    assert_eq!(&data, b"yes");
    Ok(())
}
