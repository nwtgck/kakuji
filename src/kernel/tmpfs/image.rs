//! Guest-private image inodes. The lower file is read only through the
//! existing image descriptor. A page becomes private at its first write.
use std::collections::BTreeSet;
use std::fs::File;

use super::*;
use crate::image::FileData;

pub(in crate::kernel) struct ImageFile {
    pub(in crate::kernel) source: Rc<RefCell<File>>,
    pub(in crate::kernel) offset: u64,
    pub(in crate::kernel) len: usize,
}

impl ImageFile {
    pub(super) fn read(&self, offset: usize, output: &mut [u8]) -> Result<(), i32> {
        let file = FileData::File {
            source: &self.source,
            offset: self.offset,
            len: self.len as u64,
        };
        let count = file.read_at(offset as u64, output).map_err(|_| EIO)?;
        output[count..].fill(0);
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct ImageChanges {
    // Once a name has entered the upper layer, unlinking or renaming it
    // must not expose the original entry again.
    covered: BTreeSet<Box<[u8]>>,
}

impl TmpFs {
    pub(in crate::kernel) fn covered(&self, path: &[u8]) -> bool {
        self.image_changes.covered.contains(path)
    }

    pub(in crate::kernel) fn check_image_names(&self, count: usize) -> Result<(), i32> {
        if count
            > self
                .node_limit()
                .saturating_sub(self.allocation.names.get())
        {
            return Err(ENOSPC);
        }
        Ok(())
    }

    fn image_node(&self, meta: FileMetadata, kind: NodeKind) -> Result<TempNode, i32> {
        self.check_image_names(1)?;
        let node = TempNode::new(
            Filesystem::Image,
            meta.inode,
            meta.mode,
            meta.owner,
            kind,
            self.allocation.clone(),
        );
        node.links.set(meta.links);
        node.modified.set(meta.modified);
        node.changed.set(meta.changed);
        node.accessed.set(meta.accessed);
        Ok(node)
    }

    pub(in crate::kernel) fn image_directory(
        &mut self,
        name: &[u8],
        metadata: FileMetadata,
    ) -> Result<Rc<TempNode>, i32> {
        if let Some(node) = self.image_dir(name) {
            return Ok(node.clone());
        }
        let directory = Rc::new(self.image_node(metadata, NodeKind::Directory)?);
        self.image_dirs.insert(name.into(), directory.clone());
        Ok(directory)
    }

    pub(in crate::kernel) fn image_file(
        &self,
        meta: FileMetadata,
        source: ImageFile,
        memory: Rc<SharedMemory>,
    ) -> Result<Rc<TempNode>, i32> {
        let node = self.image_node(meta, NodeKind::File)?;
        *node.bytes.as_ref().ok_or(EIO)?.borrow_mut() = FileContents::Shared(SharedFile {
            memory,
            len: source.len,
            lower: Some(Box::new(source)),
            pages: BTreeMap::new(),
        });
        Ok(Rc::new(node))
    }

    pub(in crate::kernel) fn image_symlink(
        &self,
        meta: FileMetadata,
        target: &[u8],
    ) -> Result<Rc<TempNode>, i32> {
        let mut node = self.image_node(meta, NodeKind::Symlink)?;
        node.check_growth(0, target.len())?;
        Rc::get_mut(&mut node.shared).ok_or(EIO)?.link = Some(target.to_vec());
        node.account_resize(0, target.len());
        Ok(Rc::new(node))
    }

    pub(in crate::kernel) fn attach_image_directory(&mut self, path: &[u8]) -> Result<(), i32> {
        let parent = self.image_dir(parent(path)).cloned().ok_or(ENOENT)?;
        let node = self.image_dirs.remove(path).ok_or(ENOENT)?;
        self.attach_image(path, &parent, &node);
        Ok(())
    }

    pub(in crate::kernel) fn attach_image(
        &mut self,
        name: &[u8],
        directory: &Rc<TempNode>,
        node: &Rc<TempNode>,
    ) {
        let entry = if node.location.borrow().is_none() {
            node.clone()
        } else {
            Rc::new(TempNode::entry(node.shared.clone()))
        };
        entry.set_location(directory, name);
        self.attach(directory, name, entry);
        self.image_changes.covered.insert(name.into());
    }
}

#[test]
fn only_written_image_pages_are_private() -> anyhow::Result<()> {
    use std::os::unix::fs::FileExt;
    let fs = TmpFs::default();
    let source = tempfile::tempfile()?;
    let len = (2 * MAX_BYTES) as u64;
    source.set_len(len)?;
    source.write_all_at(b"hi", len - 2)?;
    let original = source.try_clone()?;
    let file = fs
        .image_file(
            FileMetadata {
                size: len,
                inode: 7,
                links: 1,
                mode: REGULAR | 0o644,
                ..FileMetadata::default()
            },
            ImageFile {
                source: Rc::new(RefCell::new(source)),
                offset: 0,
                len: len as usize,
            },
            SharedMemory::in_memory(),
        )
        .map_err(std::io::Error::from_raw_os_error)?;
    let pages = || -> anyhow::Result<usize> {
        let data = file
            .bytes
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing file data"))?
            .borrow();
        let FileContents::Shared(data) = &*data else {
            anyhow::bail!("missing shared file")
        };
        Ok(data.pages.len())
    };
    let mut buf = [0; 2];
    file.read_at(len - 2, &mut buf)
        .map_err(std::io::Error::from_raw_os_error)?;
    assert_eq!(&buf, b"hi");
    assert_eq!(pages()?, 0);
    file.write_at(len - 1, b"o")
        .map_err(std::io::Error::from_raw_os_error)?;
    assert_eq!(pages()?, 1);
    file.read_at(len - 2, &mut buf)
        .map_err(std::io::Error::from_raw_os_error)?;
    assert_eq!(&buf, b"ho");
    original.read_exact_at(&mut buf, len - 2)?;
    assert_eq!(&buf, b"hi");
    file.truncate(0)
        .map_err(std::io::Error::from_raw_os_error)?;
    assert_eq!(pages()?, 0);
    assert_eq!(fs.allocation.bytes.get(), 0);
    Ok(())
}
