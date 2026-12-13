//! Host names stay in the launcher. One open description owns one guest
//! reference to a regular file, shared by dup and fork.
use super::*;
use crate::host::mount::{Entry, Metadata, Opened};
use std::cell::OnceCell;

pub(super) struct Mounted {
    pub(super) entry: Entry,
    pub(super) opened: OnceCell<Opened>,
    pub(super) size: u64,
}

impl Mounted {
    pub(super) fn size(&self) -> Result<u64, i32> {
        // A pathname lookup already obtained the size. For a live descriptor,
        // never substitute that old value on failure, especially for O_APPEND.
        self.opened.get().map_or(Ok(self.size), Opened::size)
    }

    pub(super) fn truncate(&self, size: u64) -> Result<(), i32> {
        self.entry.check_write()?;
        if let Some(file) = self.opened.get() {
            return file.truncate(size);
        }
        self.entry.open(false, true, false, None)?.truncate(size)
    }
}

impl TempNode {
    pub(in crate::kernel) fn host_mount_id(&self) -> Option<u64> {
        self.mounted.as_ref().map(|m| m.entry.mount.mount_id())
    }

    pub(in crate::kernel) fn open_mounted(
        &self,
        read: bool,
        write: bool,
        truncate: bool,
    ) -> Result<(), i32> {
        if let Some(mount) = &self.mounted {
            let file = mount.entry.open(read, write, truncate, None)?;
            if truncate {
                self.file_shrunk(0);
            }
            mount.opened.set(file).map_err(|_| EIO)?;
        }
        Ok(())
    }

    pub(in crate::kernel) fn sync_file(&self) -> Result<(), i32> {
        if let Some(mount) = &self.mounted {
            mount.entry.sync(mount.opened.get())?;
        }
        Ok(())
    }

    pub(in crate::kernel) fn sync_times(&self, times: [Option<Timespec>; 2]) -> Result<(), i32> {
        if let Some(mount) = &self.mounted {
            mount.entry.times(mount.opened.get(), times)?;
        }
        Ok(())
    }

    pub(in crate::kernel) fn check_metadata_change(&self) -> Result<(), i32> {
        if let Some(mount) = &self.mounted {
            mount.entry.check_write()?;
            return Err(95); // Do not report a change to ephemeral metadata as committed.
        }
        Ok(())
    }
}

impl TmpFs {
    pub(in crate::kernel) fn mounted_node(
        &self,
        entry: Entry,
        info: Metadata,
        opened: Option<Opened>,
    ) -> Result<Rc<TempNode>, i32> {
        if self.allocation.names.get() >= self.node_limit() {
            return Err(ENOSPC);
        }
        let kind = match info.mode & TYPE_MASK {
            DIRECTORY => NodeKind::Directory,
            REGULAR => NodeKind::File,
            SYMLINK => NodeKind::Symlink,
            _ => return Err(EACCES),
        };
        let filesystem = if entry.mount.writable {
            Filesystem::Host
        } else {
            Filesystem::HostReadOnly
        };
        let mut node = TempNode::new(
            filesystem,
            entry.mount.inode(info.inode),
            info.mode,
            (0, 0),
            kind,
            self.allocation.clone(),
        );
        let inode = Rc::get_mut(&mut node.shared).ok_or(EIO)?;
        inode.bytes = None;
        inode.link = info.link;
        inode.modified.set(info.modified);
        inode.accessed.set(info.modified);
        inode.changed.set(info.modified);
        inode.mounted = Some(Box::new(Mounted {
            entry,
            opened: opened.map(OnceCell::from).unwrap_or_default(),
            size: info.size,
        }));
        Ok(Rc::new(node))
    }

    pub(in crate::kernel) fn create_mounted(
        &self,
        entry: &Entry,
        mode: u16,
        read: bool,
        write: bool,
    ) -> Result<Rc<TempNode>, i32> {
        if self.allocation.names.get() >= self.node_limit() {
            return Err(ENOSPC);
        }
        let file = entry.open(read, write, false, Some(mode))?;
        self.mounted_node(entry.clone(), file.metadata()?, Some(file))
    }
}
