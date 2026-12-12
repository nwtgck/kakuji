//! Directory bind mounts owned by a single guest. The namespace keeps the
//! underlying inode tree intact. Path walks track the mount separately so
//! that "..", relative symlinks, cwd and dirfds use the caller's view.
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::rc::Rc;

use super::credentials::FileIdentity;
use super::initramfs::{Filesystem, GuestPath, Rootfs};

const EBUSY: i32 = 16;
const ENOTDIR: i32 = 20;
const EINVAL: i32 = 22;
const ENOSPC: i32 = 28;
const EOPNOTSUPP: i32 = 95;
const MAX_BINDS: usize = 1024;

pub(super) struct Mount {
    pub(super) id: u64,
    pub(super) source: Vec<u8>,
    pub(super) target: Rc<[u8]>,
    pub(super) filesystem: Filesystem,
    pub(super) parent: Filesystem,
}

#[derive(Default)]
pub(super) struct BindTable {
    mounts: BTreeMap<Rc<[u8]>, Rc<Mount>>,
    next_id: u64,
}

// A live path, cwd or open description pins its mount across fork and exec.
#[derive(Clone, Default)]
pub(super) struct Binding(Option<Rc<Mount>>);

fn within(path: &[u8], root: &[u8]) -> bool {
    path.strip_prefix(root)
        .is_some_and(|tail| tail.is_empty() || tail.starts_with(b"/"))
}

fn overlaps(a: &[u8], b: &[u8]) -> bool {
    within(a, b) || within(b, a)
}

impl Binding {
    pub(super) fn mount_id(&self) -> Option<u64> {
        self.0.as_ref().map(|mount| mount.id)
    }

    pub(super) fn same_mount(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => Rc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }

    pub(super) fn visible<'a>(&self, path: Cow<'a, [u8]>) -> Cow<'a, [u8]> {
        let Some(mount) = &self.0 else {
            return path;
        };
        let absolute = path.starts_with(b"/");
        let relative = &path[usize::from(absolute)..];
        if !within(relative, &mount.source) {
            return path;
        }
        let mut result = Vec::with_capacity(path.len() + mount.target.len() - mount.source.len());
        if absolute {
            result.push(b'/');
        }
        result.extend_from_slice(&mount.target);
        result.extend_from_slice(&relative[mount.source.len()..]);
        Cow::Owned(result)
    }

    pub(super) fn ascend(&mut self, path: &mut Vec<u8>) {
        if let Some(mount) = &self.0
            && mount.source == *path
        {
            path.clear();
            path.extend_from_slice(&mount.target);
            self.0 = None;
        }
        path.truncate(path.iter().rposition(|&b| b == b'/').unwrap_or(0));
    }
}

impl GuestPath<'_> {
    pub(super) fn binding(&self) -> &Binding {
        match self {
            Self::Image(image) => &image.binding,
            Self::Temporary(path) => &path.binding,
        }
    }

    pub(super) fn physical(&self) -> &[u8] {
        match self {
            Self::Image(image) => &image.path,
            Self::Temporary(path) => &path.path,
        }
    }

    fn directory_fs(&self) -> Result<Filesystem, i32> {
        let meta = match self {
            Self::Image(image) => image.metadata(),
            Self::Temporary(path) => path.node.as_ref().ok_or(2)?.metadata(),
        };
        if meta.mode & 0o170000 != 0o040000 {
            return Err(ENOTDIR);
        }
        match meta.filesystem {
            Filesystem::Image | Filesystem::Temporary | Filesystem::Shared => Ok(meta.filesystem),
            _ => Err(EOPNOTSUPP),
        }
    }
}

impl Rootfs {
    fn bind_directory(
        &self,
        path: &[u8],
        identity: FileIdentity<'_>,
    ) -> Result<(Vec<u8>, Filesystem), i32> {
        let resolved = self.resolve(path, true, identity)?;
        if resolved.binding().0.is_some() {
            return Err(EBUSY);
        }
        let name = resolved.physical();
        // Pseudo-files and launcher-provided mounts have their own lookup
        // rules. Keep both visible outside this restricted namespace.
        if name == b"."
            || within(name, b"proc")
            || within(name, b"sys")
            || (within(name, b"dev") && !within(name, b"dev/shm"))
            || self.mounts.iter().any(|host| overlaps(name, &host.target))
        {
            return Err(EOPNOTSUPP);
        }
        if name.len() >= 4096 {
            return Err(36);
        }
        Ok((name.to_vec(), resolved.directory_fs()?))
    }

    pub(super) fn bind_mount(
        &self,
        source: &[u8],
        target: &[u8],
        identity: FileIdentity<'_>,
    ) -> Result<(), i32> {
        let (source, filesystem) = self.bind_directory(source, identity)?;
        let (target, parent) = self.bind_directory(target, identity)?;
        if overlaps(&source, &target) {
            return Err(EINVAL);
        }
        let mut table = self.binds.borrow_mut();
        // Only flat mounts are supported. In particular a second mount
        // cannot cover a source, or introduce a cycle via an alias.
        if matches!(&target[..], b"tmp" | b"dev/shm")
            || table.mounts.values().any(|mount| {
                overlaps(&source, &mount.target)
                    || overlaps(&target, &mount.target)
                    || overlaps(&target, &mount.source)
            })
        {
            return Err(EBUSY);
        }
        if table.mounts.len() >= MAX_BINDS {
            return Err(ENOSPC);
        }
        table.next_id = table.next_id.checked_add(1).ok_or(ENOSPC)?;
        let id = table.next_id.checked_add(1024).ok_or(ENOSPC)?;
        let target: Rc<[u8]> = target.into();
        table.mounts.insert(
            target.clone(),
            Rc::new(Mount {
                id,
                source,
                target,
                filesystem,
                parent,
            }),
        );
        Ok(())
    }

    pub(super) fn unmount(
        &self,
        target: &[u8],
        follow: bool,
        identity: FileIdentity<'_>,
    ) -> Result<(), i32> {
        let resolved = self.resolve(target, follow, identity)?;
        let mount = resolved.binding().0.as_ref().ok_or(EINVAL)?;
        if resolved.physical() != mount.source {
            return Err(EINVAL);
        }
        // Only the table and this lookup may still hold the mount.
        if Rc::strong_count(mount) != 2 {
            return Err(EBUSY);
        }
        self.binds.borrow_mut().mounts.remove(&mount.target);
        Ok(())
    }
}

impl BindTable {
    pub(super) fn enter(&self, path: &mut Vec<u8>) -> Option<Binding> {
        let mount = self.mounts.get(path.as_slice())?;
        path.clone_from(&mount.source);
        Some(Binding(Some(mount.clone())))
    }

    // Pin both names and their ancestors while mounts are keyed by path.
    pub(super) fn pinned(&self, path: &GuestPath<'_>) -> bool {
        self.mounts.values().any(|mount| {
            within(&mount.source, path.physical()) || within(&mount.target, path.physical())
        })
    }

    pub(super) fn entries(&self) -> impl Iterator<Item = &Mount> {
        self.mounts.values().map(Rc::as_ref)
    }
}
