//! A local Linux inode can outlive all its names. A private inotify mark
//! follows it across renames and hard links until the last reference goes
//! away. The launcher retains one queue, never a file descriptor per inode.
use super::{File, GuestOwner, Mode, ROOT_OWNER, fs};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::fs::{OFlags, ResolveFlags};
use rustix::io::Errno;
use std::collections::BTreeMap;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, OwnedFd};

// Bound both the launcher tables and the host's per-user inotify charge.
const LIMIT: usize = 16 * 1024;
type Inode = (u64, u64);

fn local(file: &File) -> bool {
    // External changes to a remote or userspace filesystem need not pass
    // through this host's VFS. A recycled inode there could inherit a uid.
    // Linux include/uapi/linux/magic.h: ext2/3/4, tmpfs, XFS and Btrfs.
    fs::fstatfs(file).is_ok_and(|st| {
        matches!(
            st.f_type as u64,
            0xef53 | 0x0102_1994 | 0x5846_5342 | 0x9123_683e
        )
    })
}

fn queue() -> rustix::io::Result<OwnedFd> {
    inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)
}

fn watch(fd: &OwnedFd, file: &File, flags: WatchFlags) -> rustix::io::Result<i32> {
    inotify::add_watch(fd, format!("/proc/self/fd/{}", file.as_raw_fd()), flags)
}

#[derive(Default)]
pub(super) struct Records {
    queue: Option<OwnedFd>,
    owners: BTreeMap<Inode, (u8, GuestOwner)>,
    watches: BTreeMap<i32, Inode>,
}

impl Records {
    pub(super) fn lookup(&mut self, index: u8, st: &fs::Stat) -> GuestOwner {
        let key = (st.st_dev, st.st_ino);
        if !self.owners.contains_key(&key) {
            return ROOT_OWNER;
        }
        // Read invalidations AFTER stat. If Linux has already reused the
        // number, deletion of the first inode must have retired the mark.
        self.drain();
        match self.owners.get(&key) {
            Some(&(share, owner)) if share == index => owner,
            _ => ROOT_OWNER,
        }
    }

    pub(super) fn insert(&mut self, index: u8, file: &File, owner: GuestOwner) -> bool {
        if !local(file) {
            return false;
        }
        let Ok(st) = fs::fstat(file) else {
            return false;
        };
        let key = (st.st_dev, st.st_ino);
        self.drain();
        if self.owners.len() >= LIMIT || self.owners.contains_key(&key) {
            return false;
        }
        if self.queue.is_none() {
            self.queue = queue().ok();
        }
        let Some(fd) = &self.queue else {
            return false;
        };
        // IGNORED is unconditional and delivered before the watch is
        // released. Linux also requires one selectable event. MOVE_SELF
        // excludes child traffic and avoids a second event per deletion.
        let Ok(wd) = watch(fd, file, WatchFlags::MOVE_SELF | WatchFlags::MASK_CREATE) else {
            return false;
        };
        // Watch descriptors may wrap. Never overwrite a live association
        // if a delayed invalidation reused the number.
        if self.watches.contains_key(&wd) {
            let _ = inotify::remove_watch(fd, wd);
            self.forget(wd);
            return false;
        }
        self.watches.insert(wd, key);
        self.owners.insert(key, (index, owner));
        true
    }

    fn forget(&mut self, wd: i32) {
        if let Some(key) = self.watches.remove(&wd) {
            self.owners.remove(&key);
        }
    }

    fn drain(&mut self) {
        let Some(fd) = self.queue.take() else {
            return;
        };
        let mut buf = [MaybeUninit::uninit(); 4096];
        let mut events = inotify::Reader::new(&fd, &mut buf);
        // A host repeatedly renaming files cannot stall the launcher.
        for _ in 0..=LIMIT {
            match events.next() {
                Ok(event) if event.events() == ReadFlags::MOVE_SELF => {}
                Ok(event)
                    if event
                        .events()
                        .intersects(ReadFlags::IGNORED | ReadFlags::UNMOUNT) =>
                {
                    self.forget(event.wd());
                }
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => {
                    self.queue = Some(fd);
                    return;
                }
                Ok(_) | Err(_) => break,
            }
        }
        // On queue overflow or read failure, no way remains to prove
        // which inode numbers have been recycled.
        *self = Self::default();
    }
}

// mkdirat does not return an fd. Watch the pinned parent only for the
// duration of creation and require a single, unambiguous creation of name.
// A different queue keeps a busy parent from losing unrelated file marks.
pub(super) struct Creation(OwnedFd);

impl Creation {
    pub(super) fn begin(parent: &File) -> Option<Self> {
        if !local(parent) {
            return None;
        }
        let fd = queue().ok()?;
        watch(
            &fd,
            parent,
            WatchFlags::CREATE | WatchFlags::MOVE | WatchFlags::DELETE | WatchFlags::DELETE_SELF,
        )
        .ok()?;
        Some(Self(fd))
    }

    pub(super) fn finish(self, parent: &File, name: &[u8]) -> Option<File> {
        let file = fs::openat2(
            parent,
            name,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::NO_XDEV,
        )
        .ok()?;
        let mut buf = [MaybeUninit::uninit(); 4096];
        // A lockless lookup may have observed a concurrent rename before
        // its notification was queued. A single getdents on the pinned
        // parent waits for directory writers (Linux iterate_dir takes
        // i_rwsem). Do not use or forward any of the names. Guest directory
        // streams always have their own open file descriptions.
        fs::RawDir::new(parent, &mut buf).next().transpose().ok()?;
        let mut events = inotify::Reader::new(self.0, &mut buf);
        let mut created = false;
        for _ in 0..LIMIT {
            match events.next() {
                Err(Errno::AGAIN) => return created.then(|| file.into()),
                Err(_) => return None,
                Ok(event) => {
                    // Unmount, watch loss and queue overflow have no name.
                    if created
                        || event.file_name()?.to_bytes() != name
                        || event.events() != (ReadFlags::CREATE | ReadFlags::ISDIR)
                    {
                        return None;
                    }
                    created = true;
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod test;
