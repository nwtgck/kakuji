use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::{Rc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use super::credentials::FileIdentity;
use super::tmpfs::TempNode;

const MAX_SEGMENTS: usize = 4096;
const IPC_CREATE: u32 = 0o1000;
const IPC_EXCLUSIVE: u32 = 0o2000;
const SHM_NORESERVE: u32 = 0o10000;
const SHM_DEST: u16 = 0o1000;
const MODE_MASK: u16 = 0o777;
pub(super) const SHMID_DS_SIZE: usize = 112;

#[derive(Default)]
pub(super) struct Segments {
    next_id: i32,
    segments: BTreeMap<i32, RegisteredSegment>,
}

enum RegisteredSegment {
    Allocated(Rc<Segment>),
    Removed(Weak<Segment>),
}

pub(super) struct Segment {
    key: i32,
    pub(super) size: u64,
    pub(super) node: Rc<TempNode>,
    creator: (u32, u32),
    owner: Cell<(u32, u32)>,
    mode: Cell<u16>,
    removed: Cell<bool>,
    creator_pid: u32,
    last_pid: Cell<u32>,
    changed: Cell<u64>,
    attached: Cell<u64>,
    detached: Cell<u64>,
    attachments: Cell<u64>,
}

pub(super) struct Attachment {
    pub(super) base: u64,
    pid: u32,
    segment: Rc<Segment>,
}

impl Segments {
    pub(super) fn listing(&self) -> Result<String, std::fmt::Error> {
        use std::fmt::Write as _;
        let mut out = String::from(
            "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n",
        );
        for (&id, entry) in &self.segments {
            let segment = match entry {
                RegisteredSegment::Allocated(segment) => segment.clone(),
                RegisteredSegment::Removed(segment) => {
                    let Some(segment) = segment.upgrade() else {
                        continue;
                    };
                    segment
                }
            };
            let (key, mode) = segment.key_and_mode();
            let (uid, gid) = segment.owner.get();
            let (cuid, cgid) = segment.creator;
            // Only materialized guest pages count. The guest has no swap.
            let rss = segment.node.metadata().allocated_blocks.unwrap_or_default() * 512;
            writeln!(
                out,
                "{key:10} {id:10}  {mode:4o} {:21} {:5} {:5}  {:5} {uid:5} {gid:5} {cuid:5} {cgid:5} {:10} {:10} {:10} {rss:21} {:21}",
                segment.size,
                segment.creator_pid,
                segment.last_pid.get(),
                segment.attachments.get(),
                segment.attached.get(),
                segment.detached.get(),
                segment.changed.get(),
                0
            )?;
        }
        Ok(out)
    }

    pub(super) fn get_or_create(
        &mut self,
        key: i32,
        size: u64,
        flags: u32,
        identity: FileIdentity<'_>,
        pid: u32,
        allocate: impl FnOnce() -> Result<Rc<TempNode>, i32>,
    ) -> Result<i32, i32> {
        if flags & !(IPC_CREATE | IPC_EXCLUSIVE | SHM_NORESERVE | u32::from(MODE_MASK)) != 0 {
            return Err(22); // EINVAL
        }
        let mode = flags as u16 & MODE_MASK;
        if key != 0 {
            if let Some((id, segment)) = self.segments.iter().find_map(|(&id, entry)| match entry {
                RegisteredSegment::Allocated(segment) if segment.key == key => Some((id, segment)),
                _ => None,
            }) {
                if flags & (IPC_CREATE | IPC_EXCLUSIVE) == IPC_CREATE | IPC_EXCLUSIVE {
                    return Err(17); // EEXIST
                }
                let requested = (mode | (mode >> 3) | (mode >> 6)) & 7;
                segment.check_access(identity, requested)?;
                return if size <= segment.size {
                    Ok(id)
                } else {
                    Err(22)
                };
            }
            if flags & IPC_CREATE == 0 {
                return Err(2); // ENOENT
            }
        }
        if size == 0 {
            return Err(22);
        }
        self.segments.retain(|_, entry| match entry {
            RegisteredSegment::Allocated(_) => true,
            RegisteredSegment::Removed(segment) => segment.strong_count() != 0,
        });
        if self.segments.len() >= MAX_SEGMENTS {
            return Err(28); // ENOSPC
        }
        let id = self.next_id.checked_add(1).ok_or(28)?;
        let node = allocate()?;
        self.next_id = id;
        let identity = (identity.uid, identity.gid);
        self.segments.insert(
            id,
            RegisteredSegment::Allocated(Rc::new(Segment {
                key,
                size,
                node,
                creator: identity,
                owner: Cell::new(identity),
                mode: Cell::new(mode),
                removed: Cell::new(false),
                creator_pid: pid,
                last_pid: Cell::new(0),
                changed: Cell::new(realtime_seconds()),
                attached: Cell::new(0),
                detached: Cell::new(0),
                attachments: Cell::new(0),
            })),
        );
        Ok(id)
    }

    pub(super) fn lookup(&self, id: i32) -> Result<Rc<Segment>, i32> {
        match self.segments.get(&id).ok_or(22)? {
            RegisteredSegment::Allocated(segment) => Ok(segment.clone()),
            RegisteredSegment::Removed(segment) => segment.upgrade().ok_or(22),
        }
    }

    pub(super) fn remove(&mut self, id: i32, segment: &Rc<Segment>) {
        segment.removed.set(true);
        if segment.attachments.get() == 0 {
            self.segments.remove(&id);
        } else {
            self.segments
                .insert(id, RegisteredSegment::Removed(Rc::downgrade(segment)));
        }
    }
}

impl Segment {
    fn key_and_mode(&self) -> (i32, u16) {
        if self.removed.get() {
            (0, self.mode.get() | SHM_DEST)
        } else {
            (self.key, self.mode.get())
        }
    }

    pub(super) fn check_access(
        &self,
        identity: FileIdentity<'_>,
        requested: u16,
    ) -> Result<(), i32> {
        if identity.uid == 0 || identity.permits(self.mode.get(), self.owner.get(), requested) {
            Ok(())
        } else {
            Err(13) // EACCES
        }
    }

    pub(super) fn check_owner(&self, uid: u32) -> Result<(), i32> {
        if uid == 0 || uid == self.owner.get().0 || uid == self.creator.0 {
            Ok(())
        } else {
            Err(1) // EPERM
        }
    }

    pub(super) fn set_permissions(&self, owner: (u32, u32), mode: u16) -> Result<(), i32> {
        if owner.0 == u32::MAX || owner.1 == u32::MAX {
            return Err(22);
        }
        self.owner.set(owner);
        self.mode.set(mode & MODE_MASK);
        self.changed.set(realtime_seconds());
        Ok(())
    }

    pub(super) fn metadata(&self) -> [u8; SHMID_DS_SIZE] {
        // AArch64 uses the asm-generic ipc64_perm and shmid64_ds layouts.
        let mut bytes = [0; SHMID_DS_SIZE];
        let (uid, gid) = self.owner.get();
        let (creator_uid, creator_gid) = self.creator;
        let (key, mode) = self.key_and_mode();
        for (offset, value) in [
            (0, key as u32),
            (4, uid),
            (8, gid),
            (12, creator_uid),
            (16, creator_gid),
            (20, u32::from(mode)),
            (80, self.creator_pid),
            (84, self.last_pid.get()),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [
            (48, self.size),
            (56, self.attached.get()),
            (64, self.detached.get()),
            (72, self.changed.get()),
            (88, self.attachments.get()),
        ] {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    pub(super) fn attach(self: &Rc<Self>, base: u64, pid: u32) -> Rc<Attachment> {
        self.attached.set(realtime_seconds());
        self.last_pid.set(pid);
        self.attachments.set(self.attachments.get() + 1);
        Rc::new(Attachment {
            base,
            pid,
            segment: self.clone(),
        })
    }
}

impl Attachment {
    pub(super) fn key(&self) -> i32 {
        self.segment.key
    }

    pub(super) fn relocated(&self, base: u64) -> Rc<Self> {
        self.segment.attach(base, self.pid)
    }

    pub(super) fn inherit(&self, pid: u32) -> Rc<Self> {
        self.segment.attach(self.base, pid)
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.segment.detached.set(realtime_seconds());
        self.segment.last_pid.set(self.pid);
        self.segment
            .attachments
            .set(self.segment.attachments.get() - 1);
    }
}

fn realtime_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
