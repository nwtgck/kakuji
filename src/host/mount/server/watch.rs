//! Only the launcher can register watches. Resolve a guest-relative name
//! under its pinned source, then ask inotify to watch that open object.
use super::*;
use rustix::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use std::collections::{BTreeSet, VecDeque};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, OwnedFd};
use std::rc::Weak;

const LIMIT: usize = 16 * 1024;
// Deep trees also pin ancestors. Bound their cost independently so that
// raising the direct watch count does not multiply worst-case storage.
const MAX_PATH_STORAGE: usize = 32 << 20;
const RECORD: usize = 280;
const BATCH: usize = 28;

// A directory can be watched directly and also guard multiple paths. Drop
// its kernel watch only when the last user releases it, including on errors.
struct Descriptor {
    queue: Rc<OwnedFd>,
    wd: i32,
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        let _ = inotify::remove_watch(&self.queue, self.wd);
    }
}

struct Mark {
    _direct: Rc<Descriptor>,
    ancestors: Vec<Rc<Descriptor>>,
    node: u64,
    token: u64,
    index: u8,
    path: Vec<u8>,
    device: u64,
    inode: u64,
}

fn pin(
    source: &Source,
    path: &[u8],
    visit: impl FnMut(&File) -> io::Result<()>,
) -> io::Result<File> {
    if path.is_empty() {
        return source.root.try_clone();
    }
    let (parent, name) = source.walk_parent(path, visit)?;
    Ok(File::from(fs::openat(
        parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?))
}

impl Mark {
    fn storage(&self) -> usize {
        // A rename within the same directory may replace the final name
        // without a fresh registration. Budget the maximum name up front.
        let parent = self
            .path
            .iter()
            .rposition(|&b| b == b'/')
            .map_or(0, |n| n + 1);
        parent + 255 + self.ancestors.capacity() * size_of::<Rc<Descriptor>>()
    }

    fn reachable(&self, sources: &Sources) -> bool {
        if self.path.is_empty() {
            return true; // The source descriptor pins the root itself.
        }
        let Ok(file) = pin(&sources.0[self.index as usize], &self.path, |_| Ok(())) else {
            return false;
        };
        fs::fstat(file).is_ok_and(|st| st.st_dev == self.device && st.st_ino == self.inode)
    }

    fn record(&self, flags: ReadFlags, cookie: u32, name: &[u8]) -> [u8; RECORD] {
        let mut record = [0; RECORD];
        record[..8].copy_from_slice(&self.node.to_le_bytes());
        record[8..16].copy_from_slice(&self.token.to_le_bytes());
        record[16..20].copy_from_slice(&flags.bits().to_le_bytes());
        record[20..24].copy_from_slice(&cookie.to_le_bytes());
        record[24..24 + name.len()].copy_from_slice(name);
        record
    }
}

// A single inotify watch descriptor may back several independent shares.
#[derive(Default)]
pub(super) struct Watches {
    queue: Weak<OwnedFd>,
    signal: Option<File>,
    notified: bool,
    descriptors: BTreeMap<i32, Weak<Descriptor>>,
    marks: BTreeMap<i32, Vec<Mark>>,
    // Most development servers close the whole tree at once. Find each
    // descriptor by guest node instead of searching the remaining tree.
    by_node: BTreeMap<u64, i32>,
    path_storage: usize,
    pending: VecDeque<[u8; RECORD]>,
}

struct Mutation<'a> {
    index: u8,
    path: &'a [u8],
    dest: &'a [u8],
    mask: u32,
}

impl Mutation<'_> {
    fn matches(&self, mark: &Mark, name: &[u8], flags: ReadFlags) -> bool {
        if self.index != mark.index || self.mask & flags.bits() == 0 {
            return false;
        }
        let matches_path = |path: &[u8]| {
            if name.is_empty() {
                mark.path == path
            } else if mark.path.is_empty() {
                name == path
            } else {
                path.strip_prefix(mark.path.as_slice())
                    .and_then(|p| p.strip_prefix(b"/"))
                    == Some(name)
            }
        };
        matches_path(self.path) || !self.dest.is_empty() && matches_path(self.dest)
    }
}

impl Watches {
    // The launcher alone reads inotify. A nonblocking eventfd carries one
    // readiness indication, never names or raw watches, to the worker.
    // Keep servicing mount requests until the guest consumes the batch.
    pub(super) fn wait(&mut self, socket: &UnixStream) -> io::Result<()> {
        let Some(signal) = &mut self.signal else {
            return Ok(());
        };
        if self.notified {
            return Ok(());
        }
        if self.pending.is_empty() {
            let Some(queue) = self.queue.upgrade() else {
                return Ok(());
            };
            let mut fds = [
                PollFd::new(socket, PollFlags::IN),
                PollFd::new(&queue, PollFlags::IN),
            ];
            loop {
                match poll(&mut fds, None) {
                    Err(Errno::INTR) => continue,
                    Err(error) => return Err(error.into()),
                    Ok(_) => break,
                }
            }
            if fds[1].revents().is_empty() {
                return Ok(());
            }
        }
        match signal.write_all(&1u64.to_ne_bytes()) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        self.notified = true;
        Ok(())
    }

    pub(super) fn dispatch(
        &mut self,
        sources: &Sources,
        index: u8,
        op: u8,
        param: u64,
        path: &[u8],
        extra: &[u8],
    ) -> io::Result<(Vec<u8>, Option<File>)> {
        match op {
            WATCH_RESET => *self = Self::default(),
            WATCH_READ => {
                self.notified = false;
                self.harvest(sources, None);
                let count = self.pending.len().min(BATCH);
                let mut bytes = Vec::with_capacity(RECORD * count);
                for record in self.pending.drain(..count) {
                    bytes.extend_from_slice(&record);
                }
                return Ok((bytes, None));
            }
            WATCH_BARRIER => {
                if !sources.0[index as usize].host_policy.allows_write() {
                    return Err(Errno::ROFS.into());
                }
                if !extra.is_empty() {
                    validate(path)?;
                    validate(extra)?;
                }
                let mutation = Mutation {
                    index,
                    path,
                    dest: extra,
                    mask: param as u32,
                };
                self.harvest(sources, Some(&mutation));
            }
            WATCH_ADD | WATCH_DEL => {
                let node = u64::from_le_bytes(extra.try_into().map_err(|_| Errno::INVAL)?);
                if op == WATCH_ADD {
                    self.harvest(sources, None);
                    let transfer = if self.signal.is_none() {
                        let fd =
                            File::from(eventfd(0, EventfdFlags::NONBLOCK | EventfdFlags::CLOEXEC)?);
                        Some((fd.try_clone()?, fd))
                    } else {
                        None
                    };
                    self.add(&sources.0[index as usize], index, node, param, path)?;
                    if let Some((worker, local)) = transfer {
                        self.signal = Some(local);
                        return Ok((vec![1], Some(worker)));
                    }
                } else {
                    self.remove(index, node, param);
                    if self.by_node.is_empty() && self.pending.is_empty() {
                        *self = Self::default();
                    }
                }
            }
            _ => return Err(Errno::INVAL.into()),
        }
        Ok((Vec::new(), None))
    }

    fn register(&mut self, file: &File, flags: WatchFlags) -> io::Result<Rc<Descriptor>> {
        let queue = match self.queue.upgrade() {
            Some(fd) => fd,
            None => {
                let fd = Rc::new(inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?);
                self.queue = Rc::downgrade(&fd);
                self.descriptors.clear();
                fd
            }
        };
        let wd = inotify::add_watch(
            &queue,
            format!("/proc/self/fd/{}", file.as_raw_fd()),
            WatchFlags::MOVE_SELF | WatchFlags::DELETE_SELF | flags,
        )?;
        if let Some(existing) = self.descriptors.get(&wd).and_then(Weak::upgrade) {
            return Ok(existing);
        }
        let descriptor = Rc::new(Descriptor { queue, wd });
        // Count distinct host inodes, including all ancestors, separately
        // from the limit on explicit guest registrations.
        if self.descriptors.len() >= LIMIT * 2 {
            self.descriptors.retain(|_, d| d.strong_count() > 0);
            if self.descriptors.len() >= LIMIT * 2 {
                return Err(Errno::NOSPC.into());
            }
        }
        self.descriptors.insert(wd, Rc::downgrade(&descriptor));
        Ok(descriptor)
    }

    fn add(
        &mut self,
        source: &Source,
        index: u8,
        node: u64,
        token: u64,
        path: &[u8],
    ) -> io::Result<()> {
        if self.by_node.len() >= LIMIT {
            return Err(Errno::NOSPC.into());
        }
        let mut ancestors = Vec::new();
        let file = pin(source, path, |parent| {
            // Do not narrow a direct watch already using this descriptor.
            ancestors.push(self.register(parent, WatchFlags::MASK_ADD)?);
            Ok(())
        })?;
        let st = fs::fstat(&file)?;
        if !matches!(st.st_mode & 0o170000, 0o100000 | 0o040000)
            || node != (1 << 62) | (u64::from(index) << 56) | (st.st_ino & INODE_MASK)
        {
            return Err(Errno::STALE.into());
        }
        let direct = self.register(
            &file,
            WatchFlags::MODIFY
                | WatchFlags::ATTRIB
                | WatchFlags::CLOSE_WRITE
                | WatchFlags::CREATE
                | WatchFlags::DELETE
                | WatchFlags::MOVE
                | WatchFlags::EXCL_UNLINK,
        )?;
        if self.by_node.contains_key(&node) {
            return Err(Errno::EXIST.into());
        }
        let wd = direct.wd;
        let mark = Mark {
            _direct: direct,
            ancestors,
            node,
            token,
            index,
            path: path.to_vec(),
            inode: st.st_ino,
            device: st.st_dev,
        };
        let storage = mark.storage();
        if self.path_storage + storage > MAX_PATH_STORAGE {
            return Err(Errno::NOSPC.into());
        }
        self.path_storage += storage;
        self.by_node.insert(node, wd);
        self.marks.entry(wd).or_default().push(mark);
        Ok(())
    }

    fn remove(&mut self, index: u8, node: u64, token: u64) {
        self.pending.retain(|record| {
            record[..8] != node.to_le_bytes() || record[8..16] != token.to_le_bytes()
        });
        let Some(&wd) = self.by_node.get(&node) else {
            return;
        };
        let Some(marks) = self.marks.get_mut(&wd) else {
            return;
        };
        let Some(i) = marks
            .iter()
            .position(|m| m.index == index && m.node == node && m.token == token)
        else {
            return;
        };
        self.path_storage -= marks.swap_remove(i).storage();
        self.by_node.remove(&node);
        if marks.is_empty() {
            self.marks.remove(&wd);
        }
    }

    // Losing an event (in particular a rename) invalidates path ownership.
    // End all affected registrations rather than delivering stale names.
    fn invalidate(&mut self) {
        self.descriptors.clear();
        self.by_node.clear();
        self.path_storage = 0;
        // A retired descriptor can still have its final record in flight.
        self.pending.retain(|record| {
            record[16..20] == ReadFlags::IGNORED.bits().to_le_bytes()
                || record[16..20] == ReadFlags::DELETE_SELF.bits().to_le_bytes()
        });
        self.pending.truncate(LIMIT);
        for mark in std::mem::take(&mut self.marks).into_values().flatten() {
            self.pending
                .push_back(mark.record(ReadFlags::IGNORED, 0, &[]));
        }
    }

    fn harvest(&mut self, sources: &Sources, mutation: Option<&Mutation<'_>>) {
        let Some(fd) = self.queue.upgrade() else {
            return;
        };
        if let Some(change) = mutation
            && !change.dest.is_empty()
            && change.path.rsplitn(2, |&c| c == b'/').nth(1)
                == change.dest.rsplitn(2, |&c| c == b'/').nth(1)
        {
            for mark in self
                .marks
                .values_mut()
                .flatten()
                .filter(|m| m.index == change.index)
            {
                if mark.path == change.path {
                    mark.path = change.dest.to_vec();
                }
            }
        }
        let Some(events) = drain(&fd) else {
            self.invalidate();
            return;
        };
        // An ancestor can leave the share and return in one batch without
        // changing the final path or the watched inode. Invalidate every
        // dependent path before forwarding any names from that batch.
        let moved: BTreeSet<_> = events
            .iter()
            .filter(|e| {
                // IN_IGNORED for a descriptor we just released cannot
                // affect any existing ancestry chain.
                self.descriptors
                    .get(&e.wd)
                    .is_some_and(|d| d.strong_count() > 0)
                    && e.flags.intersects(
                        ReadFlags::MOVE_SELF
                            | ReadFlags::DELETE_SELF
                            | ReadFlags::UNMOUNT
                            | ReadFlags::IGNORED,
                    )
            })
            .map(|e| e.wd)
            .collect();
        if !moved.is_empty() {
            if self.pending.len() + self.by_node.len() > LIMIT * 2 {
                self.invalidate();
                return;
            }
            self.marks.retain(|_, marks| {
                marks.retain(|mark| {
                    if mark.ancestors.iter().any(|guard| moved.contains(&guard.wd)) {
                        self.pending
                            .push_back(mark.record(ReadFlags::IGNORED, 0, &[]));
                        self.by_node.remove(&mark.node);
                        self.path_storage -= mark.storage();
                        return false;
                    }
                    true
                });
                !marks.is_empty()
            });
        }
        // When rename replaces a watched inode, its old name already points
        // elsewhere by the time ATTRIB and DELETE_SELF reach us. Preserve
        // the old inode's final attribute event only in a confirmed deletion.
        let deleted: BTreeSet<_> = events
            .iter()
            .filter(|e| e.flags.contains(ReadFlags::DELETE_SELF))
            .map(|e| e.wd)
            .collect();
        for Event {
            wd,
            flags,
            cookie,
            name,
        } in events
        {
            let Some(marks) = self.marks.get_mut(&wd) else {
                continue;
            };
            if self.pending.len() + marks.len() * 2 > LIMIT * 2 {
                self.invalidate();
                return;
            }
            marks.retain(|mark| {
                let local = mutation.is_some_and(|m| m.matches(mark, &name, flags));
                let final_attr =
                    name.is_empty() && flags.contains(ReadFlags::ATTRIB) && deleted.contains(&wd);
                // A moved directory can leave the share and come back in one
                // batch. Do not expose names from the interval in between.
                let moved = !local && !mark.path.is_empty() && flags.contains(ReadFlags::MOVE_SELF);
                let invalid = moved
                    || flags.intersects(
                        ReadFlags::IGNORED | ReadFlags::UNMOUNT | ReadFlags::DELETE_SELF,
                    )
                    || (!final_attr && !mark.reachable(sources));
                if !local
                    && (!invalid || flags.intersects(ReadFlags::DELETE_SELF | ReadFlags::MOVE_SELF))
                {
                    let mask = if name.is_empty() {
                        flags - ReadFlags::ISDIR
                    } else {
                        flags
                    };
                    self.pending.push_back(mark.record(mask, cookie, &name));
                }
                if invalid && !flags.contains(ReadFlags::DELETE_SELF) {
                    self.pending
                        .push_back(mark.record(ReadFlags::IGNORED, 0, &[]));
                }
                if invalid {
                    self.by_node.remove(&mark.node);
                    self.path_storage -= mark.storage();
                }
                !invalid
            });
            if marks.is_empty() {
                self.marks.remove(&wd);
            }
        }
    }
}

struct Event {
    wd: i32,
    flags: ReadFlags,
    cookie: u32,
    name: Vec<u8>,
}

fn drain(fd: &OwnedFd) -> Option<Vec<Event>> {
    let mut events = Vec::new();
    let mut buffer = [MaybeUninit::uninit(); 8192];
    let mut reader = inotify::Reader::new(fd, &mut buffer);
    // Bound each RPC even if a busy host never lets the queue drain.
    for _ in 0..LIMIT {
        let event = match reader.next() {
            Ok(event) => event,
            Err(Errno::AGAIN) => return Some(events),
            Err(_) => break,
        };
        let wd = event.wd();
        let flags = event.events();
        let name = event.file_name().map_or(&[][..], |name| name.to_bytes());
        if flags.contains(ReadFlags::QUEUE_OVERFLOW) || name.len() > 255 {
            break;
        }
        events.push(Event {
            wd,
            flags,
            cookie: event.cookie(),
            name: name.to_vec(),
        });
    }
    None
}

#[cfg(test)]
mod test;
