//! macOS change notifications for explicit shares. Only the launcher sees
//! host descriptors. Guest Linux still owns the inotify marks and masks.
use super::*;
use std::collections::{BTreeSet, VecDeque};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::rc::Weak;

#[cfg(target_os = "macos")]
mod queue;
#[cfg(all(test, target_os = "linux"))]
#[path = "macos_watch/simulated.rs"]
mod queue;
use queue::Queue;

mod tree;
use tree::{Mark, Registry};

#[cfg(test)]
mod test;

// Linux fsnotify masks and kakuji_change in kernel/overlay/fs/fuse/kakuji_watch.c.
const MODIFY: u32 = 2;
const ATTRIB: u32 = 4;
const MOVED_TO: u32 = 128;
const CREATE_NAME: u32 = 256;
const DELETE: u32 = 512;
const DELETE_SELF: u32 = 1024;
const MOVE_SELF: u32 = 2048;
const IGNORED: u32 = 32768;
const IS_DIR: u32 = 1 << 30;
const LOST: u32 = MOVE_SELF | DELETE_SELF | IGNORED;
const RECORD: usize = 280;
const BATCH: usize = 28;
const MAX_MARKS: usize = 4096;
// Includes names without their own vnode, hard links and ancestor references.
const MAX_ENTRIES: usize = 16384;
const MAX_PENDING: usize = 8192;

type Changes = BTreeMap<usize, u32>;
type Records = VecDeque<[u8; RECORD]>;

#[derive(Default)]
pub(super) struct Watches {
    active: Option<Box<Active>>,
    capacity: usize,
}

struct Active {
    registry: Registry,
    signal: UnixDatagram,
    notified: bool,
    changes: Changes,
    // Keep the worker's wakeup socket alive until Linux acknowledges the
    // last removal, even if we have already sent its final notification.
    subscriptions: BTreeMap<u64, (u8, u64)>,
    marks: BTreeMap<u64, Mark>,
    // Route only changed vnodes to the directories and files using them.
    watchers: BTreeMap<usize, BTreeMap<u64, bool>>,
    entries: usize,
    pending: Records,
}

struct Mutation<'a> {
    index: u8,
    path: &'a [u8],
    dest: &'a [u8],
    mask: u32,
}

impl Mutation<'_> {
    fn matches(&self, mark: &Mark, name: &[u8], flags: u32) -> bool {
        if self.index != mark.index || self.mask == 0 {
            return false;
        }
        let same = |path: &[u8]| {
            if name.is_empty() {
                mark.path == path
            } else if mark.path.is_empty() {
                name == path
            } else {
                path.strip_prefix(&mark.path[..])
                    .and_then(|p| p.strip_prefix(b"/"))
                    == Some(name)
            }
        };
        // A guest rename can look like a deletion and a creation if kqueue
        // coalesces changes. Linux has already delivered the guest operation.
        if !self.dest.is_empty() && flags & (DELETE | CREATE_NAME | MOVED_TO) != 0 {
            return same(self.path) || same(self.dest);
        }
        flags & self.mask != 0 && (same(self.path) || !self.dest.is_empty() && same(self.dest))
    }
}

impl Watches {
    pub(super) fn budget(&mut self, limit: usize, open: usize) {
        // Leave half the mount budget available for ordinary opens. Include
        // the launcher's queue and wakeup socket in the watch half.
        self.capacity = (limit / 2)
            .min(limit.saturating_sub(open))
            .saturating_sub(2);
    }

    pub(super) fn descriptors(&self) -> usize {
        self.active.as_ref().map_or(0, |a| a.registry.len() + 2)
    }

    pub(super) fn wait(&mut self, socket: &UnixStream) -> io::Result<()> {
        let Some(active) = &mut self.active else {
            return Ok(());
        };
        if active.notified || active.marks.is_empty() && active.pending.is_empty() {
            return Ok(());
        }
        if active.pending.is_empty() && active.changes.is_empty() {
            // One blocking wait for either a mount RPC or a vnode. Never
            // schedule periodic wakeups or poll files for changes.
            if active
                .registry
                .queue
                .read(Some(socket), &mut active.changes)
                .is_err()
            {
                active.invalidate();
            }
            if active.changes.is_empty() && active.pending.is_empty() {
                return Ok(());
            }
        }
        match active.signal.send(&1u64.to_ne_bytes()) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        active.notified = true;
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
        if op == WATCH_RESET {
            self.active = None;
            return Ok((Vec::new(), None));
        }
        if op == WATCH_ADD {
            let node = u64::from_le_bytes(extra.try_into().map_err(|_| Errno::INVAL)?);
            if self.capacity == 0 {
                return Err(Errno::NOSPC.into());
            }
            let source = &sources.0[index as usize];
            if let Some(active) = &mut self.active {
                active.registry.limit = self.capacity;
                active.harvest(sources, None);
                active.add(source, index, node, param, path)?;
            } else {
                let (sender, receiver) = UnixDatagram::pair()?;
                sender.set_nonblocking(true)?;
                receiver.set_nonblocking(true)?;
                let mut active = Active::new(sender, self.capacity)?;
                active.add(source, index, node, param, path)?;
                self.active = Some(Box::new(active));
                return Ok((vec![1], Some(File::from(OwnedFd::from(receiver)))));
            }
            return Ok((Vec::new(), None));
        }
        let Some(active) = &mut self.active else {
            return Ok((Vec::new(), None));
        };
        active.registry.limit = self.capacity;
        let mut reply = Vec::new();
        match op {
            WATCH_READ => {
                active.notified = false;
                active.harvest(sources, None);
                for record in active.pending.drain(..active.pending.len().min(BATCH)) {
                    reply.extend_from_slice(&record);
                }
            }
            WATCH_DEL => {
                let node = u64::from_le_bytes(extra.try_into().map_err(|_| Errno::INVAL)?);
                if active.subscriptions.get(&node) == Some(&(index, param)) {
                    active.subscriptions.remove(&node);
                    active.remove(node);
                    active.pending.retain(|r| {
                        r[..8] != node.to_le_bytes() || r[8..16] != param.to_le_bytes()
                    });
                }
            }
            WATCH_BARRIER => {
                if !sources.0[index as usize].host_policy.allows_write() {
                    return Err(Errno::ROFS.into());
                }
                if !extra.is_empty() {
                    validate(path)?;
                    validate(extra)?;
                }
                active.harvest(
                    sources,
                    Some(Mutation {
                        index,
                        path,
                        dest: extra,
                        mask: param as u32,
                    }),
                );
            }
            _ => return Err(Errno::INVAL.into()),
        }
        if active.subscriptions.is_empty() {
            self.active = None;
        }
        Ok((reply, None))
    }
}

impl Active {
    fn new(signal: UnixDatagram, capacity: usize) -> io::Result<Self> {
        Ok(Self {
            registry: Registry::new(capacity)?,
            signal,
            notified: false,
            changes: Changes::new(),
            subscriptions: BTreeMap::new(),
            marks: BTreeMap::new(),
            watchers: BTreeMap::new(),
            entries: 0,
            pending: Records::new(),
        })
    }

    fn add(
        &mut self,
        source: &Source,
        index: u8,
        node: u64,
        token: u64,
        path: &[u8],
    ) -> io::Result<()> {
        if self.subscriptions.len() >= MAX_MARKS
            || self.pending.len() + self.marks.len() >= MAX_PENDING
        {
            return Err(Errno::NOSPC.into());
        }
        if self.subscriptions.contains_key(&node) {
            return Err(Errno::EXIST.into());
        }
        let mark =
            self.registry
                .mark(source, index, node, token, path, MAX_ENTRIES - self.entries)?;
        self.subscriptions.insert(node, (index, token));
        self.insert(mark);
        Ok(())
    }

    fn insert(&mut self, mark: Mark) {
        self.entries += mark.cost();
        for (id, ancestor) in mark.tags() {
            self.watchers
                .entry(id)
                .or_default()
                .insert(mark.node, ancestor);
        }
        self.marks.insert(mark.node, mark);
    }

    fn remove(&mut self, node: u64) -> Option<Mark> {
        let mark = self.marks.remove(&node)?;
        self.entries -= mark.cost();
        for (id, _) in mark.tags() {
            if let Some(users) = self.watchers.get_mut(&id) {
                users.remove(&node);
                if users.is_empty() {
                    self.watchers.remove(&id);
                }
            }
        }
        Some(mark)
    }

    fn invalidate(&mut self) {
        // Never send an old name after losing the event that might have
        // revoked access to it. One final record per live mark is reserved.
        self.pending.retain(|r| {
            matches!(
                u32::from_le_bytes(r[16..20].try_into().expect("fixed mask")),
                IGNORED | DELETE_SELF
            )
        });
        for mark in self.marks.values() {
            self.pending.push_back(mark.record(IGNORED, b""));
        }
        self.changes.clear();
        self.marks.clear();
        self.watchers.clear();
        self.entries = 0;
    }

    fn harvest(&mut self, sources: &Sources, mutation: Option<Mutation<'_>>) {
        if self.registry.queue.read(None, &mut self.changes).is_err() {
            self.invalidate();
            return;
        }
        if self.changes.is_empty() {
            return;
        }
        let changes = std::mem::take(&mut self.changes);
        let mut touched = BTreeSet::new();
        for (tag, flags) in &changes {
            if let Some(users) = self.watchers.get(tag) {
                for (&node, &ancestor) in users {
                    if !ancestor || flags & LOST != 0 {
                        // First release old direct watches. A directory
                        // may need the same slot for a replacement vnode.
                        let keep = self.marks[&node].terminal(&changes) == 0;
                        touched.insert((keep, node));
                    }
                }
            }
        }
        let before = self.pending.len();
        for (_, node) in touched {
            let Some(mut mark) = self.remove(node) else {
                continue;
            };
            let start = self.pending.len();
            let source = &sources.0[mark.index as usize];
            let room = MAX_PENDING - self.marks.len() - 1;
            let terminal = mark.terminal(&changes);
            let local = mutation
                .as_ref()
                .filter(|m| m.matches(&mark, b"", terminal));
            // Linux already observed its own rename. Only keep following
            // that inode if the destination resolves inside the same share.
            if terminal == MOVE_SELF
                && let Some(m) = local
                && !m.dest.is_empty()
                && mark.path == m.path
                && let Ok(next) = self.registry.mark(
                    source,
                    mark.index,
                    node,
                    mark.token,
                    m.dest,
                    MAX_ENTRIES - self.entries,
                )
                && next.same_inode(&mark)
            {
                self.insert(next);
                continue;
            }
            let result = mark.refresh(
                &changes,
                &mut self.registry,
                source,
                MAX_ENTRIES - self.entries,
                |mark, flags, name| {
                    if !mutation
                        .as_ref()
                        .is_some_and(|m| m.matches(mark, name, flags))
                    {
                        if self.pending.len() >= room {
                            return Err(Errno::NOSPC.into());
                        }
                        self.pending.push_back(mark.record(flags, name));
                    }
                    Ok(())
                },
            );
            if result.is_err() {
                self.pending.truncate(start);
                if local.is_none() && terminal == MOVE_SELF && self.pending.len() < room {
                    self.pending.push_back(mark.record(MOVE_SELF, b""));
                }
                self.pending.push_back(mark.record(
                    if local.is_none() && terminal == DELETE_SELF {
                        DELETE_SELF
                    } else {
                        IGNORED
                    },
                    b"",
                ));
            } else {
                self.insert(mark);
            }
        }
        if self.pending.len() > before {
            self.check_moves();
        }
    }

    // The host may have moved a directory out of the share and back while
    // its entries were being enumerated. Recheck queued move notices before
    // publishing any names. Other changes remain queued for the next batch.
    fn check_moves(&mut self) {
        if self.registry.queue.read(None, &mut self.changes).is_err() {
            self.invalidate();
            return;
        }
        let mut lost = BTreeSet::new();
        for (tag, flags) in &self.changes {
            if flags & LOST != 0
                && let Some(users) = self.watchers.get(tag)
            {
                for node in users.keys() {
                    if self.marks[node].terminal(&self.changes) != 0 {
                        lost.insert(*node);
                    }
                }
            }
        }
        if !lost.is_empty() {
            self.pending.retain(|r| {
                !lost.contains(&u64::from_le_bytes(r[..8].try_into().expect("fixed node")))
            });
        }
    }
}
