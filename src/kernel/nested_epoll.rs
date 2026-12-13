//! Validate epoll graphs shared by processes in one guest.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::{Rc, Weak};

use super::{Epoll, StreamWatch, WatchTarget};

// fs/eventpoll.c allows four edges between epolls, or five epolls total.
// Counts are per underlying non-epoll file, including duplicated descriptors.
// Direct watches have no wakeup-path limit.
const PATH_LIMITS: [u16; 5] = [u16::MAX, 500, 100, 50, 10];
type Paths = [u16; PATH_LIMITS.len()];

#[derive(Default)]
struct Node {
    incoming: usize,
    paths: Paths,
}

// Register only participants in nested watches. A weak entry cannot keep a
// descriptor alive. Identity comes from Rc allocations, never guest fd numbers.
#[derive(Default)]
pub(in crate::kernel::run) struct EpollSet<'image> {
    members: RefCell<BTreeMap<*const Epoll<'image>, Weak<Epoll<'image>>>>,
}

impl WatchTarget<'_> {
    fn identity(&self) -> *const () {
        match self {
            Self::Stream(StreamWatch::Pipe(end)) => end.as_ptr().cast(),
            Self::Stream(StreamWatch::Socket(socket)) => socket.as_ptr().cast(),
            Self::Timer(timer) => timer.as_ptr().cast(),
            Self::Counter(counter) => counter.as_ptr().cast(),
            Self::Inotify(instance) => instance.as_ptr().cast(),
            Self::Signals(signals, _) => signals.as_ptr().cast(),
            Self::Stdio(stream) => stream.as_ptr().cast(),
            Self::Process(process) => process.as_ptr().cast(),
            Self::Pty(end) => end.as_ptr().cast(),
            Self::Tun(tun) => tun.as_ptr().cast(),
            Self::Poll(epoll) => epoll.as_ptr().cast(),
        }
    }
}

impl<'image> EpollSet<'image> {
    // Check the proposed graph before the inserting syscall returns. Nested
    // watches can be inherited across fork and need not be visible to the
    // caller. MOD and DEL cannot lengthen a chain or introduce a cycle.
    pub(super) fn validate_add(&self, outer: &Rc<Epoll<'image>>) -> Result<(), i32> {
        let mut members = self.members.borrow_mut();
        if let Some(watch) = outer.watches.borrow().back()
            && let WatchTarget::Poll(child) = &watch.target
        {
            members.insert(Rc::as_ptr(outer), Rc::downgrade(outer));
            members.insert(child.as_ptr(), child.clone());
            if let Some(inner) = child.upgrade() {
                inner.watched.set(true);
            }
        } else if !outer.watched.get() {
            return Ok(());
        }
        members.retain(|_, weak| weak.strong_count() != 0);

        // Count incoming edges first, then propagate path counts from roots
        // toward leaves. Every edge is visited twice, even with diamonds or
        // thousands of parallel paths to an empty inner epoll.
        let mut nodes = BTreeMap::<_, Node>::new();
        for (id, epoll) in members.iter() {
            nodes.entry(*id).or_default();
            let Some(epoll) = epoll.upgrade() else {
                continue;
            };
            for watch in epoll.watches.borrow().iter() {
                if let WatchTarget::Poll(child) = &watch.target
                    && watch.target.is_open()
                {
                    nodes.entry(child.as_ptr()).or_default().incoming += 1;
                }
            }
        }
        let mut roots = Vec::new();
        for (&id, node) in &mut nodes {
            if node.incoming == 0 {
                node.paths[0] = 1;
                roots.push(id);
            }
        }
        let mut files = BTreeMap::<_, Paths>::new();
        while let Some(id) = roots.pop() {
            let paths = nodes.remove(&id).expect("queued guest epoll").paths;
            let Some(epoll) = members[&id].upgrade() else {
                continue;
            };
            for watch in epoll.watches.borrow().iter().filter(|w| w.target.is_open()) {
                if let WatchTarget::Poll(child) = &watch.target {
                    if paths[paths.len() - 1] != 0 {
                        return Err(40); // ELOOP
                    }
                    let id = child.as_ptr();
                    let node = nodes.get_mut(&id).expect("unvisited guest epoll");
                    for (dest, count) in node.paths[1..].iter_mut().zip(paths) {
                        *dest = dest.saturating_add(count);
                    }
                    node.incoming -= 1;
                    if node.incoming == 0 {
                        roots.push(id);
                    }
                } else if paths[0] == 0 {
                    let tally = files.entry(watch.target.identity()).or_default();
                    for (dest, count) in tally.iter_mut().zip(paths) {
                        *dest = dest.saturating_add(count);
                    }
                }
            }
        }
        if !nodes.is_empty() {
            return Err(40); // ELOOP
        }
        if files.values().any(|paths| {
            paths
                .iter()
                .zip(PATH_LIMITS)
                .any(|(count, max)| *count > max)
        }) {
            return Err(22); // EINVAL
        }
        Ok(())
    }
}
