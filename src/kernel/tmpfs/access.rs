//! File descriptions and executable images hold opposite sides of the
//! same inode's write exclusion. Hard links share the count, while rename
//! and unlink change only the name of the retained directory entry.
use std::rc::Rc;

use super::{TempNode, inotify};
use crate::kernel::guest_bind::Binding;

impl TempNode {
    pub(in crate::kernel) fn text_busy(&self) -> bool {
        self.write_count.get() < 0
    }

    pub(in crate::kernel) fn has_writers(&self) -> bool {
        self.write_count.get() > 0
    }
}

// Dup and fork share one open description until its last reference drops.
pub(in crate::kernel) struct OpenNode {
    node: Rc<TempNode>,
    write: bool,
}

impl OpenNode {
    pub(in crate::kernel) fn new(node: Rc<TempNode>, write: bool) -> Rc<Self> {
        if write {
            debug_assert!(!node.text_busy());
            node.write_count.set(node.write_count.get() + 1);
        }
        node.notify(inotify::OPEN);
        Rc::new(Self { node, write })
    }
}

impl Drop for OpenNode {
    fn drop(&mut self) {
        let event = if self.write {
            self.node.write_count.set(self.node.write_count.get() - 1);
            inotify::CLOSE_WRITE
        } else {
            inotify::CLOSE_NOWRITE
        };
        self.node.notify(event);
    }
}

pub(in crate::kernel) struct TextFile {
    pub(in crate::kernel) node: Rc<TempNode>,
    pub(in crate::kernel) binding: Binding,
}

impl TextFile {
    pub(in crate::kernel) fn new(node: Rc<TempNode>, binding: Binding) -> Rc<Self> {
        debug_assert!(!node.has_writers());
        node.write_count.set(node.write_count.get() - 1);
        Rc::new(Self { node, binding })
    }
}

impl Drop for TextFile {
    fn drop(&mut self) {
        self.node.write_count.set(self.node.write_count.get() + 1);
    }
}
