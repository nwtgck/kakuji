//! Linux tests supply the vnode flags after editing actual temporary files.
use super::*;

pub(super) struct Queue;

impl Queue {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self)
    }

    pub(super) fn register(&self, _: &File, _: usize) -> io::Result<()> {
        Ok(())
    }

    pub(super) fn read(&self, _: Option<&UnixStream>, _: &mut Changes) -> io::Result<()> {
        Ok(())
    }
}
