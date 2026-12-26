//! The only Darwin-specific calls. Unrelated vnode events can coalesce, so
//! read all immediately available flags before resolving any host names.
use super::*;
use nix::sys::event::{EventFilter, EventFlag, FilterFlag, KEvent, Kqueue};
use std::os::fd::AsRawFd;

pub(super) struct Queue(Kqueue);

impl Queue {
    pub(super) fn new() -> io::Result<Self> {
        let queue = Kqueue::new()?;
        rustix::io::fcntl_setfd(&queue, rustix::io::FdFlags::CLOEXEC)?;
        Ok(Self(queue))
    }

    pub(super) fn register(&self, file: &File, tag: usize) -> io::Result<()> {
        // Closing this exact descriptor removes the registration. A new
        // registration always gets a new tag, even if the FD number repeats.
        let event = KEvent::new(
            file.as_raw_fd() as usize,
            EventFilter::EVFILT_VNODE,
            EventFlag::EV_ADD | EventFlag::EV_CLEAR,
            FilterFlag::NOTE_WRITE
                | FilterFlag::NOTE_EXTEND
                | FilterFlag::NOTE_ATTRIB
                | FilterFlag::NOTE_LINK
                | FilterFlag::NOTE_RENAME
                | FilterFlag::NOTE_DELETE
                | FilterFlag::NOTE_REVOKE,
            0,
            tag as isize,
        );
        self.0.kevent(
            &[event],
            &mut [],
            Some(nix::libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )?;
        Ok(())
    }

    pub(super) fn read(
        &self,
        socket: Option<&UnixStream>,
        changes: &mut Changes,
    ) -> io::Result<()> {
        let control = KEvent::new(
            socket.map_or(0, |s| s.as_raw_fd() as usize),
            EventFilter::EVFILT_READ,
            EventFlag::EV_ADD | EventFlag::EV_ONESHOT,
            FilterFlag::empty(),
            0,
            0,
        );
        let mut events = [control; 64];
        // Bound each RPC even if the host never stops writing.
        let mut count = 0;
        loop {
            let (add, timeout) = match socket {
                Some(_) => (std::slice::from_ref(&control), None),
                None => (
                    &[][..],
                    Some(nix::libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    }),
                ),
            };
            let n = match self.0.kevent(add, &mut events, timeout) {
                Ok(n) => n,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(err) => return Err(err.into()),
            };
            count += n;
            if count > MAX_PENDING {
                return Err(Errno::OVERFLOW.into());
            }
            for event in &events[..n] {
                if event.flags().contains(EventFlag::EV_ERROR) {
                    return Err(Errno::IO.into());
                }
                let tag = event.udata() as usize;
                if tag == 0 {
                    continue; // The mount request stream is readable.
                }
                let flags = event.fflags();
                let mask = changes.entry(tag).or_default();
                if flags.intersects(FilterFlag::NOTE_WRITE | FilterFlag::NOTE_EXTEND) {
                    *mask |= MODIFY;
                }
                if flags.intersects(FilterFlag::NOTE_ATTRIB | FilterFlag::NOTE_LINK) {
                    *mask |= ATTRIB;
                }
                if flags.contains(FilterFlag::NOTE_RENAME) {
                    *mask |= MOVE_SELF;
                }
                if flags.contains(FilterFlag::NOTE_DELETE) {
                    *mask |= DELETE_SELF;
                }
                if flags.contains(FilterFlag::NOTE_REVOKE) {
                    *mask |= IGNORED;
                }
            }
            if socket.is_some() || n == 0 {
                return Ok(());
            }
        }
    }
}
