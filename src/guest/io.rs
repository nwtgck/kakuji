use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::{BufRead as _, BufReader, Seek as _};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::FileTypeExt as _;
use std::rc::Rc;
use std::sync::Arc;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

// Linux AArch64 poll bits used by the guest. Host flags use their own ABI.
pub(crate) const POLLIN: u64 = 0x0001;
pub(crate) const POLLPRI: u64 = 0x0002;
pub(crate) const POLLERR: u64 = 0x0008;
pub(crate) const POLLHUP: u64 = 0x0010;
const POLLNVAL: u64 = 0x0020;
pub(crate) const POLLRDNORM: u64 = 0x0040;
pub(crate) const POLLRDBAND: u64 = 0x0080;

const INPUT_FLAGS: [(u64, PollFlags); 4] = [
    (POLLIN, PollFlags::IN),
    (POLLPRI, PollFlags::PRI),
    (POLLRDNORM, PollFlags::RDNORM),
    (POLLRDBAND, PollFlags::RDBAND),
];

pub(crate) fn stdin_poll_flags(guest_events: u64) -> PollFlags {
    INPUT_FLAGS
        .into_iter()
        .filter_map(|(guest, host)| (guest_events & guest != 0).then_some(host))
        .fold(PollFlags::empty(), |flags, host| flags | host)
}

fn guest_stdin_events(host_events: PollFlags) -> u64 {
    INPUT_FLAGS
        .into_iter()
        .chain([
            (POLLERR, PollFlags::ERR),
            (POLLHUP, PollFlags::HUP),
            (POLLNVAL, PollFlags::NVAL),
        ])
        .filter_map(|(guest, host)| host_events.contains(host).then_some(guest))
        .fold(0, |events, guest| events | guest)
}

#[derive(Debug, thiserror::Error)]
#[error("The launcher closed its connection to the worker")]
pub(crate) struct LauncherClosed;

#[derive(Clone)]
pub(crate) struct GuestInput {
    file: Rc<RefCell<BufReader<Arc<File>>>>,
    pub(crate) tty: bool,
    control_open: Rc<Cell<bool>>,
    signals: Option<Rc<File>>,
}

impl GuestInput {
    pub(crate) fn new(input: File, tty: bool, signals: Option<File>) -> Self {
        Self {
            file: Rc::new(RefCell::new(BufReader::new(Arc::new(input)))),
            tty,
            control_open: Rc::new(Cell::new(tty)),
            signals: signals.map(Rc::new),
        }
    }

    pub(crate) fn character_device(&self) -> bool {
        self.file
            .borrow()
            .get_ref()
            .metadata()
            .is_ok_and(|metadata| metadata.file_type().is_char_device())
    }

    pub(crate) fn regular_file(&self) -> Option<(Arc<File>, u64)> {
        let mut file = self.file.borrow().get_ref().clone();
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let position = file.stream_position().ok()?;
        Some((file, position))
    }

    pub(crate) fn read(
        &self,
        count: usize,
        copy_to_guest: impl FnOnce(&[u8]) -> anyhow::Result<usize>,
    ) -> anyhow::Result<Option<usize>> {
        let mut input = self.file.borrow_mut();
        if count == 0 {
            return Ok(Some(0));
        }
        let bytes = input.fill_buf()?;
        let bytes = &bytes[..bytes.len().min(count)];
        if bytes.is_empty() {
            return Ok(Some(0));
        }
        let copied = copy_to_guest(bytes)?;
        input.consume(copied);
        Ok((copied != 0).then_some(copied))
    }

    pub(crate) fn supports_epoll(&self) -> bool {
        self.tty
            || self
                .file
                .borrow()
                .get_ref()
                .metadata()
                .is_ok_and(|metadata| {
                    let kind = metadata.file_type();
                    kind.is_fifo() || kind.is_socket()
                })
    }

    pub(crate) fn buffered_len(&self) -> usize {
        self.file.borrow().buffer().len()
    }

    pub(crate) fn poll_for(
        &self,
        interest: PollFlags,
        timeout: Option<&Timespec>,
    ) -> anyhow::Result<u64> {
        let input = self.file.borrow();
        let read = interest & (PollFlags::IN | PollFlags::RDNORM);
        if !read.is_empty() && !input.buffer().is_empty() {
            return Ok(guest_stdin_events(read));
        }
        let mut fd = [PollFd::new(input.get_ref(), interest)];
        match poll(&mut fd, timeout) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => return Ok(0),
            Err(error) => return Err(error.into()),
        }
        Ok(guest_stdin_events(fd[0].revents()))
    }

    pub(crate) fn read_terminal_signals(&self, output: &mut [u8]) -> anyhow::Result<usize> {
        if !self.control_open.get() {
            return Ok(0);
        }
        let stdin = std::io::stdin();
        let control = self
            .signals
            .as_deref()
            .map_or_else(|| stdin.as_fd(), |file| file.as_fd());
        let mut fd = [PollFd::new(&control, PollFlags::IN)];
        if poll(&mut fd, Some(&Timespec::default()))? == 0 {
            return Ok(0);
        }
        let count = rustix::io::read(&control, output)?;
        if count == 0 {
            self.control_open.set(false);
        }
        Ok(count)
    }

    // None means there are no descriptors. Otherwise distinguish a timeout
    // from readiness so a profiler sample does not wake a blocked guest.
    pub(crate) fn wait_for_io(
        &self,
        interest: PollFlags,
        idle_listener: bool,
        timeout: Option<&Timespec>,
        extra: [Option<(BorrowedFd<'_>, PollFlags)>; 2],
        execution: Option<PollFd<'_>>,
    ) -> anyhow::Result<Option<bool>> {
        let stdin = std::io::stdin();
        let control = self
            .signals
            .as_deref()
            .map_or_else(|| stdin.as_fd(), |file| file.as_fd());
        let input = self.file.borrow();
        if interest.intersects(PollFlags::IN | PollFlags::RDNORM) && !input.buffer().is_empty() {
            return Ok(Some(true));
        }
        let mut fds = std::array::from_fn::<_, 5, _>(|_| PollFd::new(&control, PollFlags::empty()));
        let mut count = 0;
        if self.control_open.get() {
            fds[count] = PollFd::new(&control, PollFlags::IN);
            count += 1;
        }
        if !interest.is_empty() {
            fds[count] = PollFd::new(input.get_ref(), interest);
            count += 1;
        }
        for (fd, flags) in extra.into_iter().flatten() {
            fds[count] = PollFd::from_borrowed_fd(fd, flags);
            count += 1;
        }
        if let Some(fd) = execution {
            fds[count] = fd;
            count += 1;
        }
        // A standalone server can legitimately wait with no guest clients
        // or published ports. Sleep on the launcher connection in this case
        // only. Guest stdin may already be at EOF and must not wake the wait.
        let launcher_only = count == 0 && idle_listener;
        if launcher_only {
            fds[0] = PollFd::new(&control, PollFlags::IN);
            count = 1;
        } else if count == 0 {
            return Ok(None);
        }
        match poll(&mut fds[..count], timeout) {
            Ok(0) => Ok(Some(false)),
            Ok(_) if launcher_only => {
                let events = fds[0].revents();
                anyhow::ensure!(
                    events.intersects(PollFlags::IN | PollFlags::HUP)
                        && !events.intersects(PollFlags::ERR | PollFlags::NVAL),
                    "Polling the launcher connection failed ({events:?})"
                );
                // A closed stream can report readable EOF, with or without HUP.
                if events.contains(PollFlags::IN) {
                    anyhow::ensure!(
                        rustix::io::read(&control, &mut [0u8])? == 0,
                        "Unexpected launcher data while the guest listener is idle"
                    );
                }
                Err(LauncherClosed.into())
            }
            Ok(_) => Ok(Some(true)),
            Err(rustix::io::Errno::INTR) => Ok(Some(true)),
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn idle_listener_watches_launcher_even_when_guest_stdin_is_closed() -> anyhow::Result<()> {
        let (launcher, worker) = UnixStream::pair()?;
        let input = GuestInput::new(
            File::open("/dev/null")?,
            false,
            Some(File::from(OwnedFd::from(worker))),
        );
        let probe = |listener| {
            input.wait_for_io(
                PollFlags::empty(),
                listener,
                Some(&Timespec::default()),
                [None, None],
                None,
            )
        };
        // A profiling tick is a timeout, not a guest wakeup.
        assert_eq!(probe(false)?, None);
        assert_eq!(probe(true)?, Some(false));
        drop(launcher);
        assert!(probe(true).unwrap_err().is::<LauncherClosed>());
        assert_eq!(probe(false)?, None);
        Ok(())
    }

    #[test]
    fn unexpected_launcher_input_is_not_a_disconnect() -> anyhow::Result<()> {
        let (launcher, worker) = UnixStream::pair()?;
        let input = GuestInput::new(
            File::open("/dev/null")?,
            false,
            Some(File::from(OwnedFd::from(worker))),
        );
        rustix::io::write(&launcher, b"x")?;
        let error = input
            .wait_for_io(
                PollFlags::empty(),
                true,
                Some(&Timespec::default()),
                [None, None],
                None,
            )
            .unwrap_err();
        assert!(error.to_string().contains("Unexpected launcher data"));
        Ok(())
    }
}
