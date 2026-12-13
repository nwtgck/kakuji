use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::{BufRead as _, BufReader, Seek as _};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::FileTypeExt as _;
use std::rc::Rc;
use std::sync::Arc;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

// Linux AArch64 poll bits used by the guest. Host flags use their own ABI.
pub(crate) const POLLIN: u64 = 0x0001;
pub(crate) const POLLPRI: u64 = 0x0002;
pub(crate) const POLLOUT: u64 = 0x0004;
pub(crate) const POLLERR: u64 = 0x0008;
pub(crate) const POLLHUP: u64 = 0x0010;
const POLLNVAL: u64 = 0x0020;
pub(crate) const POLLRDNORM: u64 = 0x0040;
pub(crate) const POLLRDBAND: u64 = 0x0080;
pub(crate) const POLLWRNORM: u64 = 0x0100;

#[derive(Clone, Copy)]
pub(crate) enum Output {
    Stdout,
    Stderr,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum OutputError {
    #[error("Guest output is not ready")]
    WouldBlock,
    #[error("Guest output pipe is closed")]
    BrokenPipe,
    #[error(transparent)]
    Stream(Errno),
}

impl Output {
    fn fd(self) -> BorrowedFd<'static> {
        match self {
            Self::Stdout => rustix::stdio::stdout(),
            Self::Stderr => rustix::stdio::stderr(),
        }
    }

    pub(crate) fn interest(self) -> (BorrowedFd<'static>, PollFlags) {
        (self.fd(), PollFlags::OUT)
    }

    fn readiness(self) -> Result<PollFlags, Errno> {
        let mut fd = [PollFd::from_borrowed_fd(self.fd(), PollFlags::OUT)];
        loop {
            match poll(&mut fd, Some(&Timespec::default())) {
                Ok(_) => return Ok(fd[0].revents()),
                Err(Errno::INTR) => continue,
                Err(error) => return Err(error),
            }
        }
    }

    pub(crate) fn events(self) -> u64 {
        let flags = match self.readiness() {
            Ok(flags) => flags,
            Err(_) => return POLLERR,
        };
        let mut events = 0;
        if flags.contains(PollFlags::OUT) {
            events |= POLLOUT | POLLWRNORM;
        }
        if flags.intersects(PollFlags::ERR | PollFlags::NVAL) {
            events |= POLLERR;
        }
        if flags.contains(PollFlags::HUP) {
            events |= POLLHUP;
        }
        events
    }

    pub(crate) fn write(
        self,
        bytes: &[u8],
        streams: Option<&GuestInput>,
    ) -> Result<usize, OutputError> {
        use rustix::pipe::PIPE_BUF;
        let nonblocking = streams.is_some_and(|s| {
            let [out, err] = s.modes.nonblocking_output;
            match self {
                Self::Stdout => out,
                Self::Stderr => err,
            }
        });
        loop {
            // A nonblocking pipe can accept a short write in its last page
            // even when poll does not report space for a whole PIPE_BUF.
            // Otherwise check readiness and bound each blocking write.
            if !nonblocking && !bytes.is_empty() {
                match self.readiness() {
                    Ok(flags) if flags.is_empty() => return Err(OutputError::WouldBlock),
                    Ok(_) => {} // Let write report EPIPE after a hangup.
                    Err(error) => return Err(OutputError::Stream(error)),
                }
            }
            match rustix::io::write(self.fd(), &bytes[..bytes.len().min(PIPE_BUF)]) {
                Ok(n) => return Ok(n),
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => return Err(OutputError::WouldBlock),
                Err(Errno::PIPE) => return Err(OutputError::BrokenPipe),
                Err(error) => return Err(OutputError::Stream(error)),
            }
        }
    }
}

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

#[derive(Debug, thiserror::Error)]
pub(crate) enum TerminalSignalError {
    #[error("Polling terminal signals")]
    Poll(#[source] Errno),
    #[error("Reading terminal signals")]
    Read(#[source] Errno),
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum WaitError {
    #[error(transparent)]
    LauncherClosed(LauncherClosed),
    #[error("Polling worker descriptors")]
    Poll(#[source] Errno),
    #[error("Checking the idle launcher connection")]
    Probe(#[source] Errno),
    #[error("Polling the launcher connection failed ({0:?})")]
    UnexpectedEvents(PollFlags),
    #[error("Unexpected launcher data while the guest is idle")]
    UnexpectedData,
}

// An error on a redirected descriptor belongs to the guest read. Only
// the caller can classify a failure of its copy operation.
#[derive(Debug, thiserror::Error)]
pub(crate) enum InputError<E> {
    #[error("Guest input is not ready")]
    WouldBlock,
    #[error("Invalid guest input buffer")]
    Fault,
    #[error(transparent)]
    Stream(Errno),
    #[error(transparent)]
    Copy(E),
}

#[derive(Clone, Copy)]
pub(crate) struct StreamModes {
    pub(crate) readable_input: bool,
    pub(crate) nonblocking_output: [bool; 2],
}

#[cfg(test)]
const BLOCKING_STREAMS: StreamModes = StreamModes {
    readable_input: true,
    nonblocking_output: [false; 2],
};

pub(crate) struct RegularInput {
    pub(crate) file: Arc<File>,
    pub(crate) position: u64,
    pub(crate) readable: bool,
}

#[derive(Clone)]
pub(crate) struct GuestInput {
    file: Rc<RefCell<BufReader<Arc<File>>>>,
    modes: StreamModes,
    pub(crate) tty: bool,
    control_open: Rc<Cell<bool>>,
    signals: Option<Rc<File>>,
}

impl GuestInput {
    pub(crate) fn new(input: File, tty: bool, signals: Option<File>, modes: StreamModes) -> Self {
        Self {
            file: Rc::new(RefCell::new(BufReader::new(Arc::new(input)))),
            modes,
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

    pub(crate) fn regular_file(&self) -> Option<RegularInput> {
        let mut file = self.file.borrow().get_ref().clone();
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let position = file.stream_position().ok()?;
        Some(RegularInput {
            file,
            position,
            readable: self.modes.readable_input,
        })
    }

    pub(crate) fn try_read<E>(
        &self,
        count: usize,
        copy_to_guest: impl FnOnce(&[u8]) -> Result<usize, E>,
    ) -> Result<usize, InputError<E>> {
        if count == 0 {
            return Ok(0);
        }
        // A blocking host read would suspend every guest task.
        match self.poll_for(PollFlags::IN, Some(&Timespec::default())) {
            Ok(0) => return Err(InputError::WouldBlock),
            Ok(_) => {}
            Err(error) => return Err(InputError::Stream(error)),
        }
        let mut input = self.file.borrow_mut();
        let bytes = loop {
            match input.fill_buf() {
                Ok(bytes) => break bytes,
                Err(error) => match Errno::from_io_error(&error).unwrap_or(Errno::IO) {
                    Errno::INTR => continue,
                    Errno::AGAIN => return Err(InputError::WouldBlock),
                    error => return Err(InputError::Stream(error)),
                },
            }
        };
        let bytes = &bytes[..bytes.len().min(count)];
        if bytes.is_empty() {
            return Ok(0);
        }
        let copied = copy_to_guest(bytes).map_err(InputError::Copy)?;
        if copied == 0 {
            return Err(InputError::Fault);
        }
        input.consume(copied);
        Ok(copied)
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
    ) -> rustix::io::Result<u64> {
        let input = self.file.borrow();
        let read = interest & (PollFlags::IN | PollFlags::RDNORM);
        if !read.is_empty() && !input.buffer().is_empty() {
            return Ok(guest_stdin_events(read));
        }
        let mut fd = [PollFd::new(input.get_ref(), interest)];
        match poll(&mut fd, timeout) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => return Ok(0),
            Err(error) => return Err(error),
        }
        Ok(guest_stdin_events(fd[0].revents()))
    }

    pub(crate) fn read_terminal_signals(
        &self,
        output: &mut [u8],
    ) -> Result<usize, TerminalSignalError> {
        if !self.control_open.get() {
            return Ok(0);
        }
        let stdin = std::io::stdin();
        let control = self
            .signals
            .as_deref()
            .map_or_else(|| stdin.as_fd(), |file| file.as_fd());
        let mut fd = [PollFd::new(&control, PollFlags::IN)];
        match poll(&mut fd, Some(&Timespec::default())) {
            Ok(0) | Err(Errno::INTR) => return Ok(0),
            Ok(_) => {}
            Err(e) => return Err(TerminalSignalError::Poll(e)),
        }
        let count = match rustix::io::read(&control, output) {
            Ok(n) => n,
            Err(Errno::INTR | Errno::AGAIN) => return Ok(0),
            Err(e) => return Err(TerminalSignalError::Read(e)),
        };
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
        allow_idle: bool,
        timeout: Option<&Timespec>,
        extra: [Option<(BorrowedFd<'_>, PollFlags)>; 4],
        execution: Option<PollFd<'_>>,
    ) -> Result<Option<bool>, WaitError> {
        let stdin = std::io::stdin();
        let control = self
            .signals
            .as_deref()
            .map_or_else(|| stdin.as_fd(), |file| file.as_fd());
        let input = self.file.borrow();
        if interest.intersects(PollFlags::IN | PollFlags::RDNORM) && !input.buffer().is_empty() {
            return Ok(Some(true));
        }
        let mut fds = std::array::from_fn::<_, 7, _>(|_| PollFd::new(&control, PollFlags::empty()));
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
        // A standalone listener or IPC operation may wait indefinitely.
        // Guest stdin can already be at EOF, so watch the launcher instead.
        let launcher_only = count == 0 && allow_idle;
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
                if !events.intersects(PollFlags::IN | PollFlags::HUP)
                    || events.intersects(PollFlags::ERR | PollFlags::NVAL)
                {
                    return Err(WaitError::UnexpectedEvents(events));
                }
                // A closed stream can report readable EOF, with or without HUP.
                if events.contains(PollFlags::IN) {
                    match rustix::io::read(&control, &mut [0u8]) {
                        Ok(0) => {}
                        Ok(_) => return Err(WaitError::UnexpectedData),
                        Err(Errno::INTR | Errno::AGAIN) => return Ok(Some(true)),
                        Err(e) => return Err(WaitError::Probe(e)),
                    }
                }
                Err(WaitError::LauncherClosed(LauncherClosed))
            }
            Ok(_) => Ok(Some(true)),
            Err(rustix::io::Errno::INTR) => Ok(Some(true)),
            Err(e) => Err(WaitError::Poll(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn input_failures_preserve_unconsumed_bytes() -> anyhow::Result<()> {
        let (writer, reader) = UnixStream::pair()?;
        let input = GuestInput::new(
            File::from(OwnedFd::from(reader)),
            false,
            None,
            super::BLOCKING_STREAMS,
        );
        assert_eq!(input.try_read::<Infallible>(0, |_| unreachable!())?, 0);
        assert!(matches!(
            input.try_read::<Infallible>(1, |_| unreachable!()),
            Err(InputError::WouldBlock)
        ));
        rustix::io::write(&writer, b"ab")?;
        assert!(matches!(
            input.try_read::<Infallible>(2, |_| Ok(0)),
            Err(InputError::Fault)
        ));
        assert!(matches!(
            input.try_read(2, |_| Err(Errno::FAULT)),
            Err(InputError::Copy(Errno::FAULT))
        ));
        assert_eq!(
            input.try_read::<Infallible>(2, |bytes| {
                assert_eq!(bytes, b"ab");
                Ok(1)
            })?,
            1
        );
        drop(writer);
        assert_eq!(
            input.try_read::<Infallible>(2, |bytes| {
                assert_eq!(bytes, b"b");
                Ok(1)
            })?,
            1
        );
        assert_eq!(input.try_read::<Infallible>(1, |_| unreachable!())?, 0);
        Ok(())
    }

    #[test]
    fn terminal_signals_remain_separate_from_input_until_disconnect() -> anyhow::Result<()> {
        let (launcher, worker) = UnixStream::pair()?;
        let input = GuestInput::new(
            File::open("/dev/null")?,
            true,
            Some(File::from(OwnedFd::from(worker))),
            super::BLOCKING_STREAMS,
        );
        let mut bytes = [0; 4];
        assert_eq!(input.read_terminal_signals(&mut bytes)?, 0);
        rustix::io::write(&launcher, &[2, 3])?;
        assert_eq!(input.read_terminal_signals(&mut bytes)?, 2);
        assert_eq!(bytes[..2], [2, 3]);
        drop(launcher);
        assert_eq!(input.read_terminal_signals(&mut bytes)?, 0);
        assert!(!input.control_open.get());
        assert_eq!(input.read_terminal_signals(&mut bytes)?, 0);
        Ok(())
    }

    #[test]
    fn idle_listener_watches_launcher_even_when_guest_stdin_is_closed() -> anyhow::Result<()> {
        let (launcher, worker) = UnixStream::pair()?;
        let input = GuestInput::new(
            File::open("/dev/null")?,
            false,
            Some(File::from(OwnedFd::from(worker))),
            super::BLOCKING_STREAMS,
        );
        let probe = |listener| {
            input.wait_for_io(
                PollFlags::empty(),
                listener,
                Some(&Timespec::default()),
                [None; 4],
                None,
            )
        };
        // A profiling tick is a timeout, not a guest wakeup.
        assert_eq!(probe(false)?, None);
        assert_eq!(probe(true)?, Some(false));
        drop(launcher);
        assert!(matches!(probe(true), Err(WaitError::LauncherClosed(_))));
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
            super::BLOCKING_STREAMS,
        );
        rustix::io::write(&launcher, b"x")?;
        let error = input
            .wait_for_io(
                PollFlags::empty(),
                true,
                Some(&Timespec::default()),
                [None; 4],
                None,
            )
            .unwrap_err();
        assert!(matches!(error, WaitError::UnexpectedData));
        Ok(())
    }
}
