use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::{BufRead as _, BufReader};
use std::os::fd::BorrowedFd;
use std::os::unix::fs::FileTypeExt as _;
use std::rc::Rc;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

#[derive(Clone)]
pub(crate) struct GuestInput {
    file: Rc<RefCell<BufReader<File>>>,
    pub(crate) tty: bool,
    control_open: Rc<Cell<bool>>,
}

impl GuestInput {
    pub(crate) fn new(input: File, tty: bool) -> Self {
        Self {
            file: Rc::new(RefCell::new(BufReader::new(input))),
            tty,
            control_open: Rc::new(Cell::new(tty)),
        }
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

    pub(crate) fn poll_for(
        &self,
        interest: PollFlags,
        timeout: Option<&Timespec>,
    ) -> anyhow::Result<u64> {
        let input = self.file.borrow();
        let read = interest & (PollFlags::IN | PollFlags::RDNORM);
        if !read.is_empty() && !input.buffer().is_empty() {
            return Ok(u64::from(read.bits() as u16));
        }
        let mut fd = [PollFd::new(input.get_ref(), interest)];
        match poll(&mut fd, timeout) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => return Ok(0),
            Err(error) => return Err(error.into()),
        }
        Ok(u64::from(fd[0].revents().bits() as u16))
    }

    pub(crate) fn read_terminal_signals(&self, output: &mut [u8]) -> anyhow::Result<usize> {
        if !self.control_open.get() {
            return Ok(0);
        }
        let control = std::io::stdin();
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

    pub(crate) fn wait_for_io(
        &self,
        interest: PollFlags,
        timeout: Option<&Timespec>,
        extra: Option<(BorrowedFd<'_>, PollFlags)>,
    ) -> anyhow::Result<bool> {
        let control = std::io::stdin();
        let input = self.file.borrow();
        if interest.intersects(PollFlags::IN | PollFlags::RDNORM) && !input.buffer().is_empty() {
            return Ok(true);
        }
        let mut fds = std::array::from_fn::<_, 3, _>(|_| PollFd::new(&control, PollFlags::empty()));
        let mut count = 0;
        if self.control_open.get() {
            fds[count] = PollFd::new(&control, PollFlags::IN);
            count += 1;
        }
        if !interest.is_empty() {
            fds[count] = PollFd::new(input.get_ref(), interest);
            count += 1;
        }
        if let Some((fd, flags)) = extra {
            fds[count] = PollFd::from_borrowed_fd(fd, flags);
            count += 1;
        }
        if count == 0 {
            return Ok(false);
        }
        match poll(&mut fds[..count], timeout) {
            Ok(_) | Err(rustix::io::Errno::INTR) => Ok(true),
            Err(error) => Err(error.into()),
        }
    }
}
