use std::cell::RefCell;
use std::fs::File;
use std::io::{BufRead as _, BufReader};
use std::rc::Rc;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

#[derive(Clone)]
pub(crate) struct GuestInput {
    file: Rc<RefCell<BufReader<File>>>,
    pub(crate) tty: bool,
}

impl GuestInput {
    pub(crate) fn new(input: File, tty: bool) -> Self {
        Self {
            file: Rc::new(RefCell::new(BufReader::new(input))),
            tty,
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
}
