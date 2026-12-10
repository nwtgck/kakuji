use std::cell::RefCell;
use std::fs::File;
use std::io::{BufRead as _, BufReader};
use std::rc::Rc;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

#[derive(Clone)]
pub(crate) struct GuestInput(Rc<RefCell<BufReader<File>>>);

impl GuestInput {
    pub(crate) fn new(input: File) -> Self {
        Self(Rc::new(RefCell::new(BufReader::new(input))))
    }

    pub(crate) fn read(
        &self,
        count: usize,
        copy_to_guest: impl FnOnce(&[u8]) -> anyhow::Result<usize>,
    ) -> anyhow::Result<Option<usize>> {
        let mut input = self.0.borrow_mut();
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

    pub(crate) fn poll(&self) -> anyhow::Result<u64> {
        let input = self.0.borrow();
        if !input.buffer().is_empty() {
            return Ok(u64::from(PollFlags::IN.bits() as u16));
        }
        let mut fd = [PollFd::new(input.get_ref(), PollFlags::IN)];
        poll(&mut fd, Some(&Timespec::default()))?;
        Ok(u64::from(fd[0].revents().bits() as u16))
    }
}
