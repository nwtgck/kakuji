//! Clipboard transfers use guest pipes. A slow client must not stall input,
//! another client's rendering, or the viewer connection.

use super::MAX_BYTES;
use crate::bridge::{ClipboardReadId, Events};
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{Errno, read, write};
use rustix::pipe::{PipeFlags, pipe_with};
use std::{
    os::fd::OwnedFd,
    rc::Rc,
    time::{Duration, Instant},
};

const MAX_WRITES: usize = 4;
const CHUNK: usize = 32 * 1024;
const DEADLINE: Duration = Duration::from_secs(10);

// SelectionData status codes on the viewer link.
const OK: u32 = 0;
const TOO_LARGE: u32 = 1;
const TIMEOUT: u32 = 2;
const FAILED: u32 = 3;

fn nonblocking(fd: &OwnedFd) -> rustix::io::Result<()> {
    fcntl_setfl(fd, fcntl_getfl(fd)? | OFlags::NONBLOCK)
}

struct Send {
    fd: OwnedFd,
    bytes: Rc<[u8]>,
    offset: usize,
    deadline: Instant,
}

impl Send {
    fn remaining(&mut self, now: Instant) -> bool {
        let data = &self.bytes[self.offset..];
        if now >= self.deadline || data.is_empty() {
            return false;
        }
        match write(&self.fd, &data[..data.len().min(CHUNK)]) {
            Ok(0) => false,
            Ok(n) => {
                self.offset += n;
                self.offset < self.bytes.len()
            }
            Err(Errno::AGAIN | Errno::INTR) => true,
            Err(_) => false,
        }
    }
}

struct Receive {
    fd: OwnedFd,
    id: ClipboardReadId,
    max: usize,
    data: Vec<u8>,
    result: Option<u32>,
    deadline: Instant,
}

impl Receive {
    fn reply(&self) -> Option<(u32, &[u8])> {
        let status = self.result?;
        // A previous read might already have supplied part of the content.
        // Only EOF, never an error or timeout, permits publishing those bytes.
        Some((status, if status == OK { &self.data } else { &[] }))
    }

    fn take(&mut self, now: Instant) -> Option<u32> {
        if now >= self.deadline {
            return Some(TIMEOUT);
        }
        let mut bytes = [0; CHUNK];
        match read(&self.fd, &mut bytes) {
            Ok(0) => Some(OK),
            Ok(n) if self.data.len() + n > self.max => Some(TOO_LARGE),
            Ok(n) => {
                self.data.extend_from_slice(&bytes[..n]);
                None
            }
            Err(Errno::AGAIN | Errno::INTR) => None,
            Err(_) => Some(FAILED),
        }
    }
}

#[derive(Default)]
pub(super) struct Transfers {
    sends: Vec<Send>,
    receive: Option<Receive>,
}

impl Transfers {
    pub(super) fn send(&mut self, fd: OwnedFd, bytes: &Rc<[u8]>) {
        if self.sends.len() >= MAX_WRITES || nonblocking(&fd).is_err() {
            return;
        }
        let now = Instant::now();
        let mut send = Send {
            fd,
            bytes: Rc::clone(bytes),
            offset: 0,
            deadline: now + DEADLINE,
        };
        if send.remaining(now) {
            self.sends.push(send);
        }
    }

    pub(super) fn start(&mut self, id: ClipboardReadId, max: u32) -> Option<OwnedFd> {
        if self.receive.is_some() {
            return None;
        }
        let (fd, sender) = pipe_with(PipeFlags::CLOEXEC).ok()?;
        nonblocking(&fd).ok()?;
        self.receive = Some(Receive {
            fd,
            id,
            max: (max as usize).min(MAX_BYTES),
            data: Vec::new(),
            result: None,
            deadline: Instant::now() + DEADLINE,
        });
        Some(sender)
    }

    pub(super) fn failed(events: &mut Events, id: ClipboardReadId) {
        events.selection_data(id, FAILED, &[]);
    }

    pub(super) fn cancel(&mut self) {
        if let Some(read) = &mut self.receive {
            read.result = Some(FAILED);
        }
    }

    pub(super) fn disconnect(&mut self) {
        self.receive = None;
    }

    pub(super) fn poll_fds<'a>(&'a self, fds: &mut Vec<PollFd<'a>>) {
        for send in &self.sends {
            fds.push(PollFd::new(&send.fd, PollFlags::OUT));
        }
        if let Some(read) = &self.receive {
            fds.push(PollFd::new(&read.fd, PollFlags::IN));
        }
    }

    pub(super) fn timeout(&self) -> Option<Timespec> {
        let deadline = self
            .sends
            .iter()
            .map(|s| s.deadline)
            .chain(self.receive.iter().map(|r| r.deadline))
            .min()?;
        deadline
            .saturating_duration_since(Instant::now())
            .try_into()
            .ok()
    }

    pub(super) fn pump(&mut self) {
        let now = Instant::now();
        self.sends.retain_mut(|send| send.remaining(now));
        if let Some(read) = &mut self.receive
            && read.result.is_none()
        {
            read.result = read.take(now);
        }
    }

    pub(super) fn flush(&mut self, events: &mut Events) {
        if let Some(read) = &self.receive
            && let Some((status, data)) = read.reply()
        {
            events.selection_data(read.id, status, data);
            self.receive = None;
        }
    }
}

#[cfg(test)]
mod test {
    use super::{ClipboardReadId, FAILED, OK, TIMEOUT, TOO_LARGE, Transfers};
    use std::time::Instant;

    #[test]
    fn only_complete_copies_reach_the_viewer() {
        for status in [OK, TOO_LARGE, TIMEOUT, FAILED] {
            let mut transfers = Transfers::default();
            let fd = transfers.start(ClipboardReadId::from_raw(71), 2).unwrap();
            rustix::io::write(&fd, b"ok").unwrap();
            transfers.pump();
            assert!(transfers.receive.as_ref().unwrap().reply().is_none());
            match status {
                OK => drop(fd),
                TOO_LARGE => {
                    rustix::io::write(&fd, b"x").unwrap();
                }
                TIMEOUT => transfers.receive.as_mut().unwrap().deadline = Instant::now(),
                FAILED => transfers.cancel(),
                _ => unreachable!(),
            }
            transfers.pump();
            let expected: &[u8] = if status == OK { b"ok" } else { &[] };
            assert_eq!(
                transfers.receive.as_ref().unwrap().reply(),
                Some((status, expected))
            );
            transfers.disconnect();
            assert!(transfers.timeout().is_none());
        }
    }
}
