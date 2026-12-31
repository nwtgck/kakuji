//! Fixed-length external records, independent of the launcher's local
//! descriptor protocol. Both endpoints confirm this exact connection before
//! passing Ethernet frames. Random echoes detect crossed streams; they are
//! neither authentication nor encryption.
use super::LinkSlot;
use super::peer::Peer;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

// Magic (6), version (1), message (1), subnet number (1), two challenges (32).
pub(super) const VERSION: u8 = 1;
pub(super) const HEADER: usize = 41;
pub(super) const TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const HELLO: u8 = 1;
pub(super) const OFFER: u8 = 2;
pub(super) const ACCEPT: u8 = 3;
pub(super) const START: u8 = 4;

pub(super) struct Handshake {
    provider: bool,
    step: u8,
    sent: usize,
    expected: [u8; HEADER],
    received: [u8; HEADER],
    slot: LinkSlot,
    pub(super) deadline: Instant,
}

impl Handshake {
    fn new(slot: LinkSlot) -> io::Result<Self> {
        let mut expected = [0; HEADER];
        expected[..6].copy_from_slice(b"KAKUJI");
        expected[6] = VERSION;
        expected[7] = HELLO;
        if slot == LinkSlot::UNASSIGNED {
            getrandom::fill(&mut expected[9..25]).map_err(io::Error::other)?;
        }
        Ok(Self {
            provider: slot != LinkSlot::UNASSIGNED,
            step: HELLO,
            sent: 0,
            expected,
            received: [0; HEADER],
            slot,
            deadline: Instant::now() + TIMEOUT,
        })
    }

    pub(super) fn offer(slot: LinkSlot) -> io::Result<Self> {
        debug_assert!(slot.is_assigned());
        Self::new(slot)
    }

    pub(super) fn interest(&self) -> PollFlags {
        if self.provider != matches!(self.step, HELLO | ACCEPT) {
            PollFlags::OUT
        } else {
            PollFlags::IN
        }
    }

    // One deadline covers every partial read and write. Stop precisely at
    // START, leaving coalesced Ethernet records in the stream for the relay.
    pub(super) fn advance(&mut self, stream: &mut Peer) -> io::Result<bool> {
        while self.deadline > Instant::now() {
            let writing = self.interest() == PollFlags::OUT;
            let result = if writing {
                stream.write(&self.expected[self.sent..])
            } else {
                stream.read(&mut self.received[self.sent..])
            };
            match result {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) if stream.packet() && n != HEADER => {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Ok(n) => self.sent += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            }
            if self.sent != HEADER {
                if stream.split() {
                    return Ok(false);
                }
                continue;
            }
            if !writing {
                match self.step {
                    HELLO => self.expected[9..25].copy_from_slice(&self.received[9..25]),
                    OFFER => {
                        self.slot = LinkSlot::from_raw(self.received[8]);
                        self.expected[8] = self.slot.as_raw();
                        self.expected[25..].copy_from_slice(&self.received[25..]);
                    }
                    _ => {}
                }
                if self.received != self.expected || !self.slot.is_assigned() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Invalid guest network handshake, version, or role",
                    ));
                }
            }
            if self.step == START {
                return Ok(true);
            }
            if self.provider && self.step == HELLO {
                self.expected[8] = self.slot.as_raw();
                getrandom::fill(&mut self.expected[25..]).map_err(io::Error::other)?;
            }
            self.step += 1;
            self.expected[7] = self.step;
            self.sent = 0;
            // A split pipe can be blocking. Poll again before every I/O.
            if stream.split() {
                return Ok(false);
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

// A client must get its subnet before it starts Linux. The provider uses
// the same state machine in the relay and never waits for a specific client.
pub(super) fn join(stream: &mut Peer) -> io::Result<LinkSlot> {
    let mut handshake = Handshake::new(LinkSlot::UNASSIGNED)?;
    loop {
        let timeout =
            Timespec::try_from(handshake.deadline.saturating_duration_since(Instant::now()))
                .map_err(io::Error::other)?;
        let fd = if handshake.interest() == PollFlags::IN {
            stream.input()
        } else {
            stream.output()
        };
        let mut fds = [PollFd::new(fd, handshake.interest())];
        match poll(&mut fds, Some(&timeout)) {
            Err(rustix::io::Errno::INTR) => continue,
            Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
            Ok(_) => {
                if handshake.advance(stream)? {
                    return Ok(handshake.slot);
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
}
