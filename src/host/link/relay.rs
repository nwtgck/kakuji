//! One launcher thread for all of a guest's stream links. Each port has a single
//! lifetime peer and two bounded queues. It cannot deliver data to any other
//! port. Only Linux inside the guest can route among its interfaces.
use super::endpoint::Listener;
use super::handshake::Handshake;
use super::peer::Peer;
use super::service::{self, Service};
use super::{DOWNSTREAMS, LinkSlot};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const CLOSED: PollFlags = PollFlags::HUP.union(PollFlags::ERR).union(PollFlags::NVAL);
const MAX_PORTS: usize = 1 + DOWNSTREAMS as usize;

pub(super) fn start(listener: Option<Listener>, ports: Vec<Port>) -> io::Result<Service> {
    service::spawn("kakuji-links", move |watch| serve(listener, ports, watch))
}

fn serve(listener: Option<Listener>, mut ports: Vec<Port>, watch: UnixStream) -> io::Result<()> {
    let mut retry_listener = None;
    while !ports.is_empty() {
        let (accept, ready) = {
            // The borrowed poll entries are scoped to this wait. No allocation
            // or descriptor duplication on individual frame transfers.
            let mut fds: [PollFd<'_>; 2 + 3 * MAX_PORTS] =
                std::array::from_fn(|_| PollFd::new(&watch, PollFlags::empty()));
            fds[0] = PollFd::new(&watch, PollFlags::IN);
            retry_listener = retry_listener.filter(|when| *when > Instant::now());
            if let Some(listener) = &listener
                && retry_listener.is_none()
            {
                fds[1] = PollFd::new(listener, PollFlags::IN);
            }
            let mut deadline = retry_listener;
            for (i, port) in ports.iter().enumerate() {
                // Even an unassigned channel may close before carrier-up.
                fds[3 + i * 3] = PollFd::new(&port.worker, PollFlags::empty());
                match &port.state {
                    State::Idle => {}
                    State::Joining(stream, setup) => {
                        let fd = if setup.interest() == PollFlags::IN {
                            stream.input()
                        } else {
                            stream.output()
                        };
                        fds[2 + i * 3] = PollFd::new(fd, setup.interest());
                        deadline = Some(setup.deadline.min(deadline.unwrap_or(setup.deadline)));
                    }
                    State::Online {
                        stream,
                        to_guest,
                        to_peer,
                    } => {
                        if stream.split() {
                            fds[2 + i * 3] = PollFd::new(stream.input(), to_guest.reading());
                            fds[4 + i * 3] = PollFd::new(stream.output(), to_peer.writing());
                        } else {
                            fds[2 + i * 3] =
                                PollFd::new(stream.input(), to_guest.reading() | to_peer.writing());
                        }
                        fds[3 + i * 3] =
                            PollFd::new(&port.worker, to_peer.reading() | to_guest.writing());
                    }
                }
            }
            let timeout = deadline
                .map(|end| Timespec::try_from(end.saturating_duration_since(Instant::now())))
                .transpose()
                .map_err(io::Error::other)?;
            match poll(&mut fds[..2 + 3 * ports.len()], timeout.as_ref()) {
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
                Ok(_) => {}
            }
            if !fds[0].revents().is_empty() {
                return Ok(());
            }
            if fds[1].revents().intersects(CLOSED) {
                return Err(io::Error::other("Guest network listener closed"));
            }
            let events: [(PollFlags, PollFlags); MAX_PORTS] = std::array::from_fn(|i| {
                (
                    fds[2 + i * 3].revents() | fds[4 + i * 3].revents(),
                    fds[3 + i * 3].revents(),
                )
            });
            (fds[1].revents().contains(PollFlags::IN), events)
        };

        let mut events = ready.into_iter();
        ports.retain_mut(|port| {
            let (peer, worker) = events.next().expect("one poll result per link");
            // A dedicated FD has no other client to wait for if negotiation fails.
            port.service(peer, worker) && (listener.is_some() || !matches!(port.state, State::Idle))
        });
        if accept && let Some(listener) = &listener {
            // Accept at most once per round so busy listeners cannot starve
            // live channels. Reject excess clients without changing any port.
            match listener.accept() {
                Ok(stream) => {
                    if let Some(port) = ports.iter_mut().find(|p| matches!(p.state, State::Idle)) {
                        port.offer(stream)?;
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::PermissionDenied
                    ) => {}
                // Resource pressure (e.g. EMFILE) must neither close the
                // existing connections nor keep poll continuously ready.
                Err(_) => retry_listener = Some(Instant::now() + Duration::from_millis(250)),
            }
        }
    }
    Ok(())
}

pub(super) struct Port {
    worker: File,
    slot: LinkSlot,
    state: State,
}

enum State {
    Idle,
    Joining(Peer, Handshake),
    Online {
        stream: Peer,
        to_guest: Frames,
        to_peer: Frames,
    },
}

impl State {
    fn online(stream: Peer) -> Self {
        // Only the launcher sends an internal zero-length record. This
        // carrier-up notification is never accepted from the network.
        Self::Online {
            stream,
            to_guest: Frames::new(true),
            to_peer: Frames::new(false),
        }
    }
}

impl Port {
    pub(super) fn upstream(worker: File, stream: Peer) -> Self {
        Self {
            worker,
            slot: LinkSlot::UNASSIGNED,
            state: State::online(stream),
        }
    }

    pub(super) fn downstream(worker: File, slot: LinkSlot) -> Self {
        Self {
            worker,
            slot,
            state: State::Idle,
        }
    }

    pub(super) fn offer(&mut self, stream: Peer) -> io::Result<()> {
        debug_assert!(matches!(self.state, State::Idle));
        self.state = State::Joining(stream, Handshake::offer(self.slot)?);
        Ok(())
    }

    fn service(&mut self, peer: PollFlags, worker: PollFlags) -> bool {
        if worker.intersects(CLOSED) {
            return false;
        }
        match &mut self.state {
            State::Idle => true,
            State::Joining(stream, handshake) => {
                // A failed negotiation never had a carrier or guest traffic.
                // A successfully admitted peer permanently consumes its slot.
                if peer.intersects(CLOSED) || handshake.deadline <= Instant::now() {
                    self.state = State::Idle;
                } else if !peer.is_empty() {
                    match handshake.advance(stream) {
                        Ok(true) => {
                            let State::Joining(stream, _) =
                                std::mem::replace(&mut self.state, State::Idle)
                            else {
                                unreachable!()
                            };
                            self.state = State::online(stream);
                        }
                        Ok(false) => {}
                        Err(_) => self.state = State::Idle,
                    }
                }
                true
            }
            State::Online {
                stream,
                to_guest,
                to_peer,
            } => {
                // Closing the channel drops all queued frames. The NIC drops
                // carrier on EOF; other links stay up, including in a chain.
                let packet = stream.packet();
                let split = stream.split();
                !peer.intersects(CLOSED)
                    && to_guest
                        .progress(
                            stream,
                            &mut self.worker,
                            peer,
                            worker,
                            if packet {
                                Direction::PacketIn
                            } else {
                                Direction::Stream
                            },
                        )
                        .is_ok()
                    && to_peer
                        .progress(
                            &mut self.worker,
                            stream,
                            worker,
                            peer,
                            if packet {
                                Direction::PacketOut
                            } else if split {
                                Direction::PipeOut
                            } else {
                                Direction::Stream
                            },
                        )
                        .is_ok()
            }
        }
    }
}

// Fixed storage per active direction. [start..end] contains complete validated
// records awaiting writes, [end..used] at most one incomplete record.
struct Frames {
    buffer: Box<[u8]>,
    start: usize,
    end: usize,
    used: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Direction {
    Stream,
    PacketIn,
    PacketOut,
    PipeOut,
}

impl Frames {
    fn new(carrier: bool) -> Self {
        let n = if carrier { 2 } else { 0 };
        Self {
            buffer: vec![0; 32 * 1024].into_boxed_slice(),
            start: 0,
            end: n,
            used: n,
        }
    }
    fn reading(&self) -> PollFlags {
        if self.end == 0 {
            PollFlags::IN
        } else {
            PollFlags::empty()
        }
    }
    fn writing(&self) -> PollFlags {
        if self.end == 0 {
            PollFlags::empty()
        } else {
            PollFlags::OUT
        }
    }

    fn progress(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
        from: PollFlags,
        to: PollFlags,
        direction: Direction,
    ) -> io::Result<()> {
        if self.end == 0 && from.contains(PollFlags::IN) {
            match input.read(&mut self.buffer[self.used..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.used += n,
                Err(e) if retry(&e) => return Ok(()),
                Err(e) => return Err(e),
            }
            if direction == Direction::PacketIn
                && (self.used < 2
                    || self.used
                        != 2 + u16::from_be_bytes([self.buffer[0], self.buffer[1]]) as usize)
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            while self.end + 2 <= self.used {
                let len =
                    u16::from_be_bytes([self.buffer[self.end], self.buffer[self.end + 1]]) as usize;
                if !(14..=1518).contains(&len) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if self.end + 2 + len > self.used {
                    break;
                }
                self.end += 2 + len;
            }
        } else if !to.contains(PollFlags::OUT) {
            return Ok(());
        }
        if direction == Direction::PipeOut && !to.contains(PollFlags::OUT) {
            return Ok(());
        }
        if self.end != 0 {
            let end = if direction == Direction::PacketOut {
                self.start
                    + 2
                    + u16::from_be_bytes([self.buffer[self.start], self.buffer[self.start + 1]])
                        as usize
            } else {
                self.end
            };
            match output.write(&self.buffer[self.start..end]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => self.start += n,
                Err(e) if retry(&e) => return Ok(()),
                Err(e) => return Err(e),
            }
            if self.start == self.end {
                self.buffer.copy_within(self.end..self.used, 0);
                self.used -= self.end;
                self.start = 0;
                self.end = 0;
            }
        }
        Ok(())
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}
