//! Use a bounded window in each direction. Credit is returned only after
//! the receiving TCP socket has accepted every byte, including short writes.
use super::WINDOW;
use super::channel::{Channel, MAX_PAYLOAD, Packet};
use rustix::event::PollFlags;
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketType, connect};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[cfg(test)]
#[path = "stream/test.rs"]
mod test;

enum Phase {
    Open(u16),
    Grant,
    AwaitingPeer,
    Connecting(Instant),
    Confirm,
    Active,
    Aborting,
}

enum Input {
    Readable,
    Data(Vec<u8>),
    Eof,
    Ended,
}

#[derive(Default)]
struct Output {
    queue: VecDeque<Vec<u8>>,
    offset: usize,
    credits: u8,
    ended: bool,
}

impl Output {
    fn pending(&self) -> usize {
        // A credit queued on our side has not freed a slot on the peer.
        self.queue.len() + usize::from(self.credits)
    }

    fn receive(&mut self, socket: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
        // Most writes complete directly from the received frame. A short
        // write preserves ordering by queuing the tail before any later frames.
        let n = if self.queue.is_empty() {
            write_some(socket, bytes)?
        } else {
            0
        };
        if n == bytes.len() {
            self.credits += 1;
        } else {
            self.queue.push_back(bytes[n..].to_vec());
        }
        Ok(())
    }

    fn service(&mut self, socket: &mut impl Write) -> io::Result<()> {
        while let Some(bytes) = self.queue.front() {
            self.offset += write_some(socket, &bytes[self.offset..])?;
            if self.offset < bytes.len() {
                break;
            }
            self.queue.pop_front();
            self.offset = 0;
            self.credits += 1;
        }
        Ok(())
    }
}

fn write_some(socket: &mut impl Write, bytes: &[u8]) -> io::Result<usize> {
    match socket.write(bytes) {
        Ok(0) => Err(io::ErrorKind::WriteZero.into()),
        Err(e) if retry(&e) => Ok(0),
        other => other,
    }
}

pub(super) struct Stream {
    socket: TcpStream,
    phase: Phase,
    input: Input,
    in_flight: u8,
    output: Output,
}

fn retry(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    )
}

impl Stream {
    fn new(socket: TcpStream, phase: Phase) -> Self {
        Self {
            socket,
            phase,
            input: Input::Readable,
            in_flight: 0,
            output: Output::default(),
        }
    }

    pub(super) fn accepted(socket: TcpStream, open: u16) -> Self {
        Self::new(socket, Phase::Open(open))
    }

    pub(super) fn granted(socket: TcpStream) -> Self {
        Self::new(socket, Phase::Grant)
    }

    pub(super) fn connected(socket: TcpStream) -> Self {
        Self::new(socket, Phase::Confirm)
    }

    pub(super) fn dial(addr: SocketAddr) -> io::Result<Self> {
        let domain = if addr.is_ipv4() {
            AddressFamily::INET
        } else {
            AddressFamily::INET6
        };
        #[cfg(target_os = "linux")]
        let fd = {
            use rustix::net::{SocketFlags, socket_with};
            socket_with(
                domain,
                SocketType::STREAM,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                None,
            )?
        };
        #[cfg(not(target_os = "linux"))]
        let fd = {
            let fd = rustix::net::socket(domain, SocketType::STREAM, None)?;
            rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
            fd
        };
        let peer = TcpStream::from(fd);
        #[cfg(not(target_os = "linux"))]
        peer.set_nonblocking(true)?;
        peer.set_nodelay(true)?;
        let phase = match connect(&peer, &addr) {
            Ok(()) => Phase::Confirm,
            Err(Errno::INPROGRESS) => Phase::Connecting(Instant::now() + Duration::from_secs(10)),
            Err(e) => return Err(e.into()),
        };
        Ok(Self::new(peer, phase))
    }

    pub(super) fn receive(&mut self, packet: Packet<'_>) {
        if matches!(self.phase, Phase::AwaitingPeer) && packet == Packet::Connected {
            self.phase = Phase::Active;
            return;
        }
        if !matches!(self.phase, Phase::Active) {
            self.phase = Phase::Aborting;
            return;
        }
        match packet {
            Packet::Data(bytes)
                if !self.output.ended && self.output.pending() < usize::from(WINDOW) =>
            {
                if self.output.receive(&mut self.socket, bytes).is_err() {
                    self.phase = Phase::Aborting;
                }
            }
            Packet::Credit(count) if count > 0 && count <= self.in_flight => {
                self.in_flight -= count;
            }
            Packet::End if !self.output.ended && self.output.pending() == 0 => {
                let _ = self.socket.shutdown(Shutdown::Write);
                self.output.ended = true;
            }
            // Any other transition is local to this stream.
            _ => self.phase = Phase::Aborting,
        }
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        if let Phase::Connecting(deadline) = self.phase {
            Some(deadline)
        } else {
            None
        }
    }

    fn can_read(&self) -> bool {
        self.in_flight < WINDOW && matches!(self.input, Input::Readable)
    }

    pub(super) fn interest(&self) -> Option<(&TcpStream, PollFlags)> {
        let mut flags = PollFlags::empty();
        match self.phase {
            Phase::Connecting(_) => flags = PollFlags::OUT,
            Phase::Active => {
                if self.can_read() {
                    flags |= PollFlags::IN;
                }
                if !self.output.queue.is_empty() {
                    flags |= PollFlags::OUT;
                }
            }
            Phase::Open(_)
            | Phase::Grant
            | Phase::AwaitingPeer
            | Phase::Confirm
            | Phase::Aborting => {}
        }
        (!flags.is_empty()).then_some((&self.socket, flags))
    }

    pub(super) fn service(&mut self, flags: PollFlags) {
        if matches!(self.phase, Phase::Connecting(_)) {
            self.phase = match self.socket.take_error() {
                Ok(None) => Phase::Confirm,
                Ok(Some(_)) | Err(_) => Phase::Aborting,
            };
            return;
        }
        let closed = PollFlags::ERR | PollFlags::HUP;
        if flags.intersects(PollFlags::OUT | closed)
            && self.output.service(&mut self.socket).is_err()
        {
            self.phase = Phase::Aborting;
            return;
        }
        if flags.intersects(PollFlags::IN | closed) && self.can_read() {
            let mut buffer = [0; MAX_PAYLOAD];
            match self.socket.read(&mut buffer) {
                Ok(0) => self.input = Input::Eof,
                Ok(n) => self.input = Input::Data(buffer[..n].to_vec()),
                Err(e) if retry(&e) => {}
                Err(_) => self.phase = Phase::Aborting,
            }
        }
    }

    pub(super) fn has_output(&self) -> bool {
        matches!(
            self.phase,
            Phase::Open(_) | Phase::Grant | Phase::Confirm | Phase::Aborting
        ) || self.output.credits > 0
            || matches!(self.input, Input::Data(_))
            || (matches!(self.input, Input::Eof) && self.in_flight == 0)
    }

    // A transport failure ends the relay. A socket failure only closes this stream.
    pub(super) fn flush(&mut self, channel: &mut Channel, id: u32) -> io::Result<bool> {
        match self.phase {
            Phase::Grant => {
                // The guest must finish its own handshake before any banner
                // from a server can arrive on the data stream.
                if Packet::Connected.send(channel, id)? {
                    self.phase = Phase::AwaitingPeer;
                }
            }
            Phase::Open(port) => {
                if Packet::Open(port).send(channel, id)? {
                    self.phase = Phase::AwaitingPeer;
                }
            }
            Phase::AwaitingPeer => {}
            Phase::Connecting(deadline) => {
                if Instant::now() >= deadline {
                    self.phase = Phase::Aborting;
                }
            }
            Phase::Confirm => {
                if Packet::Connected.send(channel, id)? {
                    self.phase = Phase::Active;
                }
            }
            Phase::Aborting => return Packet::Close.send(channel, id),
            Phase::Active => {
                if self.output.credits > 0 {
                    if !Packet::Credit(self.output.credits).send(channel, id)? {
                        return Ok(false);
                    }
                    self.output.credits = 0;
                }
                match &self.input {
                    Input::Data(data) if Packet::Data(data).send(channel, id)? => {
                        self.in_flight += 1;
                        self.input = Input::Readable;
                    }
                    // End can cross a half-close, never an unacknowledged data frame.
                    Input::Eof if self.in_flight == 0 && Packet::End.send(channel, id)? => {
                        self.input = Input::Ended
                    }
                    _ => {}
                }
                return Ok(matches!(self.input, Input::Ended) && self.output.ended);
            }
        }
        Ok(false)
    }
}
