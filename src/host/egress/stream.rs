//! One outstanding data frame per direction. Credit is returned only after
//! the receiving TCP socket has accepted every byte, including short writes.
use super::channel::{Channel, MAX_PAYLOAD, Packet};
use rustix::event::PollFlags;
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketType, connect};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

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
    AwaitingCredit,
    Eof,
    Ended,
}

enum Output {
    Idle,
    Writing(Vec<u8>, usize),
    Credit,
    Ended,
}

pub(super) struct Stream {
    socket: TcpStream,
    phase: Phase,
    input: Input,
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
            output: Output::Idle,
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
            Packet::Data(bytes) if matches!(self.output, Output::Idle) => {
                self.output = Output::Writing(bytes.to_vec(), 0);
            }
            Packet::Credit if matches!(self.input, Input::AwaitingCredit) => {
                self.input = Input::Readable;
            }
            Packet::End if matches!(self.output, Output::Idle) => {
                let _ = self.socket.shutdown(Shutdown::Write);
                self.output = Output::Ended;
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

    pub(super) fn interest(&self) -> Option<(&TcpStream, PollFlags)> {
        let mut flags = PollFlags::empty();
        match self.phase {
            Phase::Connecting(_) => flags = PollFlags::OUT,
            Phase::Active => {
                if matches!(self.input, Input::Readable) {
                    flags |= PollFlags::IN;
                }
                if matches!(self.output, Output::Writing(..)) {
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
            && let Output::Writing(data, offset) = &mut self.output
        {
            match self.socket.write(&data[*offset..]) {
                Ok(0) => self.phase = Phase::Aborting,
                Ok(n) => {
                    *offset += n;
                    if *offset == data.len() {
                        self.output = Output::Credit;
                    }
                }
                Err(e) if retry(&e) => {}
                Err(_) => self.phase = Phase::Aborting,
            }
        }
        if flags.intersects(PollFlags::IN | closed) && matches!(self.input, Input::Readable) {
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
        ) || matches!(self.output, Output::Credit)
            || matches!(self.input, Input::Data(_) | Input::Eof)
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
                if matches!(self.output, Output::Credit) && Packet::Credit.send(channel, id)? {
                    self.output = Output::Idle;
                }
                match &self.input {
                    Input::Data(data) if Packet::Data(data).send(channel, id)? => {
                        self.input = Input::AwaitingCredit;
                    }
                    Input::Eof if Packet::End.send(channel, id)? => self.input = Input::Ended,
                    _ => {}
                }
                return Ok(
                    matches!(self.input, Input::Ended) && matches!(self.output, Output::Ended)
                );
            }
        }
        Ok(false)
    }
}
