//! One guest process per requested listener, connecting stream or bound
//! datagram socket. All addresses, permissions and descriptors belong to
//! guest Linux. The supervisor can cancel even a blocked name lookup or bind.
use crate::socket_frame::Packet;
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{OFlags, fcntl_setfl};
use rustix::io::{Errno, read, write};
use rustix::net::{
    self, AddressFamily, RecvFlags, SendFlags, Shutdown, SocketAddrAny, SocketAddrUnix,
    SocketFlags, SocketType,
};
use rustix::stdio::{stdin, stdout};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::process::ExitCode;

const MAX_PEERS: usize = 16;
const WINDOW: usize = 256 * 1024;
const MAX_PACKETS: usize = 64;
const CHUNK: usize = 16 * 1024;
const FLAGS: SocketFlags = SocketFlags::NONBLOCK.union(SocketFlags::CLOEXEC);

fn address(unix: bool, value: &str) -> Result<SocketAddrAny, Errno> {
    if unix {
        if value.is_empty() {
            return Err(Errno::INVAL);
        }
        SocketAddrUnix::new(value).map(Into::into)
    } else {
        value
            .parse::<SocketAddr>()
            .map(Into::into)
            .map_err(|_| Errno::INVAL)
    }
}

fn display(addr: SocketAddrAny) -> Result<String, Errno> {
    if addr.address_family() == AddressFamily::UNIX {
        let addr = SocketAddrUnix::try_from(addr)?;
        return std::str::from_utf8(addr.path_bytes().unwrap_or_default())
            .map(str::to_owned)
            .map_err(|_| Errno::ILSEQ);
    }
    Ok(SocketAddr::try_from(addr)?.to_string())
}

#[derive(Default)]
struct Stream {
    bytes: VecDeque<u8>,
    eof: bool,
    finish: bool,
    sent: bool,
}

struct Datagram {
    unix: bool,
    packets: VecDeque<(SocketAddrAny, Vec<u8>)>,
    queued: usize,
}

enum Kind {
    Connecting,
    Listener,
    Stream(Stream),
    Datagram(Datagram),
}

struct Socket {
    fd: OwnedFd,
    kind: Kind,
}

impl Socket {
    fn open(mut args: impl Iterator<Item = OsString>) -> Result<Self, Errno> {
        let action = args.next().ok_or(Errno::INVAL)?;
        let kind = args.next().ok_or(Errno::INVAL)?;
        let path = args.next().ok_or(Errno::INVAL)?;
        if args.next().is_some() {
            return Err(Errno::INVAL);
        }
        let (unix, ty) = match kind.to_str() {
            Some("tcp") => (false, SocketType::STREAM),
            Some("unix") => (true, SocketType::STREAM),
            Some("udp") => (false, SocketType::DGRAM),
            Some("unixgram") => (true, SocketType::DGRAM),
            _ => return Err(Errno::INVAL),
        };
        let addr = address(unix, path.to_str().ok_or(Errno::ILSEQ)?)?;
        let fd = net::socket_with(addr.address_family(), ty, FLAGS, None)?;
        let kind = match action.to_str() {
            Some("connect") if ty == SocketType::STREAM => match net::connect(&fd, &addr) {
                Ok(()) => Kind::Stream(Stream::default()),
                Err(Errno::INPROGRESS) => Kind::Connecting,
                Err(error) => return Err(error),
            },
            Some("listen") if ty == SocketType::STREAM => {
                net::bind(&fd, &addr)?;
                net::listen(&fd, MAX_PEERS as i32)?;
                Kind::Listener
            }
            Some("bind") if ty == SocketType::DGRAM => {
                net::bind(&fd, &addr)?;
                Kind::Datagram(Datagram {
                    unix,
                    packets: VecDeque::new(),
                    queued: 0,
                })
            }
            _ => return Err(Errno::INVAL),
        };
        Ok(Self { fd, kind })
    }

    fn interest(&self, can_accept: bool) -> PollFlags {
        let mut flags = PollFlags::empty();
        match &self.kind {
            Kind::Connecting => flags.insert(PollFlags::OUT),
            Kind::Listener if can_accept => flags.insert(PollFlags::IN),
            Kind::Listener => (),
            Kind::Stream(stream) => {
                if !stream.eof {
                    flags.insert(PollFlags::IN);
                }
                if !stream.bytes.is_empty() {
                    flags.insert(PollFlags::OUT);
                }
            }
            Kind::Datagram(queue) => {
                flags.insert(PollFlags::IN);
                if !queue.packets.is_empty() {
                    flags.insert(PollFlags::OUT);
                }
            }
        }
        flags
    }
}

enum Step {
    Wait,
    Send(Packet),
    Accept(OwnedFd, String),
    Done,
}

impl Stream {
    fn shutdown(&mut self, fd: &OwnedFd, id: u32, how: u8) -> Result<Step, Errno> {
        let notify = how != 1 && !self.eof;
        if notify {
            net::shutdown(fd, Shutdown::Read)?;
            self.eof = true;
        }
        if how != 0 {
            self.finish = true;
        }
        // A half-close must follow every pending write, even if Linux
        // accepted only a prefix of the preceding input frame.
        if self.finish && !self.sent && self.bytes.is_empty() {
            net::shutdown(fd, Shutdown::Write)?;
            self.sent = true;
        }
        if notify {
            return Ok(Step::Send(Packet::Eof(id)));
        }
        Ok(Step::Wait)
    }

    fn ready(
        &mut self,
        fd: &OwnedFd,
        id: u32,
        ready: PollFlags,
        buf: &mut [u8],
    ) -> Result<Step, Errno> {
        let error = PollFlags::ERR | PollFlags::HUP;
        if ready.intersects(PollFlags::OUT | error) && !self.bytes.is_empty() {
            match net::send(fd, self.bytes.as_slices().0, SendFlags::NOSIGNAL) {
                Ok(0) => return Err(Errno::PIPE),
                Ok(n) => {
                    self.bytes.drain(..n);
                }
                Err(Errno::AGAIN | Errno::INTR) => (),
                Err(e) => return Err(e),
            }
            if self.bytes.is_empty() && self.finish {
                self.shutdown(fd, id, 1)?;
            }
        }
        if !self.eof && ready.intersects(PollFlags::IN | error) {
            match net::recv(fd, &mut buf[..CHUNK], RecvFlags::empty()) {
                Ok((0, _)) => {
                    self.eof = true;
                    return Ok(Step::Send(Packet::Eof(id)));
                }
                Ok((n, _)) => return Ok(Step::Send(Packet::Data(id, buf[..n].to_vec()))),
                Err(Errno::AGAIN | Errno::INTR) => (),
                Err(e) => return Err(e),
            }
        }
        Ok(Step::Wait)
    }
}

impl Datagram {
    fn queue(&mut self, address_text: &str, data: Vec<u8>) -> Result<Step, Errno> {
        if self.packets.len() >= MAX_PACKETS || self.queued + data.len() > WINDOW {
            return Err(Errno::NOBUFS);
        }
        let target = address(self.unix, address_text)?;
        self.queued += data.len();
        self.packets.push_back((target, data));
        Ok(Step::Wait)
    }

    fn ready(&mut self, fd: &OwnedFd, ready: PollFlags, buf: &mut [u8]) -> Result<Step, Errno> {
        if ready.contains(PollFlags::OUT)
            && let Some((target, data)) = self.packets.front()
        {
            match net::sendto(fd, data, SendFlags::NOSIGNAL, target) {
                Ok(n) if n == data.len() => {
                    self.queued -= n;
                    self.packets.pop_front();
                }
                Ok(_) => return Err(Errno::MSGSIZE),
                Err(Errno::AGAIN | Errno::INTR) => (),
                Err(e) => return Err(e),
            }
        }
        if ready.intersects(PollFlags::IN | PollFlags::ERR) {
            // MSG_TRUNC reports an oversized Unix datagram. Never deliver a
            // truncated prefix as a successful datagram, or treat zero as EOF.
            match net::recvfrom(fd, &mut *buf, RecvFlags::TRUNC) {
                Ok((n, total, peer)) if n == total => {
                    let peer = peer.map(display).transpose()?.unwrap_or_default();
                    return Ok(Step::Send(Packet::Datagram(peer, buf[..n].to_vec())));
                }
                Ok(_) => return Err(Errno::MSGSIZE),
                Err(Errno::AGAIN | Errno::INTR) => (),
                Err(e) => return Err(e),
            }
        }
        Ok(Step::Wait)
    }
}

impl Socket {
    fn command(&mut self, id: u32, packet: Packet) -> Result<Step, Errno> {
        match (&mut self.kind, packet) {
            (_, Packet::Close(_)) => Ok(Step::Done),
            (Kind::Stream(stream), Packet::Data(_, data)) => {
                if stream.finish {
                    return Err(Errno::PIPE);
                }
                if stream.bytes.len() + data.len() > WINDOW {
                    return Err(Errno::NOBUFS);
                }
                stream.bytes.extend(data);
                Ok(Step::Wait)
            }
            (Kind::Stream(stream), Packet::Eof(_)) => stream.shutdown(&self.fd, id, 1),
            (Kind::Stream(stream), Packet::Shutdown(_, how)) => stream.shutdown(&self.fd, id, how),
            (Kind::Datagram(queue), Packet::Datagram(target, data)) => queue.queue(&target, data),
            _ => Err(Errno::INVAL),
        }
    }

    fn ready(&mut self, id: u32, flags: PollFlags, buf: &mut [u8]) -> Result<Step, Errno> {
        if flags.contains(PollFlags::NVAL) {
            return Err(Errno::BADF);
        }
        match &mut self.kind {
            Kind::Connecting => {
                net::sockopt::socket_error(&self.fd)??;
                let local = display(net::getsockname(&self.fd)?)?;
                self.kind = Kind::Stream(Stream::default());
                Ok(Step::Send(Packet::Ready(local)))
            }
            Kind::Listener => match net::acceptfrom_with(&self.fd, FLAGS) {
                Ok((fd, peer)) => Ok(Step::Accept(
                    fd,
                    peer.map(display).transpose()?.unwrap_or_default(),
                )),
                Err(Errno::AGAIN | Errno::INTR | Errno::CONNABORTED) => Ok(Step::Wait),
                Err(e) => Err(e),
            },
            Kind::Stream(stream) => stream.ready(&self.fd, id, flags, buf),
            Kind::Datagram(queue) => queue.ready(&self.fd, flags, buf),
        }
    }
}

// Keep control pipe failures separate from per-socket Linux errors. An
// accepted stream may fail without stopping its siblings or the listener.
struct Helper {
    next: u32,
    sockets: BTreeMap<u32, Socket>,
    outgoing: VecDeque<u8>,
}

impl Helper {
    fn emit(&mut self, packet: Packet) -> io::Result<()> {
        self.outgoing.extend(packet.encode()?);
        Ok(())
    }

    fn close(&mut self, id: u32, error: Option<Errno>) -> io::Result<()> {
        if id == 0 {
            self.sockets.clear();
        } else {
            self.sockets.remove(&id);
        }
        self.emit(Packet::Closed(id, error.map_or(0, Errno::raw_os_error)))
    }

    fn step(&mut self, id: u32, result: Result<Step, Errno>) -> io::Result<()> {
        match result {
            Ok(Step::Wait) => (),
            Ok(Step::Send(packet)) => self.emit(packet)?,
            Ok(Step::Accept(fd, peer)) => {
                let key = self.next;
                let Some(next) = self.next.checked_add(1) else {
                    return self.close(0, Some(Errno::OVERFLOW));
                };
                self.next = next;
                self.sockets.insert(
                    key,
                    Socket {
                        fd,
                        kind: Kind::Stream(Stream::default()),
                    },
                );
                self.emit(Packet::Accepted(key, peer))?;
            }
            Ok(Step::Done) => return self.close(id, None),
            Err(error) => return self.close(id, Some(error)),
        }
        if let Some(Socket {
            kind: Kind::Stream(stream),
            ..
        }) = self.sockets.get(&id)
            && stream.eof
            && stream.sent
        {
            self.close(id, None)?;
        }
        Ok(())
    }

    fn commands(&mut self, incoming: &mut Vec<u8>) -> io::Result<()> {
        while !self.sockets.is_empty() && self.outgoing.len() < WINDOW {
            let Some(packet) = Packet::take(incoming)? else {
                break;
            };
            let id = match packet {
                Packet::Data(id, _)
                | Packet::Eof(id)
                | Packet::Shutdown(id, _)
                | Packet::Close(id) => id,
                Packet::Datagram(..) => 0,
                _ => return Err(io::ErrorKind::InvalidData.into()),
            };
            // A write may race the last read or a peer reset. Never reassign
            // an old ID to a new accept.
            if let Some(socket) = self.sockets.get_mut(&id) {
                let step = socket.command(id, packet);
                self.step(id, step)?;
            }
        }
        Ok(())
    }

    fn run(&mut self) -> io::Result<()> {
        let mut incoming = Vec::new();
        let mut buf = vec![0u8; 65535];
        let input = stdin();
        let output = stdout();
        fcntl_setfl(input, OFlags::NONBLOCK)?;
        fcntl_setfl(output, OFlags::NONBLOCK)?;
        loop {
            self.commands(&mut incoming)?;
            if self.sockets.is_empty() && self.outgoing.is_empty() {
                return Ok(());
            }
            let active = !self.sockets.is_empty() && self.outgoing.len() < WINDOW;
            let mut fds = Vec::with_capacity(2 + self.sockets.len());
            let mut ids = Vec::with_capacity(self.sockets.len());
            fds.push(PollFd::new(
                &output,
                if self.outgoing.is_empty() {
                    PollFlags::empty()
                } else {
                    PollFlags::OUT
                },
            ));
            if active {
                fds.push(PollFd::new(&input, PollFlags::IN));
                for (&id, socket) in &self.sockets {
                    let interest = socket.interest(self.sockets.len() <= MAX_PEERS);
                    if !interest.is_empty() {
                        fds.push(PollFd::new(&socket.fd, interest));
                        ids.push(id);
                    }
                }
            }
            match poll(&mut fds, None) {
                Ok(_) => (),
                Err(Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
            let ready = fds.into_iter().map(|fd| fd.revents()).collect::<Vec<_>>();
            if ready[0].intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL) {
                return Ok(());
            }
            if ready[0].contains(PollFlags::OUT) {
                match write(output, self.outgoing.as_slices().0) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(n) => {
                        self.outgoing.drain(..n);
                    }
                    Err(Errno::INTR | Errno::AGAIN) => (),
                    Err(error) => return Err(error.into()),
                }
            }
            if !active {
                continue;
            }
            if !ready[1].is_empty() {
                match read(input, &mut buf[..CHUNK]) {
                    Ok(0) => return Ok(()),
                    Ok(n) => incoming.extend_from_slice(&buf[..n]),
                    Err(Errno::INTR | Errno::AGAIN) => (),
                    Err(error) => return Err(error.into()),
                }
            }
            // At most one read and one write per ready peer in each pass.
            for (id, &flags) in ids.into_iter().zip(&ready[2..]) {
                if !flags.is_empty()
                    && let Some(socket) = self.sockets.get_mut(&id)
                {
                    let step = socket.ready(id, flags, &mut buf);
                    self.step(id, step)?;
                }
            }
        }
    }
}

fn run(args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let mut helper = Helper {
        next: 1,
        sockets: BTreeMap::new(),
        outgoing: VecDeque::new(),
    };
    match Socket::open(args) {
        Ok(socket) => {
            if !matches!(socket.kind, Kind::Connecting) {
                match net::getsockname(&socket.fd).and_then(display) {
                    Ok(local) => helper.emit(Packet::Ready(local))?,
                    Err(error) => {
                        helper.close(0, Some(error))?;
                        return helper.run();
                    }
                }
            }
            helper.sockets.insert(0, socket);
        }
        Err(error) => helper.close(0, Some(error))?,
    }
    helper.run()
}

pub(crate) fn enter(args: impl Iterator<Item = OsString>) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(125),
    }
}
