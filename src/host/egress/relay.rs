//! A port mapping joins two ordinary sockets. This same code runs in the
//! launcher and guest init. Only the launcher may install an outbound
//! connector. Redirecting guest applications is a separate, guest-only role.
#[path = "channel.rs"]
mod channel;
#[path = "datagram.rs"]
pub(crate) mod datagram;
#[path = "handshake.rs"]
pub(crate) mod handshake;
use handshake::Handshake;
#[path = "stream.rs"]
mod stream;

pub(crate) use channel::Channel;
use channel::{CAPACITY, Packet};
use datagram::Datagrams;
pub(crate) use datagram::{RedirectUdp, UdpQueue};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};
use stream::Stream;

// Fit a whole window, including the framing, into the 16 receive pages
// Linux can post to the virtual port between guest polls.
pub(super) const WINDOW: u8 = 4;
pub(super) const DATA_FRAME: usize = 16 * 1024;

// Idle streams hold no payloads. Each side can queue at most WINDOW
// received frames and one unsent frame per stream (under 20 MiB total
// at 256 busy streams). Leave room for shares and other services.
const MAX_STREAMS: usize = 256;
const MAX_DIALS: usize = 16;
const BATCH: usize = 64;
const HOST_BIT: u32 = 1 << 31;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    Host,
    Guest,
}

impl Side {
    fn first_id(self) -> u32 {
        match self {
            Self::Host => HOST_BIT | 1,
            Self::Guest => 1,
        }
    }

    fn owns(self, id: u32) -> bool {
        let origin = if id & HOST_BIT == 0 {
            Self::Guest
        } else {
            Self::Host
        };
        self == origin
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Protocol {
    Tcp,
    Udp,
}

pub(crate) trait Gateway: Send {
    fn resolve(&mut self, query: &[u8]) -> Option<Vec<u8>>;
    fn start(&self, target: SocketAddrV4) -> io::Result<Pending>;
    fn send_udp(&mut self, id: u32, target: SocketAddrV4, data: &[u8]);
    fn collect_udp(&mut self, buffer: &mut [u8], packets: &mut UdpQueue);
    fn poll_udp<'a>(&'a self, fds: &mut Vec<PollFd<'a>>, receive: bool);
    fn udp_deadline(&self) -> Option<Instant>;
}

pub(crate) struct Pending<T = TcpStream> {
    pub(crate) ready: UnixStream,
    pub(crate) result: Receiver<io::Result<T>>,
}

// A queued connection keeps a listener readable when accept runs out of
// descriptors. Leave it in the kernel backlog and poll only existing streams
// until the next retry. Another thread (e.g. a share) can release a descriptor
// without waking this relay.
#[derive(Default)]
struct Acceptor {
    retry: Option<Instant>,
}

impl Acceptor {
    fn accept(&mut self, listener: &TcpListener) -> io::Result<Option<TcpStream>> {
        if self.retry.is_some() {
            return Ok(None);
        }
        match super::tcp::accept(listener) {
            Err(e) if matches!(Errno::from_io_error(&e), Some(Errno::MFILE | Errno::NFILE)) => {
                self.retry = Some(Instant::now() + Duration::from_millis(100));
                Ok(None)
            }
            result => result,
        }
    }
}

pub(crate) struct Relay {
    pub(crate) redirect: Option<Handshake>,
    pub(crate) gateway: Option<Box<dyn Gateway>>,
    dialing: BTreeMap<u32, (Pending, bool)>,
    side: Side,
    pub(super) stream_limit: usize,
    acceptor: Acceptor,
    next: u32,
    listeners: Vec<(TcpListener, u16)>,
    targets: BTreeMap<u16, SocketAddr>,
    streams: BTreeMap<u32, Stream>,
    resume: Option<u32>,
    datagram_turn: bool,
    refused: VecDeque<u32>,
    datagrams: Datagrams,
}

impl Relay {
    pub(crate) fn new(side: Side) -> Self {
        use rustix::process::{Resource, getrlimit};
        let stream_limit = getrlimit(Resource::Nofile)
            .current
            .map_or(MAX_STREAMS, |soft| {
                (soft / 4).clamp(64, MAX_STREAMS as u64) as usize
            });
        Self {
            side,
            stream_limit,
            acceptor: Acceptor::default(),
            redirect: None,
            gateway: None,
            dialing: BTreeMap::new(),
            next: side.first_id(),
            listeners: Vec::new(),
            targets: BTreeMap::new(),
            streams: BTreeMap::new(),
            resume: None,
            datagram_turn: false,
            refused: VecDeque::new(),
            datagrams: Datagrams::new(side),
        }
    }

    pub(crate) fn listen(
        &mut self,
        protocol: Protocol,
        port: u16,
        addr: SocketAddr,
    ) -> io::Result<SocketAddr> {
        match protocol {
            Protocol::Tcp => {
                let listener = TcpListener::bind(addr)?;
                listener.set_nonblocking(true)?;
                let bound = listener.local_addr()?;
                self.listeners.push((listener, port));
                Ok(bound)
            }
            Protocol::Udp => {
                let socket = UdpSocket::bind(addr)?;
                socket.set_nonblocking(true)?;
                let bound = socket.local_addr()?;
                self.datagrams.publish(port, socket);
                Ok(bound)
            }
        }
    }

    pub(crate) fn target(&mut self, protocol: Protocol, port: u16, addr: SocketAddr) {
        match protocol {
            Protocol::Tcp => {
                self.targets.insert(port, addr);
            }
            Protocol::Udp => self.datagrams.target(port, addr),
        }
    }

    #[allow(dead_code)] // Only guest init registers a transparent receiver.
    pub(crate) fn redirect_udp(&mut self, redirect: Box<dyn RedirectUdp>) {
        self.datagrams.redirect = Some(redirect);
    }

    fn accept(&mut self, index: usize) -> io::Result<()> {
        let (listener, port) = &self.listeners[index];
        for _ in 0..BATCH {
            if !self.can_accept() {
                break;
            }
            let Some(peer) = self.acceptor.accept(listener)? else {
                break;
            };
            let id = self.next;
            self.next = id.wrapping_add(1);
            self.streams.insert(id, Stream::accepted(peer, *port));
        }
        Ok(())
    }

    fn capacity(&self) -> usize {
        self.stream_limit.saturating_sub(
            self.streams.len()
                + self.dialing.len()
                + self.redirect.as_ref().map_or(0, Handshake::len),
        )
    }

    fn can_accept(&self) -> bool {
        self.next != 0 && self.side.owns(self.next) && self.capacity() > 0
    }

    fn receive(&mut self, id: u32, packet: Packet<'_>) {
        match packet {
            // Port zero never identifies a user-specified mapping. Only the
            // launcher can answer a query, and no DNS wire data leaves it.
            Packet::Datagram(0, query) if self.side == Side::Host && !self.side.owns(id) => {
                if let Some(gateway) = &mut self.gateway {
                    // Empty replies retire a malformed question in guest init
                    // without forwarding its contents or sending a UDP reply.
                    let reply = if query.len() <= 512 {
                        gateway.resolve(query)
                    } else {
                        None
                    };
                    self.datagrams.reply(id, reply.unwrap_or_default());
                }
            }
            Packet::Datagram(port, bytes) => self.datagrams.receive(id, port, bytes),
            Packet::Udp(target, bytes) => {
                // Dynamic UDP IDs belong to the guest. They never select a
                // fixed port mapping, DNS transaction or TCP connection.
                if Side::Guest.owns(id) {
                    match self.side {
                        Side::Host => {
                            if let Some(gateway) = &mut self.gateway {
                                gateway.send_udp(id, target, bytes);
                            }
                        }
                        Side::Guest => self.datagrams.deliver(id, target, bytes),
                    }
                }
            }
            Packet::Connect(target) => {
                if self.side.owns(id)
                    || self.streams.contains_key(&id)
                    || self.dialing.contains_key(&id)
                {
                    return;
                }
                if self.side == Side::Host
                    && self.dialing.len() < MAX_DIALS
                    && self.capacity() > 0
                    && let Some(gateway) = &self.gateway
                    && let Ok(job) = gateway.start(target)
                {
                    self.dialing.insert(id, (job, false));
                } else {
                    self.refused.push_back(id);
                }
            }
            Packet::Open(port) => {
                if self.side.owns(id)
                    || self.streams.contains_key(&id)
                    || self.dialing.contains_key(&id)
                {
                    return;
                }
                if self.capacity() > 0
                    && let Some(&target) = self.targets.get(&port)
                    && let Ok(stream) = Stream::dial(target)
                {
                    self.streams.insert(id, stream);
                } else {
                    self.refused.push_back(id);
                }
            }
            Packet::Close => {
                self.streams.remove(&id);
                // Keep a cancelled job counted until its thread actually exits.
                if let Some((_, cancelled)) = self.dialing.get_mut(&id) {
                    *cancelled = true;
                }
            }
            // Late credits and data may cross a close in the other direction.
            packet => {
                if let Some(stream) = self.streams.get_mut(&id) {
                    stream.receive(packet);
                }
            }
        }
    }

    pub(crate) fn serve(mut self, mut channel: Channel) -> io::Result<()> {
        let mut buffer = Box::new([0; CAPACITY]);
        loop {
            channel.flush_pending()?;
            for _ in self.refused.len()..BATCH {
                let Some(frame) = channel.try_receive(&mut buffer)? else {
                    break;
                };
                let (id, packet) = channel::decode(frame)?;
                if let Some(handshake) = &mut self.redirect
                    && handshake.answer(id, &packet)?
                {
                    continue;
                }
                self.receive(id, packet);
            }
            if self.acceptor.retry.is_some_and(|t| Instant::now() >= t) {
                self.acceptor.retry = None;
            }
            let capacity = self.capacity();
            if let Some(handshake) = &mut self.redirect {
                handshake.service(
                    &mut channel,
                    &mut self.streams,
                    &mut self.next,
                    capacity,
                    &mut self.refused,
                    &mut self.acceptor,
                )?;
            }
            while let Some(&id) = self.refused.front() {
                if !Packet::Close.send(&mut channel, id)? {
                    break;
                }
                self.refused.pop_front();
            }
            self.flush_output(&mut channel, &mut buffer[..])?;
            self.wait(&channel, &mut buffer[..])?;
        }
    }

    fn flush_output(&mut self, channel: &mut Channel, buffer: &mut [u8]) -> io::Result<()> {
        // Busy TCP streams can fill every write opportunity. After TCP makes
        // progress give one queued datagram (including DNS) the next slot.
        // A partial frame may take several polls, so only yield on success.
        if self.datagram_turn && self.datagrams.flush_one(channel)? {
            self.datagram_turn = false;
        }
        // Give the first blocked stream priority next time space opens up.
        // Still visit all streams so connect deadlines continue to expire.
        let start = self.resume.take().unwrap_or(1);
        let mut finished = Vec::new();
        for range in [start..=u32::MAX, 0..=start - 1] {
            for (&id, stream) in self.streams.range_mut(range) {
                let queued = !self.datagram_turn && stream.has_output();
                if stream.flush(channel, id)? {
                    finished.push(id);
                } else if stream.has_output() {
                    self.resume.get_or_insert(id);
                    continue;
                }
                self.datagram_turn |= queued;
            }
        }
        for id in finished {
            self.streams.remove(&id);
        }
        self.datagrams.pump(channel, buffer)
    }

    fn wait(&mut self, channel: &Channel, buffer: &mut [u8]) -> io::Result<()> {
        let mut interest = PollFlags::empty();
        if self.refused.len() < BATCH {
            interest |= PollFlags::IN;
        }
        if channel.has_pending()
            || !self.refused.is_empty()
            || self.streams.values().any(Stream::has_output)
            || self.datagrams.has_pending()
            || self.redirect.as_ref().is_some_and(Handshake::has_output)
        {
            interest |= PollFlags::OUT;
        }
        let mut fds = vec![PollFd::new(channel, interest)];
        if self.acceptor.retry.is_none() && self.can_accept() {
            fds.extend(
                self.listeners
                    .iter()
                    .map(|(fd, _)| PollFd::new(fd, PollFlags::IN)),
            );
        }
        let dial_start = fds.len();
        for (job, _) in self.dialing.values() {
            fds.push(PollFd::new(&job.ready, PollFlags::IN));
        }
        let start = fds.len();
        let mut ids = Vec::new();
        for (&id, stream) in &self.streams {
            if let Some((socket, flags)) = stream.interest() {
                ids.push(id);
                fds.push(PollFd::new(socket, flags));
            }
        }
        self.datagrams.poll_fds(&mut fds);
        // A TCP wakeup must not cause a receive syscall on every idle UDP
        // socket or the guest's packet queue.
        let udp_start = fds.len();
        let udp_deadline = if let Some(gateway) = &self.gateway {
            gateway.poll_udp(&mut fds, !self.datagrams.udp.full());
            gateway.udp_deadline()
        } else {
            self.datagrams.poll_udp(&mut fds);
            self.datagrams.udp_deadline()
        };
        let udp_fds = udp_start..fds.len();
        if let Some(handshake) = &self.redirect
            && self.acceptor.retry.is_none()
        {
            fds.push(PollFd::new(handshake.redirect.listener(), PollFlags::IN));
            if self.can_accept() && handshake.dial_slots() > 0 {
                fds.push(PollFd::from_borrowed_fd(
                    handshake.redirect.queue(),
                    PollFlags::IN,
                ));
            }
        }
        let timeout = self
            .streams
            .values()
            .filter_map(Stream::deadline)
            .chain(self.datagrams.deadline())
            .chain(udp_deadline)
            .chain(self.redirect.as_ref().and_then(Handshake::deadline))
            .chain(self.acceptor.retry)
            .min()
            .map(|deadline| {
                let left = deadline.saturating_duration_since(Instant::now());
                Timespec {
                    tv_sec: left.as_secs() as _,
                    tv_nsec: left.subsec_nanos().into(),
                }
            });
        match poll(&mut fds, timeout.as_ref()) {
            Ok(_) => {}
            Err(Errno::INTR) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        let completed: Vec<_> = self
            .dialing
            .keys()
            .zip(&fds[dial_start..start])
            .filter_map(|(&id, fd)| (!fd.revents().is_empty()).then_some(id))
            .collect();
        let listeners: Vec<_> = fds[1..dial_start]
            .iter()
            .enumerate()
            .filter_map(|(i, fd)| fd.revents().contains(PollFlags::IN).then_some(i))
            .collect();
        let ready: Vec<_> = ids
            .into_iter()
            .zip(fds[start..].iter().map(PollFd::revents))
            .filter(|(_, flags)| !flags.is_empty())
            .collect();
        if fds[udp_fds].iter().any(|fd| !fd.revents().is_empty())
            || udp_deadline.is_some_and(|deadline| deadline <= Instant::now())
        {
            if let Some(gateway) = &mut self.gateway {
                gateway.collect_udp(buffer, &mut self.datagrams.udp);
            } else {
                self.datagrams.collect_udp();
            }
        }
        for id in completed {
            let Some((job, false)) = self.dialing.remove(&id) else {
                continue;
            };
            match job.result.try_recv() {
                Ok(Ok(socket)) => {
                    self.streams.insert(id, Stream::granted(socket));
                }
                Ok(Err(_)) | Err(_) => self.refused.push_back(id),
            }
        }
        for index in listeners {
            self.accept(index)?;
        }
        for (id, flags) in ready {
            if let Some(stream) = self.streams.get_mut(&id) {
                stream.service(flags);
            }
        }
        Ok(())
    }
}

// Fixed mappings never disclose the host endpoint in the initramfs.
// The guest receives an enable bit, never the list of allowed destinations.
pub(crate) const TCP_TARGET: u8 = 1;
pub(crate) const TCP_LISTEN: u8 = 2;
pub(crate) const UDP_TARGET: u8 = 3;
pub(crate) const UDP_LISTEN: u8 = 4;
pub(crate) const OUTBOUND: u8 = 5;

#[test]
fn only_declared_tcp_destinations_can_be_opened() -> io::Result<()> {
    let mut host = Relay::new(Side::Host);
    let destination = TcpListener::bind(("127.0.0.1", 0))?;
    destination.set_nonblocking(true)?;
    host.target(Protocol::Tcp, 80, destination.local_addr()?);
    host.receive(1, Packet::Open(81));
    host.receive(HOST_BIT | 1, Packet::Open(80));
    assert!(host.streams.is_empty());
    assert_eq!(host.refused, [1]);
    assert_eq!(
        destination.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    host.receive(2, Packet::Open(80));
    assert!(host.streams.contains_key(&2));
    host.receive(2, Packet::Close);
    assert!(host.streams.is_empty());
    Ok(())
}

#[cfg(test)]
#[path = "relay/test.rs"]
mod test;
