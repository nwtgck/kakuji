mod channel;

use std::collections::{BTreeMap, btree_map::Entry};
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs as _};
use std::os::unix::net::UnixDatagram;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;

use crate::network::{NetworkPolicy, NetworkTarget, is_reserved};

pub(crate) use channel::{Channel, MAX_PAYLOAD, MAX_STREAMS, PACKET_CAPACITY, Packet};

const MAX_DIALS: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_BATCH: usize = 64;

pub(super) fn open(policy: NetworkPolicy) -> io::Result<Channel> {
    let (launcher, worker) = Channel::pair()?;
    let broker = Broker::new(launcher, policy)?;
    std::thread::Builder::new()
        .name("kakuji-egress".into())
        .spawn(move || {
            if let Err(error) = broker.serve()
                && !matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                )
            {
                eprintln!("Kakuji network broker: {error}");
            }
        })?;
    Ok(worker)
}

type DialReply = (u32, io::Result<TcpStream>);

struct Broker {
    channel: Channel,
    policy: NetworkPolicy,
    streams: BTreeMap<u32, Stream>,
    replies: mpsc::Receiver<DialReply>,
    reply: mpsc::Sender<DialReply>,
    wake: UnixDatagram,
    notify: Arc<UnixDatagram>,
    dialing: usize,
}

impl Broker {
    fn new(channel: Channel, policy: NetworkPolicy) -> io::Result<Self> {
        let (reply, replies) = mpsc::channel();
        let (wake, notify) = UnixDatagram::pair()?;
        wake.set_nonblocking(true)?;
        notify.set_nonblocking(true)?;
        Ok(Self {
            channel,
            policy,
            streams: BTreeMap::new(),
            replies,
            reply,
            wake,
            notify: Arc::new(notify),
            dialing: 0,
        })
    }

    fn serve(mut self) -> io::Result<()> {
        let mut buffer = [0; PACKET_CAPACITY];
        loop {
            self.channel.flush_pending()?;
            for _ in 0..IO_BATCH {
                let Some(packet) = self.channel.try_receive(&mut buffer)? else {
                    break;
                };
                self.receive(packet)?;
            }
            while self.wake.recv(&mut [0]).is_ok() {}
            for (id, result) in self.replies.try_iter() {
                self.dialing -= 1;
                if let Some(stream) = self.streams.get_mut(&id) {
                    stream.connected(result);
                }
            }
            for (&id, stream) in &mut self.streams {
                stream.flush(&mut self.channel, id)?;
            }

            let mut interest = PollFlags::IN;
            if self.channel.has_pending() || self.streams.values().any(Stream::has_output) {
                interest |= PollFlags::OUT;
            }
            let mut poll_fds = vec![
                PollFd::new(&self.channel, interest),
                PollFd::new(&self.wake, PollFlags::IN),
            ];
            let mut ids = Vec::new();
            for (&id, stream) in &self.streams {
                if let Some(peer) = &stream.peer {
                    let interest = stream.interest();
                    if !interest.is_empty() {
                        ids.push(id);
                        poll_fds.push(PollFd::new(peer, interest));
                    }
                }
            }
            match poll(&mut poll_fds, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
            // Extract readiness before mutating the streams whose FDs were polled.
            let ready: Vec<_> = ids
                .into_iter()
                .zip(poll_fds[2..].iter().map(PollFd::revents))
                .filter(|(_, events)| !events.is_empty())
                .collect();
            for (id, readiness) in ready {
                if let Some(stream) = self.streams.get_mut(&id) {
                    stream.service(readiness);
                }
            }
        }
    }

    fn receive(&mut self, packet: Packet<'_>) -> io::Result<()> {
        let id = packet.id();
        if let Packet::Open(_, destination) = packet {
            if self.streams.len() >= MAX_STREAMS {
                return Err(invalid_packet());
            }
            let Entry::Vacant(entry) = self.streams.entry(id) else {
                return Err(invalid_packet());
            };
            let stream = entry.insert(Stream::default());
            if !self.policy.allows(destination) {
                stream.fail(13); // EACCES
            } else if self.dialing == MAX_DIALS {
                stream.fail(105); // ENOBUFS
            } else {
                let reply = self.reply.clone();
                let notify = self.notify.clone();
                let destination = NetworkTarget::from(destination);
                match std::thread::Builder::new()
                    .name("kakuji-dial".into())
                    .spawn(move || {
                        let result = match destination {
                            NetworkTarget::Name(name, port) => dial_name(&name, port),
                            NetworkTarget::Ip(socket) => {
                                dial(std::iter::once(SocketAddr::V4(socket)))
                            }
                        };
                        if reply.send((id, result)).is_ok() {
                            let _ = notify.send(&[1]);
                        }
                    }) {
                    Ok(_) => self.dialing += 1,
                    Err(error) => stream.fail(socket_errno(error)),
                }
            }
            return Ok(());
        }
        if matches!(packet, Packet::Close(_)) {
            self.streams.remove(&id);
            return Ok(());
        }
        let stream = self.streams.get_mut(&id).ok_or_else(invalid_packet)?;
        if stream.failed {
            // A queued data/credit packet can arrive before the worker sees the error.
            return Ok(());
        }
        match packet {
            Packet::Data(_, data)
                if stream.peer.is_some()
                    && stream.outgoing.is_none()
                    && !stream.ack
                    && !stream.end_write =>
            {
                stream.outgoing = Some((data.to_vec(), 0));
            }
            Packet::Credit(_) if stream.read_in_flight => stream.read_in_flight = false,
            Packet::End(_) if stream.peer.is_some() && !stream.end_write => {
                stream.end_write = true;
                stream.finish_writing();
            }
            _ => return Err(invalid_packet()),
        }
        Ok(())
    }
}

#[derive(Default)]
struct Stream {
    peer: Option<TcpStream>,
    status: Option<i32>,
    failed: bool,
    outgoing: Option<(Vec<u8>, usize)>,
    ack: bool,
    end_write: bool,
    write_finished: bool,
    incoming: Option<Vec<u8>>,
    read_in_flight: bool,
    read_eof: bool,
    send_eof: bool,
}

impl Stream {
    fn connected(&mut self, result: io::Result<TcpStream>) {
        match result {
            Ok(peer) => {
                self.peer = Some(peer);
                self.status = Some(0);
            }
            Err(error) => self.fail(socket_errno(error)),
        }
    }

    fn fail(&mut self, error: i32) {
        self.failed = true;
        self.peer = None;
        self.outgoing = None;
        self.status = Some(error);
    }

    fn has_output(&self) -> bool {
        self.status.is_some() || self.incoming.is_some() || self.ack || self.send_eof
    }

    fn interest(&self) -> PollFlags {
        let mut flags = PollFlags::empty();
        if self.incoming.is_none() && !self.read_in_flight && !self.read_eof {
            flags |= PollFlags::IN;
        }
        if self.outgoing.is_some() {
            flags |= PollFlags::OUT;
        }
        flags
    }

    fn flush(&mut self, channel: &mut Channel, id: u32) -> io::Result<()> {
        if let Some(error) = self.status {
            if !channel.try_send(Packet::Status(id, error))? {
                return Ok(());
            }
            self.status = None;
        }
        if self.ack {
            self.ack = !channel.try_send(Packet::Credit(id))?;
        }
        if let Some(data) = &self.incoming
            && channel.try_send(Packet::Data(id, data))?
        {
            self.incoming = None;
            self.read_in_flight = true;
        }
        if self.send_eof && self.incoming.is_none() {
            self.send_eof = !channel.try_send(Packet::End(id))?;
        }
        Ok(())
    }

    fn service(&mut self, flags: PollFlags) {
        let Some(peer) = self.peer.as_mut() else {
            return;
        };
        if flags.intersects(PollFlags::OUT | PollFlags::ERR | PollFlags::HUP)
            && let Some((data, offset)) = &mut self.outgoing
        {
            match peer.write(&data[*offset..]) {
                Ok(n) => {
                    *offset += n;
                    if *offset == data.len() {
                        self.outgoing = None;
                        self.ack = true;
                    }
                }
                Err(error) if retry(&error) => {}
                Err(error) => return self.fail(socket_errno(error)),
            }
        }
        if flags.intersects(PollFlags::IN | PollFlags::ERR | PollFlags::HUP)
            && self.incoming.is_none()
            && !self.read_in_flight
            && !self.read_eof
        {
            let mut data = [0; MAX_PAYLOAD];
            match peer.read(&mut data) {
                Ok(0) => {
                    self.read_eof = true;
                    self.send_eof = true;
                }
                Ok(n) => self.incoming = Some(data[..n].to_vec()),
                Err(error) if retry(&error) => {}
                Err(error) => return self.fail(socket_errno(error)),
            }
        }
        self.finish_writing();
    }

    fn finish_writing(&mut self) {
        if self.end_write
            && !self.write_finished
            && self.outgoing.is_none()
            && let Some(peer) = self.peer.as_ref()
        {
            let _ = peer.shutdown(Shutdown::Write);
            self.write_finished = true;
        }
    }
}

fn dial_name(name: &str, port: u16) -> io::Result<TcpStream> {
    // Keep host aliases such as localhost usable. Dotted DNS names are absolute.
    let query = if name.contains('.') {
        format!("{name}.")
    } else {
        name.to_owned()
    };
    let addresses = (query.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| Errno::HOSTUNREACH)?;
    dial(
        addresses.filter(|address| match address.ip().to_canonical() {
            IpAddr::V4(address) => {
                !is_reserved(address)
                    && !address.is_unspecified()
                    && !address.is_broadcast()
                    && !address.is_multicast()
            }
            IpAddr::V6(address) => !address.is_unspecified() && !address.is_multicast(),
        }),
    )
}

fn dial(addresses: impl Iterator<Item = SocketAddr>) -> io::Result<TcpStream> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let mut error = io::Error::from(Errno::HOSTUNREACH);
    for address in addresses.take(32) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match TcpStream::connect_timeout(&address, remaining) {
            Ok(peer) => {
                peer.set_nonblocking(true)?;
                peer.set_nodelay(true)?;
                return Ok(peer);
            }
            Err(failure) => error = failure,
        }
    }
    Err(error)
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn socket_errno(error: io::Error) -> i32 {
    #[cfg(target_os = "linux")]
    match error.kind() {
        io::ErrorKind::TimedOut => 110,
        _ => error.raw_os_error().unwrap_or(5),
    }
    #[cfg(target_os = "macos")]
    match error.kind() {
        io::ErrorKind::PermissionDenied => 13,
        io::ErrorKind::BrokenPipe => 32,
        io::ErrorKind::AddrInUse => 98,
        io::ErrorKind::AddrNotAvailable => 99,
        io::ErrorKind::NetworkDown => 100,
        io::ErrorKind::NetworkUnreachable => 101,
        io::ErrorKind::ConnectionAborted => 103,
        io::ErrorKind::ConnectionReset => 104,
        io::ErrorKind::NotConnected => 107,
        io::ErrorKind::TimedOut => 110,
        io::ErrorKind::ConnectionRefused => 111,
        io::ErrorKind::HostUnreachable => 113,
        _ => 5,
    }
}

fn invalid_packet() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Unexpected network broker command",
    )
}
