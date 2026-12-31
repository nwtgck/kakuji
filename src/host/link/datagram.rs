//! One link record per datagram. The address, subnet and two challenges
//! select a session. This prevents accidental cross-talk, not impersonation.
//! Control records tolerate loss and duplicates. Ethernet remains best effort.
mod endpoint;
#[cfg(test)]
mod test;

use super::handshake::{ACCEPT, HEADER, HELLO, OFFER, START, TIMEOUT, VERSION};
use super::inherited::ReservedLink;
use super::service::{self, Service};
use super::{DOWNSTREAMS, LinkSlot};
use crate::host::policy::links::LinkSocketHostPolicy;
use endpoint::Endpoint;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::SocketAddrAny;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::ToSocketAddrs;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const KEEPALIVE: Duration = Duration::from_secs(4);
const RETRY: Duration = Duration::from_millis(250);
const FRAME: usize = 1518;
const MAX_RECORD: usize = HEADER + 2 + FRAME;
const DATA: u8 = 5;
const ALIVE: u8 = 6;
const CLOSE: u8 = 7;
const READY: u8 = 8;

type Header = [u8; HEADER];

fn hello() -> io::Result<Header> {
    let mut header = [0; HEADER];
    header[..6].copy_from_slice(b"KAKUJI");
    header[6] = VERSION;
    header[7] = HELLO;
    getrandom::fill(&mut header[9..25]).map_err(io::Error::other)?;
    Ok(header)
}

fn kind(mut header: Header, message: u8) -> Header {
    header[7] = message;
    header
}

fn exchange(socket: &Endpoint, request: Header, end: Instant) -> io::Result<Header> {
    let mut retry = Instant::now();
    let mut backoff = RETRY;
    let mut buf = [0; HEADER + 1];
    while Instant::now() < end {
        if Instant::now() >= retry {
            socket.send(None, &request)?;
            retry = Instant::now() + backoff;
            backoff = (2 * backoff).min(KEEPALIVE);
        }
        let mut fds = [PollFd::new(&socket.socket, PollFlags::IN)];
        let timeout = Timespec::try_from(end.min(retry).saturating_duration_since(Instant::now()))
            .map_err(io::Error::other)?;
        match poll(&mut fds, Some(&timeout)) {
            Err(rustix::io::Errno::INTR) | Ok(0) => continue,
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        match socket.receive(&mut buf) {
            Ok((HEADER, _)) => {}
            Ok(_) => continue,
            Err(e) if retry_io(&e) => continue,
            Err(e) => return Err(e),
        }
        if request[7] == HELLO {
            let slot = LinkSlot::from_raw(buf[8]);
            let mut offer = kind(request, OFFER);
            offer[8] = slot.as_raw();
            offer[25..].copy_from_slice(&buf[25..HEADER]);
            if slot.is_assigned() && buf[..HEADER] == offer {
                return Ok(offer);
            }
        } else if buf[..HEADER] == kind(request, START) {
            return Ok(kind(request, START));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "No matching guest network datagram response",
    ))
}

// UDP connect only sets a default destination. A matching OFFER is the
// first evidence of a provider. Share a single handshake deadline across
// addresses, reserving time for the rest if an earlier address stays silent.
fn join(
    mut candidates: impl ExactSizeIterator<Item = io::Result<Endpoint>>,
) -> io::Result<(Endpoint, Header)> {
    let end = Instant::now() + TIMEOUT;
    let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
    while let Some(candidate) = candidates.next() {
        let now = Instant::now();
        if now >= end {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let socket = match candidate {
            Ok(socket) => socket,
            Err(error) => {
                last = error;
                continue;
            }
        };
        let deadline = now + super::candidate_timeout(end - now, candidates.len());
        let offer = match exchange(&socket, hello()?, deadline) {
            Ok(offer) => offer,
            Err(error) => {
                last = error;
                continue;
            }
        };
        // After selecting a peer, even a lost START must not cause us to
        // ask a different provider for a second slot.
        let session = kind(offer, ACCEPT);
        exchange(&socket, session, end)?;
        socket.send(None, &kind(session, READY))?;
        return Ok((socket, session));
    }
    Err(last)
}

pub(super) fn connect(host_policy: ReservedLink) -> io::Result<(LinkSlot, File, Service)> {
    let (socket, session) = match host_policy {
        ReservedLink::Socket(LinkSocketHostPolicy::UdpName { host, port }) => {
            let addresses = (host.as_str(), port).to_socket_addrs()?;
            join(addresses.map(|address| endpoint::udp(address, false)))?
        }
        host_policy => join(std::iter::once(Endpoint::open(host_policy, false)))?,
    };
    let (host, worker) = super::channel_pair()?;
    let slot = LinkSlot::from_raw(session[8]);
    let mut port = Port::new(slot, host);
    port.peer = Some(Peer::new(None, session));
    port.raise();
    let service = start(socket, vec![port], false)?;
    Ok((slot, worker, service))
}

pub(super) fn provide(
    host_policy: ReservedLink,
    parent: LinkSlot,
    workers: Vec<File>,
) -> io::Result<Service> {
    let socket = Endpoint::open(host_policy, true)?;
    if workers.is_empty() || workers.len() > usize::from(parent.available_downstreams()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let ports = workers
        .into_iter()
        .enumerate()
        .map(|(index, worker)| Port::new(parent.downstream(index as u8 + 1), worker))
        .collect();
    start(socket, ports, true)
}

fn start(socket: Endpoint, ports: Vec<Port>, provider: bool) -> io::Result<Service> {
    service::spawn("kakuji-datagrams", move |watch| {
        serve(socket, ports, provider, watch)
    })
}

struct Peer {
    address: Option<SocketAddrAny>,
    session: Header,
    expires: Instant,
    heartbeat: Instant,
    // The provider retransmits START until the client acknowledges it.
    starting: Option<Duration>,
}

impl Peer {
    fn new(address: Option<SocketAddrAny>, session: Header) -> Self {
        let now = Instant::now();
        Self {
            address,
            session,
            expires: now + TIMEOUT,
            heartbeat: now + KEEPALIVE,
            starting: None,
        }
    }

    fn control(&self, socket: &Endpoint, code: u8) {
        // A failed best-effort reply must not stop other sessions.
        let _ = socket.send(self.address.as_ref(), &kind(self.session, code));
    }
}

struct Port {
    slot: LinkSlot,
    worker: File,
    peer: Option<Peer>,
    online: bool,
    closed: bool,
    outgoing: [u8; MAX_RECORD],
    read: usize,
    incoming: [u8; 2 + FRAME],
    written: usize,
    end: usize,
}

impl Port {
    fn new(slot: LinkSlot, worker: File) -> Self {
        Self {
            slot,
            worker,
            peer: None,
            online: false,
            closed: false,
            outgoing: [0; MAX_RECORD],
            read: 0,
            incoming: [0; 2 + FRAME],
            written: 0,
            end: 0,
        }
    }

    fn raise(&mut self) {
        // Queue the local carrier notification exactly once, before data.
        self.online = true;
        self.end = 2;
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.written < self.end {
            match self.worker.write(&self.incoming[self.written..self.end]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => self.written += n,
                Err(e) if retry_io(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn transmit(&mut self, socket: &Endpoint) -> io::Result<()> {
        let Some(peer) = &mut self.peer else {
            return Ok(());
        };
        // Read one complete internal record, including its two-byte length.
        for _ in 0..32 {
            let end = if self.read < 2 {
                2
            } else {
                2 + frame_len(&self.outgoing[HEADER..])?
            };
            match self
                .worker
                .read(&mut self.outgoing[HEADER + self.read..HEADER + end])
            {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.read += n,
                Err(e) if retry_io(&e) => break,
                Err(e) => return Err(e),
            }
            if self.read == end && end > 2 {
                self.outgoing[..HEADER].copy_from_slice(&kind(peer.session, DATA));
                socket.send(peer.address.as_ref(), &self.outgoing[..HEADER + end])?;
                self.read = 0;
                peer.heartbeat = Instant::now() + KEEPALIVE;
            }
        }
        Ok(())
    }

    fn receive(&mut self, provider: bool, socket: &Endpoint, data: &[u8]) {
        // CLOSE and delayed packets can arrive in one poll batch.
        if self.closed {
            return;
        }
        let Some(peer) = &mut self.peer else { return };
        let code = data[7];
        if data[..HEADER] != kind(peer.session, code) {
            return;
        }
        match code {
            ACCEPT if provider => {
                // A lost START elicits another ACCEPT, not another carrier.
                peer.control(socket, START);
                if !self.online && peer.starting.is_none() {
                    peer.heartbeat = Instant::now() + RETRY;
                    peer.starting = Some(RETRY);
                }
            }
            START if !provider => peer.control(socket, READY),
            READY if provider && !self.online && peer.starting.is_some() => {
                peer.starting = None;
                peer.heartbeat = Instant::now() + KEEPALIVE;
                peer.expires = Instant::now() + TIMEOUT;
                self.raise();
            }
            CLOSE if self.online => self.closed = true,
            ALIVE | DATA if self.online => {
                peer.expires = Instant::now() + TIMEOUT;
                if code == DATA && self.written < self.end && self.flush().is_err() {
                    self.closed = true;
                    return;
                }
                if code == DATA && self.written == self.end {
                    self.written = 0;
                    self.end = data.len() - HEADER;
                    self.incoming[..self.end].copy_from_slice(&data[HEADER..]);
                    self.closed = self.flush().is_err();
                }
            }
            _ => {}
        }
    }

    fn maintain(&mut self, socket: &Endpoint) -> bool {
        let Some(peer) = &mut self.peer else {
            return !self.closed;
        };
        let now = Instant::now();
        if self.closed || now >= peer.expires {
            if self.online {
                peer.control(socket, CLOSE);
                return false;
            }
            // A challenge without a matching reply cannot consume a slot.
            self.peer = None;
            return !self.closed;
        }
        if self.online && now >= peer.heartbeat {
            peer.control(socket, ALIVE);
            peer.heartbeat = now + KEEPALIVE;
        } else if let Some(backoff) = peer.starting
            && now >= peer.heartbeat
        {
            peer.control(socket, START);
            let backoff = (backoff * 2).min(KEEPALIVE);
            peer.starting = Some(backoff);
            peer.heartbeat = now + backoff;
        }
        true
    }
}

fn retry_io(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    )
}

fn frame_len(bytes: &[u8]) -> io::Result<usize> {
    let len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    if !(14..=FRAME).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(len)
}

fn dispatch(
    socket: &Endpoint,
    ports: &mut [Port],
    provider: bool,
    source: Option<SocketAddrAny>,
    data: &[u8],
) -> io::Result<()> {
    if data.len() < HEADER
        || data.len() > MAX_RECORD
        || data[..6] != *b"KAKUJI"
        || data[6] != VERSION
    {
        return Ok(());
    }
    if data[7] == DATA {
        if data.len() < HEADER + 2
            || frame_len(&data[HEADER..]).ok() != Some(data.len() - HEADER - 2)
        {
            return Ok(());
        }
    } else if data.len() != HEADER {
        return Ok(());
    }
    let existing = ports
        .iter_mut()
        .find(|port| port.peer.as_ref().is_some_and(|p| p.address == source));
    if provider && data[7] == HELLO && data[8] == 0 && data[25..] == [0; 16] {
        if let Some(port) = existing {
            if let Some(peer) = &port.peer
                && !port.online
                && data[9..25] == peer.session[9..25]
            {
                peer.control(socket, OFFER);
            }
        } else if let Some(port) = ports.iter_mut().find(|port| port.peer.is_none()) {
            let mut session = [0; HEADER];
            session.copy_from_slice(data);
            session[8] = port.slot.as_raw();
            getrandom::fill(&mut session[25..]).map_err(io::Error::other)?;
            let peer = Peer::new(source, session);
            peer.control(socket, OFFER);
            port.peer = Some(peer);
        }
    } else if let Some(port) = existing {
        port.receive(provider, socket, data);
    }
    Ok(())
}

fn serve(
    socket: Endpoint,
    mut ports: Vec<Port>,
    provider: bool,
    watch: UnixStream,
) -> io::Result<()> {
    const CLOSED: PollFlags = PollFlags::HUP.union(PollFlags::ERR).union(PollFlags::NVAL);
    let mut buf = [0; MAX_RECORD + 1];
    while !ports.is_empty() {
        let (read, events) = {
            let mut fds: [PollFd<'_>; 2 + DOWNSTREAMS as usize] =
                std::array::from_fn(|_| PollFd::new(&watch, PollFlags::IN));
            fds[1] = PollFd::new(&socket.socket, PollFlags::IN);
            let mut deadline = None;
            for (i, port) in ports.iter().enumerate() {
                let mut flags = PollFlags::empty();
                if let Some(peer) = &port.peer {
                    let at = if port.online {
                        flags |= PollFlags::IN;
                        if port.written < port.end {
                            flags |= PollFlags::OUT
                        }
                        peer.expires.min(peer.heartbeat)
                    } else if peer.starting.is_some() {
                        peer.expires.min(peer.heartbeat)
                    } else {
                        peer.expires
                    };
                    deadline = Some(at.min(deadline.unwrap_or(at)));
                }
                fds[i + 2] = PollFd::new(&port.worker, flags);
            }
            let timeout = deadline
                .map(|at| Timespec::try_from(at.saturating_duration_since(Instant::now())))
                .transpose()
                .map_err(io::Error::other)?;
            match poll(&mut fds[..2 + ports.len()], timeout.as_ref()) {
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
                Ok(_) => {}
            }
            let socket_events = fds[1].revents();
            if !fds[0].revents().is_empty()
                || socket_events.intersects(PollFlags::HUP | PollFlags::NVAL)
                || (socket_events.contains(PollFlags::ERR) && socket.failed()?)
            {
                break;
            }
            let events: [PollFlags; DOWNSTREAMS as usize] =
                std::array::from_fn(|i| fds[i + 2].revents());
            (fds[1].revents().contains(PollFlags::IN), events)
        };
        for (port, event) in ports.iter_mut().zip(events) {
            port.closed = event.intersects(CLOSED)
                || (event.contains(PollFlags::OUT) && port.flush().is_err())
                || (event.contains(PollFlags::IN) && port.transmit(&socket).is_err());
        }
        ports.retain_mut(|port| port.maintain(&socket));
        if read {
            for _ in 0..32 {
                match socket.receive(&mut buf) {
                    Ok((n, source)) => dispatch(&socket, &mut ports, provider, source, &buf[..n])?,
                    Err(e) if retry_io(&e) => break,
                    Err(e) => return Err(e),
                }
            }
            ports.retain_mut(|port| port.maintain(&socket));
        }
    }
    for port in ports {
        if let Some(peer) = port.peer {
            peer.control(&socket, CLOSE);
        }
    }
    Ok(())
}
