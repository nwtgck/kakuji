use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use crate::host::egress::{Channel, MAX_PAYLOAD, MAX_STREAMS, PACKET_CAPACITY, Packet};
use crate::network::{Destination, NetworkPolicy, NetworkTarget};

use super::tcp_loopback::WOULD_BLOCK;

const CLOSE_GRACE: Duration = Duration::from_secs(2);
const IO_BATCH: usize = 64;
const MAX_NAMES: usize = 4096;

pub(super) struct Egress {
    channel: Channel,
    policy: NetworkPolicy,
    streams: BTreeMap<u32, Stream>,
    names: BTreeMap<String, Ipv4Addr>,
    aliases: BTreeMap<Ipv4Addr, String>,
    next: u32,
    closed: bool,
}

impl Egress {
    pub(super) fn new(channel: Channel, policy: NetworkPolicy) -> Self {
        Self {
            channel,
            policy,
            streams: BTreeMap::new(),
            names: BTreeMap::new(),
            aliases: BTreeMap::new(),
            next: 1,
            closed: false,
        }
    }

    pub(super) fn open(&mut self, peer: SocketAddrV4) -> Result<u32, i32> {
        let destination = self
            .aliases
            .get(peer.ip())
            .map_or(Destination::Ip(peer), |name| {
                Destination::Name(name, peer.port())
            });
        if !self.policy.allows(destination) {
            return Err(13); // EACCES
        }
        if self.closed {
            return Err(101); // ENETUNREACH
        }
        if self.streams.len() >= MAX_STREAMS {
            return Err(105); // ENOBUFS
        }
        let id = self.next;
        self.next = self.next.checked_add(1).ok_or(105)?;
        self.streams.insert(
            id,
            Stream {
                open: Some(destination.into()),
                ..Stream::default()
            },
        );
        Ok(id)
    }

    pub(super) fn allows_lookup(&self, name: &str) -> bool {
        self.policy.allows_lookup(name)
    }

    pub(super) fn name_address(&mut self, name: String) -> Option<Ipv4Addr> {
        if let Some(&address) = self.names.get(&name) {
            return Some(address);
        }
        if self.names.len() == MAX_NAMES {
            return None;
        }
        let address =
            Ipv4Addr::from(u32::from(Ipv4Addr::new(198, 18, 0, 3)) + self.names.len() as u32);
        self.aliases.insert(address, name.clone());
        self.names.insert(name, address);
        Some(address)
    }

    pub(super) fn stream(&mut self, id: u32) -> &mut Stream {
        self.streams
            .get_mut(&id)
            .expect("registered outbound TCP stream")
    }

    pub(super) fn close(&mut self, id: u32) {
        if self.closed || self.stream(id).open.is_some() {
            self.streams.remove(&id);
        } else {
            self.stream(id).closing = Some(Instant::now() + CLOSE_GRACE);
        }
    }

    pub(super) fn pump(&mut self) -> io::Result<bool> {
        if self.closed {
            return Ok(false);
        }
        let result = self.pump_packets();
        if let Err(error) = &result
            && matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
            )
        {
            self.closed = true;
            self.streams.retain(|_, stream| {
                stream.fail(104); // ECONNRESET
                stream.closing.is_none()
            });
            return Ok(true);
        }
        result
    }

    fn pump_packets(&mut self) -> io::Result<bool> {
        let mut buffer = [0; PACKET_CAPACITY];
        let mut progress = self.channel.has_pending() && self.channel.flush_pending()?;
        for _ in 0..IO_BATCH {
            let Some(packet) = self.channel.try_receive(&mut buffer)? else {
                break;
            };
            if let Some(stream) = self.streams.get_mut(&packet.id()) {
                stream.received(packet)?;
            }
            progress = true;
        }

        let mut expired = Vec::new();
        for (&id, stream) in &mut self.streams {
            if stream.close_ready() {
                if self.channel.try_send(Packet::Close(id))? {
                    expired.push(id);
                    progress = true;
                }
            } else {
                progress |= stream.flush(&mut self.channel, id)?;
            }
        }
        for id in expired {
            self.streams.remove(&id);
        }
        Ok(progress)
    }

    pub(super) fn poll_fd(&self) -> Option<(BorrowedFd<'_>, PollFlags)> {
        if self.closed {
            return None;
        }
        let mut flags = PollFlags::IN;
        if self.channel.has_pending() || self.streams.values().any(Stream::has_output) {
            flags |= PollFlags::OUT;
        }
        Some((self.channel.as_fd(), flags))
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.streams
            .values()
            .filter_map(|stream| stream.closing)
            .filter(|&deadline| deadline > Instant::now())
            .min()
    }

    pub(super) fn finish(&mut self) -> io::Result<()> {
        // The guest may close its last socket and exit before the broker has
        // accepted bytes already reported as written to that socket.
        let deadline = Instant::now() + CLOSE_GRACE;
        loop {
            self.pump()?;
            if !self.channel.has_pending() && !self.streams.values().any(Stream::write_busy) {
                return Ok(());
            }
            let time = deadline.saturating_duration_since(Instant::now());
            if time.is_zero() {
                return Ok(());
            }
            let Some((fd, flags)) = self.poll_fd() else {
                return Ok(());
            };
            let timeout = Timespec {
                tv_sec: time.as_secs() as i64,
                tv_nsec: time.subsec_nanos().into(),
            };
            match poll(&mut [PollFd::from_borrowed_fd(fd, flags)], Some(&timeout)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Stream {
    open: Option<NetworkTarget>,
    connection: Option<Result<(), i32>>,
    error: Option<i32>,
    incoming: Option<(Vec<u8>, usize)>,
    ack: bool,
    outgoing: Option<Vec<u8>>,
    write_in_flight: bool,
    read_eof: bool,
    write_closed: bool,
    finish_write: bool,
    closing: Option<Instant>,
    revision: [u64; 2],
}

impl Stream {
    pub(super) fn connected(&self) -> Result<(), i32> {
        self.connection.unwrap_or(Err(WOULD_BLOCK))
    }

    pub(super) fn take_error(&mut self) -> u32 {
        self.error.take().unwrap_or(0) as u32
    }

    pub(super) fn send(&mut self, data: &[u8]) -> Result<usize, i32> {
        self.connected()?;
        if self.write_closed {
            return Err(32); // EPIPE
        }
        if data.is_empty() {
            return Ok(0);
        }
        if self.write_busy() {
            return Err(WOULD_BLOCK);
        }
        let count = data.len().min(MAX_PAYLOAD);
        self.outgoing = Some(data[..count].to_vec());
        Ok(count)
    }

    pub(super) fn receive(
        &mut self,
        count: usize,
        peek: bool,
        store: impl FnOnce(&[u8]) -> anyhow::Result<usize>,
    ) -> anyhow::Result<Result<usize, i32>> {
        if count == 0 {
            return Ok(Ok(0));
        }
        if let Some((data, offset)) = &mut self.incoming {
            let limit = count.min(data.len() - *offset);
            let count = store(&data[*offset..*offset + limit])?;
            if count == 0 {
                return Ok(Err(14)); // EFAULT
            }
            if !peek {
                *offset += count;
                if *offset == data.len() {
                    self.incoming = None;
                    self.ack = true;
                }
            }
            return Ok(Ok(count));
        }
        Ok(self.connected().and_then(|()| {
            if self.read_eof {
                Ok(0)
            } else {
                Err(WOULD_BLOCK)
            }
        }))
    }

    pub(super) fn shutdown_write(&mut self) {
        if !self.write_closed {
            self.write_closed = true;
            self.finish_write = true;
        }
    }

    pub(super) fn poll_state(&self) -> (u64, [u64; 2]) {
        const READABLE: u64 = 0x0041;
        const WRITABLE: u64 = 0x0104;
        const POLLERR: u64 = 0x0008;
        const POLLHUP: u64 = 0x0010;
        const POLLRDHUP: u64 = 0x2000;
        let flags = match self.connection {
            None => 0,
            Some(Err(_)) => {
                READABLE
                    | WRITABLE
                    | POLLHUP
                    | POLLRDHUP
                    | if self.error.is_some() { POLLERR } else { 0 }
            }
            Some(Ok(())) => {
                let read = if self.incoming.is_some() || self.read_eof {
                    READABLE
                } else {
                    0
                };
                let write = if !self.write_busy() && !self.write_closed {
                    WRITABLE
                } else {
                    0
                };
                let end = if self.read_eof { POLLRDHUP } else { 0 };
                read | write | end
            }
        };
        (flags, self.revision)
    }

    fn write_busy(&self) -> bool {
        self.write_in_flight || self.outgoing.is_some()
    }

    fn close_ready(&self) -> bool {
        self.closing
            .is_some_and(|deadline| !self.write_busy() || deadline <= Instant::now())
    }

    fn has_output(&self) -> bool {
        self.open.is_some()
            || self.ack
            || self.outgoing.is_some()
            || self.finish_write && !self.write_busy() && self.connected().is_ok()
            || self.close_ready()
    }

    fn fail(&mut self, error: i32) {
        self.connection = Some(Err(error));
        self.error = Some(error);
        self.open = None;
        self.ack = false;
        self.outgoing = None;
        self.write_in_flight = false;
        self.finish_write = false;
        self.revision = self.revision.map(|value| value.wrapping_add(1));
    }

    fn received(&mut self, packet: Packet<'_>) -> io::Result<()> {
        match packet {
            Packet::Status(_, 0) if self.connection.is_none() => {
                self.connection = Some(Ok(()));
                self.revision[1] = self.revision[1].wrapping_add(1);
            }
            Packet::Status(_, error) if error > 0 => self.fail(error),
            Packet::Data(_, data) if self.incoming.is_none() => {
                self.incoming = Some((data.to_vec(), 0));
                self.revision[0] = self.revision[0].wrapping_add(1);
            }
            Packet::Credit(_) if self.write_in_flight => {
                self.write_in_flight = false;
                self.revision[1] = self.revision[1].wrapping_add(1);
            }
            Packet::Credit(_) if matches!(self.connection, Some(Err(_))) => {}
            Packet::End(_) => {
                self.read_eof = true;
                self.revision[0] = self.revision[0].wrapping_add(1);
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Unexpected network broker response",
                ));
            }
        }
        Ok(())
    }

    fn flush(&mut self, channel: &mut Channel, id: u32) -> io::Result<bool> {
        let mut progress = false;
        if let Some(peer) = &self.open
            && channel.try_send(Packet::Open(id, peer.destination()))?
        {
            self.open = None;
            progress = true;
        }
        if self.ack && channel.try_send(Packet::Credit(id))? {
            self.ack = false;
            progress = true;
        }
        if let Some(data) = &self.outgoing
            && channel.try_send(Packet::Data(id, data))?
        {
            self.outgoing = None;
            self.write_in_flight = true;
            progress = true;
        }
        if self.finish_write
            && !self.write_busy()
            && self.connected().is_ok()
            && channel.try_send(Packet::End(id))?
        {
            self.finish_write = false;
            progress = true;
        }
        Ok(progress)
    }
}
