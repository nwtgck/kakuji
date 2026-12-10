use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};
use std::rc::{Rc, Weak};

use super::syscall::{OpenFile, Socket};

const MAX_QUEUED_BYTES: usize = 64 * 1024;
const MAX_QUEUED_PACKETS: usize = 256;
const MAX_QUEUED_RIGHTS: usize = 1024;
const EAGAIN: i32 = 11;
const EFAULT: i32 = 14;
const EPIPE: i32 = 32;
const EMSGSIZE: i32 = 90;

#[derive(Clone, Copy)]
pub(super) enum SocketKind {
    Stream,
    SeqPacket,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Credentials {
    pub(super) pid: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
}

impl Credentials {
    const UNKNOWN: Self = Self {
        pid: 0,
        uid: 65534,
        gid: 65534,
    };

    pub(super) fn bytes(self) -> [u8; 12] {
        let mut bytes = [0; 12];
        bytes[..4].copy_from_slice(&self.pid.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.uid.to_le_bytes());
        bytes[8..].copy_from_slice(&self.gid.to_le_bytes());
        bytes
    }
}

struct Packet<'image> {
    bytes: Vec<u8>,
    credentials: Option<Credentials>,
    files: Vec<OpenFile<'image>>,
}

struct Span<'image> {
    len: usize,
    credentials: Option<Credentials>,
    files: Vec<OpenFile<'image>>,
}

enum Queue<'image> {
    Stream {
        bytes: VecDeque<u8>,
        spans: VecDeque<Span<'image>>,
    },
    Packets {
        records: VecDeque<Packet<'image>>,
        queued_bytes: usize,
    },
}

impl<'image> Queue<'image> {
    fn new(kind: SocketKind) -> Self {
        match kind {
            SocketKind::Stream => Self::Stream {
                bytes: VecDeque::new(),
                spans: VecDeque::new(),
            },
            SocketKind::SeqPacket => Self::Packets {
                records: VecDeque::new(),
                queued_bytes: 0,
            },
        }
    }

    fn room(&self) -> usize {
        let bytes = match self {
            Self::Stream { bytes, .. } => bytes.len(),
            Self::Packets {
                records,
                queued_bytes,
            } => {
                if records.len() == MAX_QUEUED_PACKETS {
                    return 0;
                }
                *queued_bytes
            }
        };
        MAX_QUEUED_BYTES - bytes
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Stream { bytes, .. } => bytes.is_empty(),
            Self::Packets { records, .. } => records.is_empty(),
        }
    }

    fn push(
        &mut self,
        bytes: Vec<u8>,
        credentials: Option<Credentials>,
        files: Vec<OpenFile<'image>>,
    ) {
        match self {
            Self::Stream {
                bytes: buffer,
                spans,
            } => {
                let len = bytes.len();
                buffer.extend(bytes);
                if let Some(previous) = spans.back_mut()
                    && previous.credentials == credentials
                    && previous.files.is_empty()
                    && files.is_empty()
                {
                    previous.len += len;
                } else {
                    spans.push_back(Span {
                        len,
                        credentials,
                        files,
                    });
                }
            }
            Self::Packets {
                records,
                queued_bytes,
            } => {
                *queued_bytes += bytes.len();
                records.push_back(Packet {
                    bytes,
                    credentials,
                    files,
                });
            }
        }
    }

    fn receive(
        &mut self,
        count: usize,
        peek: bool,
        pass_credentials: bool,
        store: impl FnOnce(&[u8]) -> anyhow::Result<usize>,
    ) -> anyhow::Result<Result<Received<'image>, i32>> {
        let (data, packet_size, sender, rights) = match self {
            Self::Stream { bytes, spans } => {
                let sender = spans
                    .front()
                    .expect("queued stream data has a span")
                    .credentials;
                let data = bytes.make_contiguous();
                let mut limit = 0;
                let mut rights = None;
                for (index, span) in spans.iter().enumerate() {
                    if pass_credentials && span.credentials != sender {
                        break;
                    }
                    let start = limit;
                    limit += span.len;
                    if !span.files.is_empty() {
                        rights = Some((index, start));
                        break;
                    }
                    if limit >= count {
                        break;
                    }
                }
                (&data[..limit], None, sender, rights)
            }
            Self::Packets { records, .. } => {
                let packet = records.front().expect("receive requires a queued packet");
                (
                    packet.bytes.as_slice(),
                    Some(packet.bytes.len()),
                    packet.credentials,
                    Some((0, 0)),
                )
            }
        };
        let count = data.len().min(count);
        let copied = store(&data[..count])?;
        if count != 0 && copied == 0 {
            return Ok(Err(EFAULT));
        }
        let files = match (&mut *self, rights) {
            (Self::Stream { spans, .. }, Some((index, start))) if copied > start => {
                take_files(&mut spans[index].files, peek)
            }
            (Self::Packets { records, .. }, _) => take_files(&mut records[0].files, peek),
            _ => Vec::new(),
        };
        if !peek {
            match self {
                Self::Stream { bytes, spans } => {
                    bytes.drain(..copied);
                    let mut remaining = copied;
                    while remaining != 0 {
                        let span = spans.front_mut().expect("queued stream data has a span");
                        if remaining < span.len {
                            span.len -= remaining;
                            break;
                        }
                        remaining -= span.len;
                        spans.pop_front();
                    }
                }
                Self::Packets {
                    records,
                    queued_bytes,
                } => {
                    let length = records.pop_front().expect("queued packet").bytes.len();
                    *queued_bytes -= length;
                }
            }
        }
        Ok(Ok(Received {
            copied,
            packet_size,
            credentials: pass_credentials.then(|| sender.unwrap_or(Credentials::UNKNOWN)),
            files,
        }))
    }

    fn visit_files(&self, visit: impl FnMut(&OpenFile<'image>)) {
        match self {
            Self::Stream { spans, .. } => spans.iter().flat_map(|span| &span.files).for_each(visit),
            Self::Packets { records, .. } => records
                .iter()
                .flat_map(|packet| &packet.files)
                .for_each(visit),
        }
    }
}

fn take_files<'image>(files: &mut Vec<OpenFile<'image>>, peek: bool) -> Vec<OpenFile<'image>> {
    if peek {
        files.clone()
    } else {
        std::mem::take(files)
    }
}

struct Endpoint<'image> {
    incoming: Queue<'image>,
    queued_rights: usize,
    read_closed: bool,
    write_closed: bool,
    pass_credentials: bool,
}

pub(super) struct UnixSocket<'image> {
    kind: SocketKind,
    endpoints: Rc<RefCell<[Endpoint<'image>; 2]>>,
    index: usize,
    pub(super) peer_credentials: Credentials,
    pub(super) nonblocking: Cell<bool>,
}

#[derive(Default)]
pub(super) struct Received<'image> {
    pub(super) copied: usize,
    pub(super) packet_size: Option<usize>,
    pub(super) credentials: Option<Credentials>,
    pub(super) files: Vec<OpenFile<'image>>,
}

impl<'image> UnixSocket<'image> {
    pub(super) fn pair(kind: SocketKind, creator: Credentials, nonblocking: bool) -> [Self; 2] {
        let endpoints = Rc::new(RefCell::new(std::array::from_fn(|_| Endpoint {
            incoming: Queue::new(kind),
            queued_rights: 0,
            read_closed: false,
            write_closed: false,
            pass_credentials: false,
        })));
        std::array::from_fn(|index| Self {
            kind,
            endpoints: endpoints.clone(),
            index,
            peer_credentials: creator,
            nonblocking: Cell::new(nonblocking),
        })
    }

    pub(super) fn pass_credentials(&self) -> bool {
        self.endpoints.borrow()[self.index].pass_credentials
    }

    pub(super) fn set_pass_credentials(&self, enabled: bool) {
        self.endpoints.borrow_mut()[self.index].pass_credentials = enabled;
    }

    pub(super) fn kind(&self) -> u32 {
        match self.kind {
            SocketKind::Stream => 1,
            SocketKind::SeqPacket => 5,
        }
    }

    pub(super) fn send(
        &self,
        count: u64,
        sender: Credentials,
        files: Vec<OpenFile<'image>>,
        load: impl FnOnce(usize) -> anyhow::Result<Option<Vec<u8>>>,
    ) -> anyhow::Result<Result<usize, i32>> {
        let mut endpoints = self.endpoints.borrow_mut();
        let peer = 1 - self.index;
        if endpoints[self.index].write_closed || endpoints[peer].read_closed {
            return Ok(Err(EPIPE));
        }
        let attach = endpoints[self.index].pass_credentials || endpoints[peer].pass_credentials;
        let endpoint = &mut endpoints[peer];
        if endpoint.queued_rights + files.len() > MAX_QUEUED_RIGHTS {
            return Ok(Err(EAGAIN));
        }
        let queue = &mut endpoint.incoming;
        let room = queue.room() as u64;
        let count = match self.kind {
            SocketKind::Stream if count == 0 => return Ok(Ok(0)),
            SocketKind::Stream => count.min(room),
            SocketKind::SeqPacket if count > MAX_QUEUED_BYTES as u64 => return Ok(Err(EMSGSIZE)),
            SocketKind::SeqPacket if count > room => return Ok(Err(EAGAIN)),
            SocketKind::SeqPacket => count,
        };
        if room == 0 {
            return Ok(Err(EAGAIN));
        }
        let Some(bytes) = load(count as usize)? else {
            return Ok(Err(EFAULT));
        };
        endpoint.queued_rights += files.len();
        queue.push(bytes, attach.then_some(sender), files);
        Ok(Ok(count as usize))
    }

    pub(super) fn receive(
        &self,
        count: usize,
        peek: bool,
        store: impl FnOnce(&[u8]) -> anyhow::Result<usize>,
    ) -> anyhow::Result<Result<Received<'image>, i32>> {
        if matches!(self.kind, SocketKind::Stream) && count == 0 {
            return Ok(Ok(Received::default()));
        }
        let mut endpoints = self.endpoints.borrow_mut();
        let read_closed =
            endpoints[self.index].read_closed || endpoints[1 - self.index].write_closed;
        let endpoint = &mut endpoints[self.index];
        let queue = &mut endpoint.incoming;
        if queue.is_empty() {
            return Ok(if read_closed {
                Ok(Received {
                    credentials: (endpoint.pass_credentials
                        && matches!(self.kind, SocketKind::Stream))
                    .then_some(Credentials::UNKNOWN),
                    ..Received::default()
                })
            } else {
                Err(EAGAIN)
            });
        }
        let result = queue.receive(count, peek, endpoint.pass_credentials, store)?;
        if !peek && let Ok(received) = &result {
            endpoint.queued_rights -= received.files.len();
        }
        Ok(result)
    }

    pub(super) fn shutdown(&self, read: bool, write: bool) {
        let mut endpoints = self.endpoints.borrow_mut();
        endpoints[self.index].read_closed |= read;
        endpoints[self.index].write_closed |= write;
    }

    pub(super) fn poll_events(&self) -> u64 {
        const READABLE: u64 = 0x0041; // POLLIN | POLLRDNORM
        const WRITABLE: u64 = 0x0104; // POLLOUT | POLLWRNORM
        const POLLHUP: u64 = 0x0010;
        const POLLRDHUP: u64 = 0x2000;
        let endpoints = self.endpoints.borrow();
        let local = &endpoints[self.index];
        let peer = &endpoints[1 - self.index];
        let read_closed = local.read_closed || peer.write_closed;
        let write_closed = local.write_closed || peer.read_closed;
        let mut events = 0;
        if read_closed || !local.incoming.is_empty() {
            events |= READABLE;
        }
        if write_closed || peer.incoming.room() != 0 {
            events |= WRITABLE;
        }
        if read_closed {
            events |= POLLRDHUP;
        }
        if read_closed && write_closed {
            events |= POLLHUP;
        }
        events
    }

    fn discard_incoming(&self) {
        let incoming = {
            let mut endpoints = self.endpoints.borrow_mut();
            let endpoint = &mut endpoints[self.index];
            endpoint.queued_rights = 0;
            std::mem::replace(&mut endpoint.incoming, Queue::new(self.kind))
        };
        // An attached socket can belong to this pair.
        drop(incoming);
    }
}

impl Drop for UnixSocket<'_> {
    fn drop(&mut self) {
        let mut endpoints = self.endpoints.borrow_mut();
        endpoints[self.index].read_closed = true;
        endpoints[self.index].write_closed = true;
        drop(endpoints);
        self.discard_incoming();
    }
}

// Open Unix sockets in queued messages can form cycles. Only live descriptor
// tables and messages reachable from them keep those queues alive.
#[derive(Default)]
pub(super) struct UnixSocketRegistry<'image> {
    sockets: RefCell<Vec<Weak<Socket<'image>>>>,
    has_passed_sockets: Cell<bool>,
    dirty: Cell<bool>,
}

impl<'image> UnixSocketRegistry<'image> {
    pub(super) fn track(&self, socket: &Rc<Socket<'image>>) {
        let mut sockets = self.sockets.borrow_mut();
        if sockets.len() == sockets.capacity() {
            sockets.retain(|socket| socket.strong_count() != 0);
        }
        sockets.push(Rc::downgrade(socket));
    }

    pub(super) fn passed_sockets(&self) {
        self.has_passed_sockets.set(true);
    }

    pub(super) fn roots_changed(&self) {
        self.dirty.set(self.has_passed_sockets.get());
    }

    pub(super) fn collect(&self, roots: impl Iterator<Item = Rc<Socket<'image>>>) {
        if !self.dirty.replace(false) {
            return;
        }
        let mut pending = roots.collect::<Vec<_>>();
        let mut live = HashSet::new();
        while let Some(socket) = pending.pop() {
            if let Socket::Unix(endpoint) = &*socket
                && live.insert(Rc::as_ptr(&socket))
            {
                endpoint.endpoints.borrow()[endpoint.index]
                    .incoming
                    .visit_files(|file| {
                        pending.extend(file.socket.iter().cloned());
                    });
            }
        }
        let mut sockets = self.sockets.borrow_mut();
        for socket in sockets.iter().filter_map(Weak::upgrade) {
            if !live.contains(&Rc::as_ptr(&socket))
                && let Socket::Unix(endpoint) = &*socket
            {
                endpoint.discard_incoming();
            }
        }
        sockets.retain(|socket| socket.strong_count() != 0);
    }
}

impl Drop for UnixSocketRegistry<'_> {
    fn drop(&mut self) {
        for socket in self.sockets.get_mut().iter().filter_map(Weak::upgrade) {
            if let Socket::Unix(endpoint) = &*socket {
                endpoint.discard_incoming();
            }
        }
    }
}
