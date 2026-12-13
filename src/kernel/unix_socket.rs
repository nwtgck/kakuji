use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::rc::{Rc, Weak};

use super::syscall::{OpenFile, Socket};

const DEFAULT_BUFFER: usize = 64 * 1024;
const MAX_QUEUED_PACKETS: usize = 256;
const MAX_QUEUED_RIGHTS: usize = 1024;
const EAGAIN: i32 = 11;
const EFAULT: i32 = 14;
const EPIPE: i32 = 32;
const EMSGSIZE: i32 = 90;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SocketKind {
    Stream,
    Datagram,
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

#[derive(Default)]
pub(super) struct Ancillary<'image> {
    pub(super) credentials: Option<Credentials>,
    pub(super) files: Vec<OpenFile<'image>>,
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

#[derive(Debug, thiserror::Error)]
enum CopyError {
    #[error("Failed to copy queued socket data")]
    Retained,
    #[error("Discarded a packet with {rights} descriptors after a failed copy")]
    DiscardedPacket { rights: usize },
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
            SocketKind::Datagram | SocketKind::SeqPacket => Self::Packets {
                records: VecDeque::new(),
                queued_bytes: 0,
            },
        }
    }

    fn room(&self, capacity: usize) -> usize {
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
        // Lowering SO_SNDBUF must preserve data already in flight.
        capacity.saturating_sub(bytes)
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

    fn receive<E>(
        &mut self,
        count: usize,
        peek: bool,
        pass_credentials: bool,
        store: impl FnOnce(&[u8]) -> Result<usize, E>,
    ) -> Result<Result<Received<'image>, CopyError>, E> {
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
        // A fault leaves stream bytes queued. A non-peeking datagram read
        // has already taken the record, including any attached descriptors.
        if copied != count && (peek || packet_size.is_none()) {
            return Ok(Err(CopyError::Retained));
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
        if copied != count {
            return Ok(Err(CopyError::DiscardedPacket {
                rights: files.len(),
            }));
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum DatagramPeer {
    Connected,
    Closed,
    Disconnected,
}

struct Endpoint<'image> {
    datagram_peer: DatagramPeer,
    incoming: Queue<'image>,
    read_revision: u64,
    write_revision: u64,
    queued_rights: usize,
    read_closed: bool,
    write_closed: bool,
    pass_credentials: bool,
}

pub(super) struct UnixSocket<'image> {
    kind: SocketKind,
    creator: Credentials,
    bound: OnceCell<Vec<u8>>,
    listener: RefCell<Option<Listener<'image>>>,
    connection: OnceCell<Connection<'image>>,
    send_buffer: Cell<usize>,
    receive_buffer: Cell<usize>,
    pass_credentials: Cell<bool>,
    // SO_REUSEADDR is per socket. Unix path ownership still lasts until unlink.
    pub(super) reuse_address: Cell<bool>,
    pub(super) nonblocking: Cell<bool>,
}

struct Connection<'image> {
    endpoints: Rc<RefCell<[Endpoint<'image>; 2]>>,
    index: usize,
    peer_credentials: Credentials,
    peer_name: Vec<u8>,
}

struct Listener<'image> {
    backlog: usize,
    pending: VecDeque<UnixSocket<'image>>,
    revision: u64,
}

#[derive(Default)]
pub(super) struct Received<'image> {
    pub(super) copied: usize,
    pub(super) packet_size: Option<usize>,
    pub(super) credentials: Option<Credentials>,
    pub(super) files: Vec<OpenFile<'image>>,
}

impl<'image> UnixSocket<'image> {
    pub(super) fn new(kind: SocketKind, creator: Credentials, nonblocking: bool) -> Self {
        Self {
            kind,
            creator,
            bound: OnceCell::new(),
            listener: RefCell::new(None),
            connection: OnceCell::new(),
            send_buffer: Cell::new(DEFAULT_BUFFER),
            receive_buffer: Cell::new(DEFAULT_BUFFER),
            pass_credentials: Cell::new(false),
            reuse_address: Cell::new(false),
            nonblocking: Cell::new(nonblocking),
        }
    }

    pub(super) fn pair(kind: SocketKind, creator: Credentials, nonblocking: bool) -> [Self; 2] {
        let left = Self::new(kind, creator, nonblocking);
        let right = Self::new(kind, creator, nonblocking);
        left.pair_with(&right);
        [left, right]
    }

    fn pair_with(&self, peer: &Self) {
        let endpoints = Rc::new(RefCell::new([self, peer].map(|socket| Endpoint {
            incoming: Queue::new(self.kind),
            datagram_peer: DatagramPeer::Connected,
            read_revision: 0,
            write_revision: 0,
            queued_rights: 0,
            read_closed: false,
            write_closed: false,
            pass_credentials: socket.pass_credentials.get(),
        })));
        for (index, (local, remote)) in [(self, peer), (peer, self)].into_iter().enumerate() {
            assert!(
                local
                    .connection
                    .set(Connection {
                        endpoints: endpoints.clone(),
                        index,
                        peer_credentials: remote.creator,
                        peer_name: remote.local_name().to_vec(),
                    })
                    .is_ok()
            );
        }
    }

    pub(super) fn can_bind(&self) -> bool {
        self.bound.get().is_none()
    }

    pub(super) fn bind(&self, name: Vec<u8>) -> Result<(), i32> {
        self.bound.set(name).map_err(|_| 22)
    }

    fn append_row(&self, bytes: &mut Vec<u8>, inode: u64) {
        let flags = if self.listening() { 0x10000 } else { 0 };
        let state = if inode == 0 {
            2
        } else if self.peer_name().is_ok() {
            3
        } else {
            1
        };
        // Count the table, file or accept queue, and a live peer. Duplicating
        // the file descriptor does not create another socket or peer.
        let peer = self
            .connection
            .get()
            .is_some_and(|c| Rc::strong_count(&c.endpoints) > 1);
        let refs = 2 + u32::from(peer);
        let kind = self.kind();
        bytes.extend_from_slice(
            format!("00000000: {refs:08X} 00000000 {flags:08X} {kind:04X} {state:02X} {inode:5}")
                .as_bytes(),
        );
        if !self.local_name().is_empty() {
            bytes.push(b' ');
            bytes.extend_from_slice(self.local_name());
        }
        bytes.push(b'\n');
    }

    pub(super) fn local_name(&self) -> &[u8] {
        self.bound.get().map_or(b"", Vec::as_slice)
    }

    pub(super) fn peer_name(&self) -> Result<&[u8], i32> {
        self.connection
            .get()
            .filter(|peer| {
                peer.endpoints.borrow()[peer.index].datagram_peer != DatagramPeer::Disconnected
            })
            .map(|peer| peer.peer_name.as_slice())
            .ok_or(107)
    }

    pub(super) fn peer_credentials(&self) -> Credentials {
        self.connection
            .get()
            .map_or(Credentials::UNKNOWN, |peer| peer.peer_credentials)
    }

    pub(super) fn listen(&self, backlog: u32) -> Result<(), i32> {
        if self.bound.get().is_none() || self.connection.get().is_some() {
            return Err(22);
        }
        self.listener
            .borrow_mut()
            .get_or_insert(Listener {
                backlog: 0,
                pending: VecDeque::new(),
                revision: 0,
            })
            .backlog = backlog.clamp(1, 128) as usize;
        Ok(())
    }

    pub(super) fn listening(&self) -> bool {
        self.listener.borrow().is_some()
    }

    pub(super) fn connect(&self, peer: &Self) -> Result<(), i32> {
        if std::ptr::eq(self, peer) || self.listening() {
            return Err(22);
        }
        if self.connection.get().is_some() {
            return Err(106);
        }
        let mut listeners = peer.listener.borrow_mut();
        let listener = listeners.as_mut().ok_or(111)?;
        if self.kind != peer.kind {
            return Err(91);
        }
        if listener.pending.len() >= listener.backlog {
            return Err(EAGAIN);
        }
        let remote = Self::new(self.kind, peer.creator, false);
        remote.bind(peer.local_name().to_vec())?;
        remote.pass_credentials.set(peer.pass_credentials.get());
        self.pair_with(&remote);
        listener.pending.push_back(remote);
        listener.revision = listener.revision.wrapping_add(1);
        Ok(())
    }

    pub(super) fn accept(&self, nonblocking: bool) -> Result<Self, i32> {
        let mut listeners = self.listener.borrow_mut();
        let remote = listeners
            .as_mut()
            .ok_or(22)?
            .pending
            .pop_front()
            .ok_or(EAGAIN)?;
        remote.nonblocking.set(nonblocking);
        Ok(remote)
    }

    pub(super) fn pass_credentials(&self) -> bool {
        self.pass_credentials.get()
    }

    pub(super) fn set_pass_credentials(&self, enabled: bool) {
        self.pass_credentials.set(enabled);
        if let Some(connection) = self.connection.get() {
            connection.endpoints.borrow_mut()[connection.index].pass_credentials = enabled;
        }
    }

    pub(super) fn buffer(&self, receive: bool) -> usize {
        if receive {
            self.receive_buffer.get()
        } else {
            self.send_buffer.get()
        }
    }

    pub(super) fn set_buffer(&self, receive: bool, size: usize) {
        // Linux charges AF_UNIX data to the sender. SO_RCVBUF is readable
        // but does not impose an additional limit on the incoming queue.
        if receive {
            self.receive_buffer.set(size);
        } else if self.send_buffer.replace(size) < size
            && let Some(connection) = self.connection.get()
        {
            let peer = &mut connection.endpoints.borrow_mut()[1 - connection.index];
            peer.write_revision = peer.write_revision.wrapping_add(1);
        }
    }

    pub(super) fn kind(&self) -> u32 {
        match self.kind {
            SocketKind::Stream => 1,
            SocketKind::Datagram => 2,
            SocketKind::SeqPacket => 5,
        }
    }

    pub(super) fn send<E>(
        &self,
        count: u64,
        sender: Credentials,
        ancillary: Ancillary<'image>,
        load: impl FnOnce(usize) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<Result<usize, i32>, E> {
        let Some(connection) = self.connection.get() else {
            return Ok(Err(107));
        };
        let mut endpoints = connection.endpoints.borrow_mut();
        let peer = 1 - connection.index;
        let local = &mut endpoints[connection.index];
        // Linux reports a closed datagram peer once before disconnecting.
        match local.datagram_peer {
            DatagramPeer::Closed => {
                local.datagram_peer = DatagramPeer::Disconnected;
                return Ok(Err(111)); // ECONNREFUSED
            }
            DatagramPeer::Disconnected => return Ok(Err(107)), // ENOTCONN
            DatagramPeer::Connected => {}
        }
        if local.write_closed || endpoints[peer].read_closed {
            return Ok(Err(EPIPE));
        }
        // An explicit SCM_CREDENTIALS travels with the message even if
        // the receiver enables SO_PASSCRED only after this send.
        let Ancillary { credentials, files } = ancillary;
        let automatic =
            endpoints[connection.index].pass_credentials || endpoints[peer].pass_credentials;
        let endpoint = &mut endpoints[peer];
        if endpoint.queued_rights + files.len() > MAX_QUEUED_RIGHTS {
            return Ok(Err(EAGAIN));
        }
        let queue = &mut endpoint.incoming;
        let capacity = self.send_buffer.get();
        let room = queue.room(capacity) as u64;
        let count = match self.kind {
            SocketKind::Stream if count == 0 => return Ok(Ok(0)),
            SocketKind::Stream => count.min(room),
            SocketKind::SeqPacket | SocketKind::Datagram => {
                if count > capacity as u64 {
                    return Ok(Err(EMSGSIZE));
                }
                if count > room {
                    return Ok(Err(EAGAIN));
                }
                count
            }
        };
        if room == 0 {
            return Ok(Err(EAGAIN));
        }
        let Some(bytes) = load(count as usize)? else {
            return Ok(Err(EFAULT));
        };
        endpoint.queued_rights += files.len();
        queue.push(bytes, credentials.or(automatic.then_some(sender)), files);
        endpoint.read_revision = endpoint.read_revision.wrapping_add(1);
        Ok(Ok(count as usize))
    }

    // A blocking stream read can span several scheduler turns. Linux
    // preserves the same credential boundary as a single queue scan.
    pub(super) fn sender_changed(&self, previous: Option<Credentials>) -> bool {
        let Some(connection) = self.connection.get() else {
            return false;
        };
        let endpoint = &connection.endpoints.borrow()[connection.index];
        let Queue::Stream { spans, .. } = &endpoint.incoming else {
            return false;
        };
        endpoint.pass_credentials
            && spans.front().is_some_and(|span| {
                Some(span.credentials.unwrap_or(Credentials::UNKNOWN)) != previous
            })
    }

    pub(super) fn receive<E>(
        &self,
        count: usize,
        peek: bool,
        dont_wait: bool,
        store: impl FnOnce(&[u8]) -> Result<usize, E>,
    ) -> Result<Result<Received<'image>, i32>, E> {
        if matches!(self.kind, SocketKind::Stream) && count == 0 {
            return Ok(Ok(Received::default()));
        }
        let Some(connection) = self.connection.get() else {
            return Ok(Err(107));
        };
        let mut endpoints = connection.endpoints.borrow_mut();
        let local = &endpoints[connection.index];
        let read_closed = match self.kind {
            // A datagram socket can only observe its own read shutdown.
            // Linux still reports EAGAIN for a nonblocking empty receive.
            SocketKind::Datagram => local.read_closed && !dont_wait && !self.nonblocking.get(),
            _ => local.read_closed || endpoints[1 - connection.index].write_closed,
        };
        let endpoint = &mut endpoints[connection.index];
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
        let (result, rights) = match queue.receive(count, peek, endpoint.pass_credentials, store)? {
            Ok(received) => {
                let rights = received.files.len();
                (Ok(received), rights)
            }
            Err(CopyError::Retained) => return Ok(Err(EFAULT)),
            Err(CopyError::DiscardedPacket { rights }) => (Err(EFAULT), rights),
        };
        if !peek {
            endpoint.queued_rights -= rights;
            endpoint.write_revision = endpoint.write_revision.wrapping_add(1);
        }
        Ok(result)
    }

    pub(super) fn shutdown(&self, read: bool, write: bool) {
        if let Some(connection) = self.connection.get() {
            let mut endpoints = connection.endpoints.borrow_mut();
            endpoints[connection.index].read_closed |= read;
            endpoints[connection.index].write_closed |= write;
        }
    }

    pub(super) fn poll_events(&self) -> u64 {
        const READABLE: u64 = 0x0041; // POLLIN | POLLRDNORM
        const WRITABLE: u64 = 0x0104; // POLLOUT | POLLWRNORM
        const POLLHUP: u64 = 0x0010;
        const POLLRDHUP: u64 = 0x2000;
        if let Some(listener) = self.listener.borrow().as_ref() {
            return if listener.pending.is_empty() {
                0
            } else {
                READABLE
            };
        }
        let Some(connection) = self.connection.get() else {
            return POLLHUP | WRITABLE;
        };
        let endpoints = connection.endpoints.borrow();
        let local = &endpoints[connection.index];
        let peer = &endpoints[1 - connection.index];
        // Datagram peers do not signal EOF or hangup on shutdown.
        let peer_shutdown = self.kind != SocketKind::Datagram;
        let read_closed = local.read_closed || (peer_shutdown && peer.write_closed);
        let write_closed = local.write_closed || (peer_shutdown && peer.read_closed);
        let mut events = 0;
        if read_closed || !local.incoming.is_empty() {
            events |= READABLE;
        }
        if write_closed || peer.incoming.room(self.send_buffer.get()) != 0 {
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

    pub(super) fn poll_revisions(&self) -> [u64; 2] {
        if let Some(listener) = self.listener.borrow().as_ref() {
            return [listener.revision, 0];
        }
        let Some(connection) = self.connection.get() else {
            return [0; 2];
        };
        let endpoints = connection.endpoints.borrow();
        [
            endpoints[connection.index].read_revision,
            endpoints[1 - connection.index].write_revision,
        ]
    }

    fn discard_incoming(&self) {
        let pending = self.listener.borrow_mut().take();
        drop(pending);
        let Some(connection) = self.connection.get() else {
            return;
        };
        let incoming = {
            let mut endpoints = connection.endpoints.borrow_mut();
            let endpoint = &mut endpoints[connection.index];
            endpoint.queued_rights = 0;
            std::mem::replace(&mut endpoint.incoming, Queue::new(self.kind))
        };
        // An attached socket can belong to this pair.
        drop(incoming);
    }

    fn visit_incoming(&self, visit: &mut impl FnMut(&OpenFile<'image>)) {
        if let Some(connection) = self.connection.get() {
            connection.endpoints.borrow()[connection.index]
                .incoming
                .visit_files(&mut *visit);
        }
        if let Some(listener) = self.listener.borrow().as_ref() {
            for socket in &listener.pending {
                socket.visit_incoming(visit);
            }
        }
    }
}

impl Drop for UnixSocket<'_> {
    fn drop(&mut self) {
        if self.kind == SocketKind::Datagram
            && let Some(connection) = self.connection.get()
        {
            connection.endpoints.borrow_mut()[1 - connection.index].datagram_peer =
                DatagramPeer::Closed;
        }
        self.shutdown(true, true);
        self.discard_incoming();
    }
}

// Open Unix sockets in queued messages can form cycles. Only live descriptor
// tables and messages reachable from them keep those queues alive.
#[derive(Default)]
pub(super) struct UnixSocketRegistry<'image> {
    sockets: RefCell<Vec<(u64, Weak<Socket<'image>>)>>,
    bound: RefCell<BTreeMap<u64, Weak<Socket<'image>>>>,
    has_passed_sockets: Cell<bool>,
    dirty: Cell<bool>,
}

impl<'image> UnixSocketRegistry<'image> {
    pub(super) fn bind(&self, inode: u64, socket: &Rc<Socket<'image>>) {
        let mut bound = self.bound.borrow_mut();
        bound.retain(|_, socket| socket.strong_count() != 0);
        bound.insert(inode, Rc::downgrade(socket));
    }

    pub(super) fn bound(&self, inode: u64) -> Option<Rc<Socket<'image>>> {
        self.bound.borrow().get(&inode).and_then(Weak::upgrade)
    }

    pub(super) fn track(&self, inode: u64, socket: &Rc<Socket<'image>>) {
        let mut sockets = self.sockets.borrow_mut();
        if sockets.len() == sockets.capacity() {
            sockets.retain(|(_, socket)| socket.strong_count() != 0);
        }
        sockets.push((inode, Rc::downgrade(socket)));
    }

    pub(super) fn listing(&self) -> Vec<u8> {
        let mut bytes = b"Num       RefCount Protocol Flags    Type St Inode Path\n".to_vec();
        for (inode, socket) in self.sockets.borrow().iter() {
            let Some(socket) = socket.upgrade() else {
                continue;
            };
            let Socket::Unix(endpoint) = &*socket else {
                continue;
            };
            endpoint.append_row(&mut bytes, *inode);
            if let Some(listener) = endpoint.listener.borrow().as_ref() {
                for pending in &listener.pending {
                    // A connection waiting for accept has no file inode yet.
                    pending.append_row(&mut bytes, 0);
                }
            }
        }
        bytes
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
                endpoint.visit_incoming(&mut |file| pending.extend(file.socket.iter().cloned()));
            }
        }
        let mut sockets = self.sockets.borrow_mut();
        for socket in sockets.iter().filter_map(|(_, socket)| socket.upgrade()) {
            if !live.contains(&Rc::as_ptr(&socket))
                && let Socket::Unix(endpoint) = &*socket
            {
                endpoint.discard_incoming();
            }
        }
        sockets.retain(|(_, socket)| socket.strong_count() != 0);
    }
}

impl Drop for UnixSocketRegistry<'_> {
    fn drop(&mut self) {
        for socket in self
            .sockets
            .get_mut()
            .iter()
            .filter_map(|(_, socket)| socket.upgrade())
        {
            if let Socket::Unix(endpoint) = &*socket {
                endpoint.discard_incoming();
            }
        }
    }
}
