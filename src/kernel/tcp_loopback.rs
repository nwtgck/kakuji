use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::rc::Rc;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::task::{Wake, Waker};
use std::time::{Duration, Instant as HostInstant};

use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Loopback, Medium};
use smoltcp::socket::tcp::{self, State};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};

use crate::network::{Destination, PROXY_ADDRESS, TcpKeepalive, Transport};

use super::egress::Egress;
use super::udp::{ReceiveQueue, incoming_peer};
use crate::host::egress::INCOMING_ID;

pub(super) type SharedNetwork = Rc<RefCell<Network>>;
pub(super) const WOULD_BLOCK: i32 = 11;
pub(super) const BUFFER_SIZE: usize = 16 * 1024;
// Leave room for a burst before the peer starts reading. Keep the send
// queue and the per-syscall copy buffer at one chunk each.
const RECEIVE_QUEUE_BYTES: usize = 2 * BUFFER_SIZE;
const MAX_TCP_SOCKETS: usize = 256;
const FIRST_EPHEMERAL_PORT: u16 = 49152;

pub(super) struct Network {
    pub(super) egress: Option<Egress>,
    interface: Interface,
    device: Loopback,
    sockets: SocketSet<'static>,
    closing: Vec<SocketHandle>,
    ports: BTreeMap<u16, Port>,
    listeners: BTreeMap<u16, Listener>,
    next_port: u16,
    udp_ports: BTreeMap<u16, Rc<ReceiveQueue>>,
    next_udp_port: u16,
    start: HostInstant,
}

struct Port {
    bound: bool,
    reuse: bool,
    accepted: usize,
}

struct Listener {
    bound: SocketAddrV4,
    backlog: usize,
    sockets: Vec<SocketHandle>,
    revision: u64,
}

impl Network {
    pub(super) fn new(egress: Option<Egress>) -> Self {
        let mut device = Loopback::new(Medium::Ip);
        let mut interface =
            Interface::new(Config::new(HardwareAddress::Ip), &mut device, Instant::ZERO);
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv4(Ipv4Addr::LOCALHOST), 8))
                .expect("room for the IPv4 loopback address");
        });
        Self {
            egress,
            interface,
            device,
            sockets: SocketSet::new(Vec::new()),
            closing: Vec::new(),
            ports: BTreeMap::new(),
            listeners: BTreeMap::new(),
            next_port: FIRST_EPHEMERAL_PORT,
            udp_ports: BTreeMap::new(),
            next_udp_port: FIRST_EPHEMERAL_PORT,
            start: HostInstant::now(),
        }
    }

    pub(super) fn reserve_udp(
        &mut self,
        requested: u16,
        queue: Rc<ReceiveQueue>,
    ) -> Result<u16, i32> {
        let port = if requested != 0 {
            requested
        } else {
            (FIRST_EPHEMERAL_PORT..=u16::MAX)
                .find_map(|_| {
                    let port = self.next_udp_port;
                    self.next_udp_port = port.checked_add(1).unwrap_or(FIRST_EPHEMERAL_PORT);
                    (!self.udp_ports.contains_key(&port)).then_some(port)
                })
                .ok_or(98)?
        };
        let std::collections::btree_map::Entry::Vacant(entry) = self.udp_ports.entry(port) else {
            return Err(98); // EADDRINUSE
        };
        entry.insert(queue);
        Ok(port)
    }

    pub(super) fn release_udp(&mut self, port: u16) {
        self.udp_ports.remove(&port);
    }

    pub(super) fn deliver_udp(&self, port: u16, peer: SocketAddrV4, data: Vec<u8>) {
        if let Some(queue) = self.udp_ports.get(&port) {
            queue.deliver(Ipv4Addr::LOCALHOST, peer, data);
        }
    }

    pub(super) fn pump_egress(&mut self) -> std::io::Result<Option<bool>> {
        let Some(egress) = &mut self.egress else {
            return Ok(None);
        };
        let progress = egress.pump()?;
        for (id, port, data) in egress.datagrams() {
            if id >= INCOMING_ID {
                self.deliver_udp(port, incoming_peer(id), data);
            } else if let Ok(local) = u16::try_from(id) {
                self.deliver_udp(local, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), data);
            }
        }
        Ok(Some(progress))
    }

    pub(super) fn next_deadline(&mut self) -> Option<HostInstant> {
        let now = Instant::from_millis(self.start.elapsed().as_millis() as i64);
        let deadline = self.interface.poll_at(now, &self.sockets)?;
        self.start
            .checked_add(Duration::from_millis(deadline.total_millis().max(0) as u64))
    }

    pub(super) fn poll(&mut self) {
        let now = Instant::from_millis(self.start.elapsed().as_millis() as i64);
        while self
            .interface
            .poll(now, &mut self.device, &mut self.sockets)
            != PollResult::None
        {}
        self.closing.retain(|&handle| {
            let state = self.sockets.get::<tcp::Socket>(handle).state();
            if matches!(state, State::Closed | State::TimeWait) {
                self.sockets.remove(handle);
                false
            } else {
                true
            }
        });
    }

    fn add_socket(&mut self) -> Result<SocketHandle, i32> {
        self.poll();
        if self.sockets.iter().count() >= MAX_TCP_SOCKETS {
            return Err(105); // ENOBUFS
        }
        Ok(self.sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; RECEIVE_QUEUE_BYTES]),
            tcp::SocketBuffer::new(vec![0; BUFFER_SIZE]),
        )))
    }

    fn reserve(&mut self, mut address: SocketAddrV4, reuse: bool) -> Result<SocketAddrV4, i32> {
        if address.port() == 0 {
            let port = (FIRST_EPHEMERAL_PORT..=u16::MAX)
                .find_map(|_| {
                    let port = self.next_port;
                    self.next_port = port.checked_add(1).unwrap_or(FIRST_EPHEMERAL_PORT);
                    (!self.ports.contains_key(&port)).then_some(port)
                })
                .ok_or(98)?; // EADDRINUSE
            address.set_port(port);
        }
        use std::collections::btree_map::Entry;
        match self.ports.entry(address.port()) {
            Entry::Vacant(entry) => {
                entry.insert(Port {
                    bound: true,
                    reuse,
                    accepted: 0,
                });
            }
            Entry::Occupied(mut entry) if reuse && !entry.get().bound && entry.get().reuse => {
                entry.get_mut().bound = true;
            }
            _ => return Err(98), // EADDRINUSE
        }
        Ok(address)
    }

    fn release(&mut self, number: u16, bound: bool) {
        if let Some(port) = self.ports.get_mut(&number) {
            if bound {
                port.bound = false;
            } else {
                port.accepted -= 1;
            }
            if !port.bound && port.accepted == 0 {
                self.ports.remove(&number);
            }
        }
    }

    fn listen_socket(&mut self, address: SocketAddrV4) -> Result<SocketHandle, i32> {
        let handle = self.add_socket()?;
        let endpoint = IpListenEndpoint {
            addr: (!address.ip().is_unspecified()).then_some(IpAddress::Ipv4(*address.ip())),
            port: address.port(),
        };
        if self
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .listen(endpoint)
            .is_err()
        {
            self.sockets.remove(handle);
            return Err(22); // EINVAL
        }
        Ok(handle)
    }

    fn prepare_incoming(&mut self, port: u16) -> Result<(), i32> {
        self.poll();
        let Some(listener) = self.listeners.get(&port) else {
            return Ok(());
        };
        if listener.sockets.len() >= listener.backlog
            || listener
                .sockets
                .iter()
                .any(|&handle| self.sockets.get::<tcp::Socket>(handle).state() == State::Listen)
        {
            return Ok(());
        }
        // Add a passive socket only when the next connection needs one.
        let bound = listener.bound;
        let handle = self.listen_socket(bound)?;
        let listener = self.listeners.get_mut(&port).ok_or(22)?;
        listener.sockets.push(handle);
        listener.revision = listener.revision.wrapping_add(1);
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Endpoint {
    Unbound,
    Bound(SocketAddrV4),
    Listener(SocketAddrV4),
    Stream {
        handle: SocketHandle,
        local: SocketAddrV4,
        peer: SocketAddrV4,
        connecting: bool,
        owns_port: bool,
    },
    Remote {
        id: u32,
        local: SocketAddrV4,
        peer: SocketAddrV4,
        connecting: bool,
    },
}

pub(super) struct TcpSocket {
    network: SharedNetwork,
    endpoint: Cell<Endpoint>,
    pub(super) nonblocking: Cell<bool>,
    no_delay: Cell<bool>,
    reuse_address: Cell<bool>,
    keepalive: Cell<TcpKeepalive>,
    revisions: OnceCell<[Arc<PollRevision>; 2]>,
}

#[derive(Default)]
struct PollRevision(AtomicU64);

impl Wake for PollRevision {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl TcpSocket {
    pub(super) fn new(network: SharedNetwork, nonblocking: bool) -> Self {
        Self {
            network,
            endpoint: Cell::new(Endpoint::Unbound),
            nonblocking: Cell::new(nonblocking),
            no_delay: Cell::new(false),
            reuse_address: Cell::new(false),
            keepalive: Cell::default(),
            revisions: OnceCell::new(),
        }
    }

    pub(super) fn socket_error(&self) -> u32 {
        if let Endpoint::Remote {
            id,
            local,
            peer,
            connecting,
        } = self.endpoint.get()
        {
            let mut network = self.network.borrow_mut();
            let egress = network.egress.as_mut().expect("network broker");
            let stream = egress.stream(id);
            let error = stream.take_error();
            if connecting {
                if error != 0 {
                    egress.close(id);
                    self.endpoint.set(Endpoint::Bound(SocketAddrV4::new(
                        Ipv4Addr::UNSPECIFIED,
                        local.port(),
                    )));
                } else if stream.connected().is_ok() {
                    self.endpoint.set(Endpoint::Remote {
                        id,
                        local,
                        peer,
                        connecting: false,
                    });
                }
            }
            return error;
        }
        let Endpoint::Stream {
            handle,
            local,
            peer,
            connecting: true,
            owns_port,
        } = self.endpoint.get()
        else {
            return 0;
        };
        let mut network = self.network.borrow_mut();
        network.poll();
        match network.sockets.get::<tcp::Socket>(handle).state() {
            State::Established | State::CloseWait => {
                self.endpoint.set(Endpoint::Stream {
                    handle,
                    local,
                    peer,
                    connecting: false,
                    owns_port,
                });
                0
            }
            State::Closed => {
                network.sockets.remove(handle);
                self.endpoint.set(Endpoint::Bound(local));
                111 // ECONNREFUSED
            }
            _ => 0,
        }
    }

    pub(super) fn no_delay(&self) -> bool {
        self.no_delay.get()
    }

    pub(super) fn set_no_delay(&self, value: bool) {
        self.no_delay.set(value);
        if let Endpoint::Stream { handle, .. } = self.endpoint.get() {
            self.network
                .borrow_mut()
                .sockets
                .get_mut::<tcp::Socket>(handle)
                .set_nagle_enabled(!value);
        }
    }

    pub(super) fn keepalive(&self) -> TcpKeepalive {
        self.keepalive.get()
    }

    pub(super) fn set_keepalive(&self, value: TcpKeepalive) {
        self.keepalive.set(value);
        match self.endpoint.get() {
            Endpoint::Stream { handle, .. } => self
                .network
                .borrow_mut()
                .sockets
                .get_mut::<tcp::Socket>(handle)
                .set_keep_alive(self.keepalive_interval()),
            Endpoint::Remote { id, .. } => {
                self.network
                    .borrow_mut()
                    .egress
                    .as_mut()
                    .expect("network broker")
                    .stream(id)
                    .keepalive = Some(value);
            }
            _ => {}
        }
    }

    fn keepalive_interval(&self) -> Option<smoltcp::time::Duration> {
        let keepalive = self.keepalive();
        keepalive
            .enabled
            .then(|| smoltcp::time::Duration::from_secs(u64::from(keepalive.idle)))
    }

    pub(super) fn reuse_address(&self) -> bool {
        self.reuse_address.get()
    }

    pub(super) fn set_reuse_address(&self, value: bool) {
        self.reuse_address.set(value);
        let port = match self.endpoint.get() {
            Endpoint::Bound(local)
            | Endpoint::Listener(local)
            | Endpoint::Stream {
                local,
                owns_port: true,
                ..
            }
            | Endpoint::Remote { local, .. } => local.port(),
            _ => return,
        };
        if let Some(port) = self.network.borrow_mut().ports.get_mut(&port) {
            port.reuse = value;
        }
    }

    pub(super) fn bind(&self, address: SocketAddrV4) -> Result<(), i32> {
        if !matches!(self.endpoint.get(), Endpoint::Unbound) {
            return Err(22); // EINVAL
        }
        if *address.ip() != Ipv4Addr::LOCALHOST && !address.ip().is_unspecified() {
            return Err(99); // EADDRNOTAVAIL
        }
        let address = self
            .network
            .borrow_mut()
            .reserve(address, self.reuse_address())?;
        self.endpoint.set(Endpoint::Bound(address));
        Ok(())
    }

    pub(super) fn listen(&self, backlog: i32) -> Result<(), i32> {
        if matches!(self.endpoint.get(), Endpoint::Unbound) {
            self.bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
        }
        let backlog = (backlog as u32 as usize).clamp(1, MAX_TCP_SOCKETS);
        let mut network = self.network.borrow_mut();
        let address = match self.endpoint.get() {
            Endpoint::Bound(address) => address,
            Endpoint::Listener(address) => {
                network
                    .listeners
                    .get_mut(&address.port())
                    .ok_or(22)?
                    .backlog = backlog;
                return Ok(());
            }
            _ => return Err(22),
        };
        let handle = network.listen_socket(address)?;
        network.listeners.insert(
            address.port(),
            Listener {
                bound: address,
                backlog,
                sockets: vec![handle],
                revision: 0,
            },
        );
        self.endpoint.set(Endpoint::Listener(address));
        Ok(())
    }

    pub(super) fn connect(&self, peer: SocketAddrV4, events: super::Events<'_>) -> Result<(), i32> {
        if *peer.ip() != Ipv4Addr::LOCALHOST
            || self
                .network
                .borrow()
                .egress
                .as_ref()
                .is_some_and(|egress| egress.redirects(peer, Transport::Tcp))
        {
            return self.connect_remote(peer, events);
        }
        self.connect_local(peer)
    }

    pub(super) fn connect_local(&self, peer: SocketAddrV4) -> Result<(), i32> {
        if peer.port() == 0 {
            return Err(111); // ECONNREFUSED
        }
        if matches!(self.endpoint.get(), Endpoint::Unbound) {
            self.bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        }
        let mut network = self.network.borrow_mut();
        let (handle, local, started) = match self.endpoint.get() {
            Endpoint::Bound(mut local) => {
                local.set_ip(Ipv4Addr::LOCALHOST);
                network.prepare_incoming(peer.port())?;
                let handle = network.add_socket()?;
                let Network {
                    interface, sockets, ..
                } = &mut *network;
                if sockets
                    .get_mut::<tcp::Socket>(handle)
                    .connect(interface.context(), peer, local)
                    .is_err()
                {
                    sockets.remove(handle);
                    return Err(22); // EINVAL
                }
                self.endpoint.set(Endpoint::Stream {
                    handle,
                    local,
                    peer,
                    connecting: true,
                    owns_port: true,
                });
                let socket = network.sockets.get_mut::<tcp::Socket>(handle);
                socket.set_nagle_enabled(!self.no_delay());
                socket.set_keep_alive(self.keepalive_interval());
                (handle, local, true)
            }
            Endpoint::Stream {
                handle,
                local,
                peer: pending,
                connecting: true,
                ..
            } if pending == peer => (handle, local, false),
            Endpoint::Stream { .. } | Endpoint::Remote { .. } => return Err(106), // EISCONN
            _ => return Err(22),
        };
        network.poll();
        match network.sockets.get::<tcp::Socket>(handle).state() {
            State::Established | State::CloseWait => {
                self.endpoint.set(Endpoint::Stream {
                    handle,
                    local,
                    peer,
                    connecting: false,
                    owns_port: true,
                });
                Ok(())
            }
            State::Closed => {
                network.sockets.remove(handle);
                self.endpoint.set(Endpoint::Bound(local));
                Err(111) // ECONNREFUSED
            }
            _ if self.nonblocking.get() => Err(if started { 115 } else { 114 }),
            _ => Err(WOULD_BLOCK),
        }
    }

    fn connect_remote(&self, peer: SocketAddrV4, events: super::Events<'_>) -> Result<(), i32> {
        const ALREADY: i32 = 114;
        let source = if *peer.ip() == Ipv4Addr::LOCALHOST {
            Ipv4Addr::LOCALHOST
        } else {
            PROXY_ADDRESS
        };
        let mut network = self.network.borrow_mut();
        if network.egress.is_none() {
            events.denied("tcp", Destination::Ip(peer), "disabled");
            return Err(101); // ENETUNREACH
        }
        let (id, local) = match self.endpoint.get() {
            Endpoint::Remote {
                id,
                local,
                peer: active,
                connecting: true,
            } => {
                if active != peer {
                    return Err(ALREADY);
                }
                (id, local)
            }
            Endpoint::Remote { .. } | Endpoint::Stream { .. } => return Err(106), // EISCONN
            socket => {
                let (local, reserved) = match socket {
                    Endpoint::Unbound => (
                        network.reserve(SocketAddrV4::new(source, 0), self.reuse_address())?,
                        true,
                    ),
                    Endpoint::Bound(address) if address.ip().is_unspecified() => {
                        (SocketAddrV4::new(source, address.port()), false)
                    }
                    Endpoint::Bound(address)
                        if address.ip().is_loopback() && peer.ip().is_loopback() =>
                    {
                        (address, false)
                    }
                    Endpoint::Bound(_) => return Err(99), // EADDRNOTAVAIL
                    _ => return Err(22),                  // EINVAL
                };
                let result = network.egress.as_mut().expect("network broker").open(
                    peer,
                    self.keepalive(),
                    events,
                );
                return match result {
                    Ok(id) => {
                        self.endpoint.set(Endpoint::Remote {
                            id,
                            local,
                            peer,
                            connecting: true,
                        });
                        Err(if self.nonblocking.get() {
                            115
                        } else {
                            WOULD_BLOCK
                        }) // EINPROGRESS
                    }
                    Err(error) => {
                        if reserved {
                            network.release(local.port(), true);
                        }
                        Err(error)
                    }
                };
            }
        };
        let egress = network.egress.as_mut().expect("network broker");
        match egress.stream(id).connected() {
            Ok(()) => {
                self.endpoint.set(Endpoint::Remote {
                    id,
                    local,
                    peer,
                    connecting: false,
                });
                Ok(())
            }
            Err(WOULD_BLOCK) if self.nonblocking.get() => Err(ALREADY),
            Err(WOULD_BLOCK) => Err(WOULD_BLOCK),
            Err(error) => {
                egress.close(id);
                self.endpoint.set(Endpoint::Bound(SocketAddrV4::new(
                    Ipv4Addr::UNSPECIFIED,
                    local.port(),
                )));
                Err(error)
            }
        }
    }

    pub(super) fn accept(&self, nonblocking: bool) -> Result<Self, i32> {
        let Endpoint::Listener(bound) = self.endpoint.get() else {
            return Err(22); // EINVAL
        };
        let mut network = self.network.borrow_mut();
        network.poll();
        let listener = network.listeners.get(&bound.port()).ok_or(22)?;
        let (index, handle) = listener
            .sockets
            .iter()
            .copied()
            .enumerate()
            .find(|&(_, handle)| {
                !matches!(
                    network.sockets.get::<tcp::Socket>(handle).state(),
                    State::Listen | State::SynReceived
                )
            })
            .ok_or(WOULD_BLOCK)?;
        network
            .listeners
            .get_mut(&bound.port())
            .ok_or(22)?
            .sockets
            .remove(index);
        let connection = network.sockets.get_mut::<tcp::Socket>(handle);
        let (Some(local), Some(peer)) = (connection.local_endpoint(), connection.remote_endpoint())
        else {
            network.sockets.remove(handle);
            return Err(103); // ECONNABORTED
        };
        let IpAddress::Ipv4(local_ip) = local.addr;
        let IpAddress::Ipv4(peer_ip) = peer.addr;
        connection.set_nagle_enabled(!self.no_delay());
        connection.set_keep_alive(self.keepalive_interval());
        network.ports.get_mut(&bound.port()).ok_or(22)?.accepted += 1;
        let connection = Self::new(self.network.clone(), nonblocking);
        connection.no_delay.set(self.no_delay());
        connection.reuse_address.set(self.reuse_address());
        connection.keepalive.set(self.keepalive());
        connection.endpoint.set(Endpoint::Stream {
            handle,
            local: SocketAddrV4::new(local_ip, local.port),
            peer: SocketAddrV4::new(peer_ip, peer.port),
            connecting: false,
            owns_port: false,
        });
        Ok(connection)
    }

    pub(super) fn local_addr(&self) -> SocketAddrV4 {
        match self.endpoint.get() {
            Endpoint::Unbound => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            Endpoint::Bound(address)
            | Endpoint::Listener(address)
            | Endpoint::Stream { local: address, .. }
            | Endpoint::Remote { local: address, .. } => address,
        }
    }

    pub(super) fn peer_addr(&self) -> Result<SocketAddrV4, i32> {
        match self.endpoint.get() {
            Endpoint::Stream {
                peer,
                connecting: false,
                ..
            } => Ok(peer),
            Endpoint::Remote { id, peer, .. } => self
                .network
                .borrow_mut()
                .egress
                .as_mut()
                .expect("network broker")
                .stream(id)
                .connected()
                .map(|()| peer)
                .map_err(|_| 107),
            _ => Err(107), // ENOTCONN
        }
    }

    pub(super) fn shutdown_write(&self) {
        if let Endpoint::Remote { id, .. } = self.endpoint.get() {
            self.network
                .borrow_mut()
                .egress
                .as_mut()
                .expect("network broker")
                .stream(id)
                .shutdown_write();
            return;
        }
        if let Endpoint::Stream { handle, .. } = self.endpoint.get() {
            let mut network = self.network.borrow_mut();
            network.sockets.get_mut::<tcp::Socket>(handle).close();
            network.poll();
        }
    }

    pub(super) fn send(&self, data: &[u8]) -> Result<usize, i32> {
        if let Endpoint::Remote { id, .. } = self.endpoint.get() {
            return self
                .network
                .borrow_mut()
                .egress
                .as_mut()
                .expect("network broker")
                .stream(id)
                .send(data);
        }
        let Endpoint::Stream { handle, .. } = self.endpoint.get() else {
            return Err(107); // ENOTCONN
        };
        let mut network = self.network.borrow_mut();
        network.poll();
        let connection = network.sockets.get_mut::<tcp::Socket>(handle);
        if data.is_empty() {
            return Ok(0);
        }
        if !connection.may_send() {
            return Err(32); // EPIPE
        }
        if !connection.can_send() {
            return Err(WOULD_BLOCK);
        }
        let count = connection.send_slice(data).map_err(|_| 32)?;
        network.poll();
        Ok(count)
    }

    pub(super) fn receive(
        &self,
        count: usize,
        peek: bool,
        store: impl FnOnce(&[u8]) -> anyhow::Result<usize>,
    ) -> anyhow::Result<Result<usize, i32>> {
        if let Endpoint::Remote { id, .. } = self.endpoint.get() {
            return self
                .network
                .borrow_mut()
                .egress
                .as_mut()
                .expect("network broker")
                .stream(id)
                .receive(count, peek, store);
        }
        let Endpoint::Stream { handle, .. } = self.endpoint.get() else {
            return Ok(Err(107)); // ENOTCONN
        };
        let mut network = self.network.borrow_mut();
        network.poll();
        let connection = network.sockets.get_mut::<tcp::Socket>(handle);
        if count == 0 {
            return Ok(Ok(0));
        }
        if !connection.can_recv() {
            return Ok(if connection.may_recv() {
                Err(WOULD_BLOCK)
            } else {
                Ok(0)
            });
        }
        let received = connection.recv(|data| {
            let bytes = &data[..data.len().min(count)];
            let stored = store(bytes);
            let consumed = if peek {
                0
            } else {
                stored.as_ref().copied().unwrap_or(0)
            };
            (consumed, stored)
        });
        network.poll();
        match received {
            Ok(result) => match result? {
                0 => Ok(Err(14)), // EFAULT
                count => Ok(Ok(count)),
            },
            Err(_) => Ok(Err(104)), // ECONNRESET
        }
    }

    pub(super) fn poll_events(&self) -> u64 {
        self.poll_state(false).0
    }

    pub(super) fn poll_state(&self, edge: bool) -> (u64, [u64; 2]) {
        const READABLE: u64 = 0x0041; // POLLIN | POLLRDNORM
        const WRITABLE: u64 = 0x0104; // POLLOUT | POLLWRNORM
        const POLLERR: u64 = 0x0008;
        const POLLHUP: u64 = 0x0010;
        const POLLRDHUP: u64 = 0x2000;
        let mut network = self.network.borrow_mut();
        let endpoint = self.endpoint.get();
        if let Endpoint::Remote { id, .. } = endpoint {
            return network
                .egress
                .as_mut()
                .expect("network broker")
                .stream(id)
                .poll_state();
        }
        network.poll();
        let revisions = edge.then(|| self.revisions.get_or_init(Default::default));
        let handle = match endpoint {
            Endpoint::Unbound | Endpoint::Bound(_) => return (0, [0; 2]),
            Endpoint::Listener(bound) => {
                let Network {
                    listeners, sockets, ..
                } = &mut *network;
                let Some(listener) = listeners.get(&bound.port()) else {
                    return (0, [0; 2]);
                };
                let mut ready = false;
                for &handle in &listener.sockets {
                    let socket = sockets.get_mut::<tcp::Socket>(handle);
                    ready |= !matches!(socket.state(), State::Listen | State::SynReceived);
                    if let Some(revisions) = revisions {
                        socket.register_recv_waker(&Waker::from(revisions[0].clone()));
                    }
                }
                let revision = revisions.map_or(0, |revisions| {
                    listener
                        .revision
                        .wrapping_add(revisions[0].0.load(Ordering::Relaxed))
                });
                return (u64::from(ready) * READABLE, [revision, 0]);
            }
            Endpoint::Stream { handle, .. } => handle,
            Endpoint::Remote { .. } => unreachable!("Network broker handled remote socket"),
        };
        let socket = network.sockets.get_mut::<tcp::Socket>(handle);
        let revisions = if let Some(revisions) = revisions {
            socket.register_recv_waker(&Waker::from(revisions[0].clone()));
            socket.register_send_waker(&Waker::from(revisions[1].clone()));
            std::array::from_fn(|index| revisions[index].0.load(Ordering::Relaxed))
        } else {
            [0; 2]
        };
        let flags = match endpoint {
            Endpoint::Stream {
                connecting: true, ..
            } if socket.state() == State::Closed => {
                READABLE | WRITABLE | POLLERR | POLLHUP | POLLRDHUP
            }
            Endpoint::Stream {
                connecting: true, ..
            } if socket.state() == State::SynSent => 0,
            Endpoint::Stream { .. } => {
                let read = if socket.can_recv() || !socket.may_recv() {
                    READABLE
                } else {
                    0
                };
                let write = if socket.can_send() { WRITABLE } else { 0 };
                let closed = if !socket.may_recv() { POLLRDHUP } else { 0 };
                let hangup = if socket.state() == State::Closed {
                    POLLHUP
                } else {
                    0
                };
                read | write | closed | hangup
            }
            _ => unreachable!("Unbound socket has no poll state"),
        };
        (flags, revisions)
    }
}

impl Drop for TcpSocket {
    fn drop(&mut self) {
        let mut network = self.network.borrow_mut();
        match self.endpoint.get() {
            Endpoint::Unbound => {}
            Endpoint::Bound(address) => network.release(address.port(), true),
            Endpoint::Listener(address) => {
                if let Some(listener) = network.listeners.remove(&address.port()) {
                    for &handle in &listener.sockets {
                        network.sockets.get_mut::<tcp::Socket>(handle).abort();
                    }
                    network.poll();
                    for handle in listener.sockets {
                        network.sockets.remove(handle);
                    }
                }
                network.release(address.port(), true);
            }
            Endpoint::Stream {
                handle,
                local,
                owns_port,
                ..
            } => {
                network.sockets.get_mut::<tcp::Socket>(handle).close();
                network.closing.push(handle);
                network.poll();
                network.release(local.port(), owns_port);
            }
            Endpoint::Remote { id, local, .. } => {
                network.egress.as_mut().expect("network broker").close(id);
                network.release(local.port(), true);
            }
        }
    }
}
