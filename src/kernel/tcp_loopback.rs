use super::inet::{Family, Inet, Scope};
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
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

#[path = "tcp_options.rs"]
mod options;
pub(super) use options::LingerWait;
use options::{Closing, TransportOptions};

pub(super) type SharedNetwork = Rc<RefCell<Network>>;
pub(super) const WOULD_BLOCK: i32 = 11;
pub(super) const BUFFER_SIZE: usize = 16 * 1024;
// Leave room for a burst before the peer starts reading. Keep the send
// queue and the per-syscall copy buffer at one chunk each.
const RECEIVE_QUEUE_BYTES: usize = 2 * BUFFER_SIZE;
const MAX_TCP_SOCKETS: usize = 256;
const FIRST_EPHEMERAL_PORT: u16 = 49152;

pub(super) struct Network {
    pub(super) route_ports: super::netlink::Ports,
    pub(super) tun: super::tun::Devices,
    pub(super) egress: Option<Egress>,
    interface: Interface,
    device: Loopback,
    sockets: SocketSet<'static>,
    closing: Vec<Closing>,
    resets: BTreeMap<SocketHandle, i32>,
    abort_on_data: BTreeSet<SocketHandle>,
    ports: BTreeMap<(u16, Scope), Port>,
    listeners: BTreeMap<u64, Listener>,
    next_listener: u64,
    next_port: u16,
    udp_ports: BTreeMap<(u16, Scope), Rc<ReceiveQueue>>,
    next_udp_port: u16,
    start: HostInstant,
}

struct Port {
    bound: usize,
    reuse: bool,
    // Only opt-in sockets created under the same effective UID may share
    // this local address. Each listener retains its own backlog and options.
    shared_by: Option<(u32, IpAddr)>,
    listeners: VecDeque<u64>,
    accepted: usize,
}

struct Listener {
    backlog: usize,
    options: TransportOptions,
    sockets: Vec<SocketHandle>,
    revision: u64,
}

fn receive_end(error: tcp::RecvError) -> Result<usize, i32> {
    match error {
        tcp::RecvError::Finished => Ok(0),
        tcp::RecvError::InvalidState => Err(104), // ECONNRESET
    }
}

fn vacant<T>(table: &BTreeMap<(u16, Scope), T>, port: u16, scope: Scope) -> bool {
    !table
        .range((port, Scope::V4)..=(port, Scope::Dual))
        .any(|(&(_, existing), _)| scope.conflicts(existing))
}

fn reset_errno(socket: &tcp::Socket<'_>) -> i32 {
    match socket.state() {
        State::SynSent => 111,  // ECONNREFUSED
        State::CloseWait => 32, // EPIPE after peer FIN
        _ => 104,               // ECONNRESET
    }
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
            addresses
                .push(IpCidr::new(IpAddress::Ipv6(Ipv6Addr::LOCALHOST), 128))
                .expect("room for the IPv6 loopback address");
        });
        Self {
            egress,
            tun: super::tun::Devices::default(),
            route_ports: super::netlink::Ports::default(),
            interface,
            device,
            sockets: SocketSet::new(Vec::new()),
            closing: Vec::new(),
            resets: BTreeMap::new(),
            abort_on_data: BTreeSet::new(),
            ports: BTreeMap::new(),
            listeners: BTreeMap::new(),
            next_listener: 0,
            next_port: FIRST_EPHEMERAL_PORT,
            udp_ports: BTreeMap::new(),
            next_udp_port: FIRST_EPHEMERAL_PORT,
            start: HostInstant::now(),
        }
    }

    pub(super) fn reserve_udp(
        &mut self,
        requested: u16,
        scope: Scope,
        queue: Rc<ReceiveQueue>,
    ) -> Result<u16, i32> {
        let port = if requested != 0 {
            requested
        } else {
            (FIRST_EPHEMERAL_PORT..=u16::MAX)
                .find_map(|_| {
                    let port = self.next_udp_port;
                    self.next_udp_port = port.checked_add(1).unwrap_or(FIRST_EPHEMERAL_PORT);
                    vacant(&self.udp_ports, port, scope).then_some(port)
                })
                .ok_or(98)?
        };
        if !vacant(&self.udp_ports, port, scope) {
            return Err(98); // EADDRINUSE
        }
        self.udp_ports.insert((port, scope), queue);
        Ok(port)
    }

    pub(super) fn release_udp(&mut self, port: u16, scope: Scope) {
        self.udp_ports.remove(&(port, scope));
    }

    pub(super) fn deliver_udp(&self, port: u16, peer: SocketAddr, data: Vec<u8>) -> bool {
        self.udp_ports
            .get(&(port, Scope::V4))
            .or_else(|| self.udp_ports.get(&(port, Scope::Dual)))
            .is_some_and(|queue| queue.deliver(Ipv4Addr::LOCALHOST.into(), peer, data, 64))
    }

    pub(super) fn deliver_local_udp(
        &self,
        destination: SocketAddr,
        peer: SocketAddr,
        data: Vec<u8>,
        ttl: u8,
    ) -> bool {
        let port = destination.port();
        self.udp_ports
            .get(&(port, Scope::native(destination)))
            .or_else(|| self.udp_ports.get(&(port, Scope::Dual)))
            .is_some_and(|queue| queue.deliver(destination.ip(), peer, data, ttl))
    }

    pub(super) fn pump_egress(&mut self) -> std::io::Result<Option<bool>> {
        let Some(egress) = &mut self.egress else {
            return Ok(None);
        };
        let progress = egress.pump()?;
        for (id, port, data) in egress.datagrams() {
            if id >= INCOMING_ID {
                self.deliver_udp(port, incoming_peer(id).into(), data);
            } else if let Ok(local) = u16::try_from(id) {
                self.deliver_udp(local, (Ipv4Addr::LOCALHOST, port).into(), data);
            }
        }
        Ok(Some(progress))
    }

    pub(super) fn next_deadline(&mut self) -> Option<HostInstant> {
        let now = Instant::from_millis(self.start.elapsed().as_millis() as i64);
        self.interface
            .poll_at(now, &self.sockets)
            .and_then(|deadline| {
                self.start
                    .checked_add(Duration::from_millis(deadline.total_millis().max(0) as u64))
            })
    }

    pub(super) fn poll(&mut self) {
        let now = Instant::from_millis(self.start.elapsed().as_millis() as i64);
        while self
            .interface
            .poll(now, &mut self.device, &mut self.sockets)
            != PollResult::None
        {}
        self.closing.retain_mut(|entry| {
            let handle = entry.handle;
            let state = self.sockets.get::<tcp::Socket>(handle).state();
            if !options::awaiting_fin_ack(state) {
                entry.waiting = None;
            }
            if matches!(state, State::Closed | State::TimeWait) {
                self.sockets.remove(handle);
                false
            } else {
                true
            }
        });
    }

    // Linux resets a connection on new data in FIN_WAIT with receive
    // shutdown. Abort before loopback delivery to preserve older unread data.
    fn check_shutdown_peer(&mut self, sender: SocketHandle) {
        let socket = self.sockets.get::<tcp::Socket>(sender);
        let Some(&receiver) = self.abort_on_data.iter().find(|&&handle| {
            let peer = self.sockets.get::<tcp::Socket>(handle);
            matches!(peer.state(), State::FinWait1 | State::FinWait2)
                && peer.local_endpoint() == socket.remote_endpoint()
                && peer.remote_endpoint() == socket.local_endpoint()
        }) else {
            return;
        };
        self.abort_on_data.remove(&receiver);
        self.resets.insert(receiver, 104);
        self.resets.insert(sender, reset_errno(socket));
        self.sockets.get_mut::<tcp::Socket>(receiver).abort();
    }

    fn add_socket(&mut self, options: TransportOptions) -> Result<SocketHandle, i32> {
        self.poll();
        if self.sockets.iter().count() >= MAX_TCP_SOCKETS {
            return Err(105); // ENOBUFS
        }
        let handle = self.sockets.add(options.create());
        self.resets.remove(&handle);
        Ok(handle)
    }

    fn reserve(
        &mut self,
        mut address: SocketAddr,
        scope: Scope,
        reuse: bool,
        reuse_uid: Option<u32>,
    ) -> Result<SocketAddr, i32> {
        if address.port() == 0 {
            let port = (FIRST_EPHEMERAL_PORT..=u16::MAX)
                .find_map(|_| {
                    let port = self.next_port;
                    self.next_port = port.checked_add(1).unwrap_or(FIRST_EPHEMERAL_PORT);
                    vacant(&self.ports, port, scope).then_some(port)
                })
                .ok_or(98)?; // EADDRINUSE
            address.set_port(port);
        }
        use std::collections::btree_map::Entry;
        let port = address.port();
        if self
            .ports
            .range((port, Scope::V4)..=(port, Scope::Dual))
            .any(|(&(_, other), _)| scope != other && scope.conflicts(other))
        {
            return Err(98);
        }
        let shared_by = reuse_uid.map(|uid| (uid, address.ip()));
        match self.ports.entry((port, scope)) {
            Entry::Vacant(entry) => {
                entry.insert(Port {
                    bound: 1,
                    reuse,
                    shared_by,
                    listeners: VecDeque::new(),
                    accepted: 0,
                });
            }
            Entry::Occupied(mut entry) => {
                let port = entry.get_mut();
                if port.bound == 0 && reuse && port.reuse {
                    port.shared_by = shared_by;
                } else if shared_by.is_none() || port.shared_by != shared_by {
                    return Err(98); // EADDRINUSE
                }
                port.bound += 1;
            }
        }
        Ok(address)
    }

    fn release(&mut self, number: (u16, Scope), bound: bool) {
        if let Some(port) = self.ports.get_mut(&number) {
            if bound {
                port.bound -= 1;
            } else {
                port.accepted -= 1;
            }
            if port.bound == 0 && port.accepted == 0 {
                self.ports.remove(&number);
            }
        }
    }

    fn listen_socket(
        &mut self,
        port: u16,
        scope: Scope,
        options: TransportOptions,
    ) -> Result<SocketHandle, i32> {
        let handle = self.add_socket(options)?;
        let endpoint = IpListenEndpoint {
            addr: scope.loopback().map(IpAddress::from),
            port,
        };
        match self.sockets.get_mut::<tcp::Socket>(handle).listen(endpoint) {
            Ok(()) => Ok(handle),
            Err(tcp::ListenError::InvalidState | tcp::ListenError::Unaddressable) => {
                self.sockets.remove(handle);
                Err(22) // EINVAL
            }
        }
    }

    fn prepare_incoming(&mut self, peer: SocketAddr) -> Result<(), i32> {
        self.poll();
        let port = peer.port();
        let native = Scope::native(peer);
        let scope = if self.ports.contains_key(&(port, native)) {
            native
        } else {
            Scope::Dual
        };
        let Some(group) = self.ports.get_mut(&(port, scope)) else {
            return Ok(());
        };
        // Choose one accept queue per new connection. Existing flows stay
        // attached to that listener even if group membership later changes.
        let mut selected = None;
        for _ in 0..group.listeners.len() {
            let id = group.listeners[0];
            group.listeners.rotate_left(1);
            let listener = self.listeners.get(&id).ok_or(22)?;
            if listener
                .sockets
                .iter()
                .any(|&handle| self.sockets.get::<tcp::Socket>(handle).state() == State::Listen)
            {
                return Ok(());
            }
            if listener.sockets.len() < listener.backlog {
                selected = Some((id, listener.options));
                break;
            }
        }
        let Some((id, options)) = selected else {
            return Ok(());
        };
        let handle = self.listen_socket(port, scope, options)?;
        let listener = self.listeners.get_mut(&id).ok_or(22)?;
        listener.sockets.push(handle);
        listener.revision = listener.revision.wrapping_add(1);
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Endpoint {
    Unbound,
    Bound(SocketAddr),
    Listener(SocketAddr, u64),
    Stream {
        handle: SocketHandle,
        local: SocketAddr,
        peer: SocketAddr,
        connecting: bool,
        owns_port: bool,
    },
    Remote {
        id: u32,
        local: SocketAddr,
        peer: SocketAddrV4,
        connecting: bool,
    },
}

pub(super) struct TcpSocket {
    pub(super) inet: Inet,
    network: SharedNetwork,
    endpoint: Cell<Endpoint>,
    read_shutdown: Cell<bool>,
    pub(super) nonblocking: Cell<bool>,
    no_delay: Cell<bool>,
    options: Cell<TransportOptions>,
    pub(super) linger: Cell<(bool, u32)>,
    reuse_address: Cell<bool>,
    reuse_port: Cell<bool>,
    owner_uid: u32,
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
        Self::with_inet(network, nonblocking, Inet::new(Family::V4), 0)
    }

    pub(super) fn with_inet(
        network: SharedNetwork,
        nonblocking: bool,
        inet: Inet,
        owner_uid: u32,
    ) -> Self {
        Self {
            inet,
            network,
            endpoint: Cell::new(Endpoint::Unbound),
            read_shutdown: Cell::new(false),
            nonblocking: Cell::new(nonblocking),
            no_delay: Cell::new(false),
            options: Cell::default(),
            linger: Cell::default(),
            reuse_address: Cell::new(false),
            reuse_port: Cell::new(false),
            owner_uid,
            keepalive: Cell::default(),
            revisions: OnceCell::new(),
        }
    }

    pub(super) fn socket_error(&self) -> u32 {
        if let Endpoint::Stream { handle, .. } = self.endpoint.get()
            && let Some(errno) = self.network.borrow_mut().resets.remove(&handle)
        {
            return errno as u32;
        }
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
                    self.endpoint.set(Endpoint::Bound(
                        (Ipv4Addr::UNSPECIFIED, local.port()).into(),
                    ));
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
            | Endpoint::Listener(local, _)
            | Endpoint::Stream {
                local,
                owns_port: true,
                ..
            }
            | Endpoint::Remote { local, .. } => local.port(),
            _ => return,
        };
        if let Some(port) = self
            .network
            .borrow_mut()
            .ports
            .get_mut(&(port, self.inet.scope()))
        {
            port.reuse = value;
        }
    }

    pub(super) fn reuse_port(&self) -> bool {
        self.reuse_port.get()
    }

    pub(super) fn set_reuse_port(&self, value: bool) -> Result<(), i32> {
        if value == self.reuse_port() {
            return Ok(());
        }
        match self.endpoint.get() {
            Endpoint::Unbound => {}
            Endpoint::Bound(local) | Endpoint::Listener(local, _) => {
                let mut network = self.network.borrow_mut();
                let port = network
                    .ports
                    .get_mut(&(local.port(), self.inet.scope()))
                    .ok_or(22)?;
                // Never grant one member permission to change another
                // owner's binding or detach an active group.
                if port.bound != 1 {
                    return Err(22);
                }
                port.shared_by = value.then_some((self.owner_uid, local.ip()));
            }
            _ => return Err(22),
        }
        self.reuse_port.set(value);
        Ok(())
    }

    pub(super) fn bind(&self, address: SocketAddr) -> Result<(), i32> {
        self.reserve_address(address, true)
    }

    fn reserve_address(&self, address: SocketAddr, explicit: bool) -> Result<(), i32> {
        if !matches!(self.endpoint.get(), Endpoint::Unbound) {
            return Err(22); // EINVAL
        }
        if !address.ip().is_unspecified() && Scope::native(address).loopback() != Some(address.ip())
        {
            return Err(99); // EADDRNOTAVAIL
        }
        let scope = self.inet.bind_scope(address)?;
        let address = self.network.borrow_mut().reserve(
            address,
            scope,
            self.reuse_address(),
            self.reuse_port().then_some(self.owner_uid),
        )?;
        self.inet.record_bind(scope, explicit);
        self.endpoint.set(Endpoint::Bound(address));
        Ok(())
    }

    pub(super) fn listening(&self) -> bool {
        matches!(self.endpoint.get(), Endpoint::Listener(..))
    }

    pub(super) fn listen(&self, backlog: i32) -> Result<(), i32> {
        if matches!(self.endpoint.get(), Endpoint::Unbound) {
            self.bind(self.inet.family.unspecified())?;
        }
        let backlog = (backlog as u32 as usize).clamp(1, MAX_TCP_SOCKETS);
        let mut network = self.network.borrow_mut();
        let address = match self.endpoint.get() {
            Endpoint::Bound(address) => address,
            Endpoint::Listener(_, id) => {
                network.listeners.get_mut(&id).ok_or(22)?.backlog = backlog;
                return Ok(());
            }
            _ => return Err(22),
        };
        if network.listeners.len() >= MAX_TCP_SOCKETS {
            return Err(105);
        }
        let id = network.next_listener;
        network.next_listener = id.wrapping_add(1);
        network
            .ports
            .get_mut(&(address.port(), self.inet.scope()))
            .ok_or(22)?
            .listeners
            .push_back(id);
        network.listeners.insert(
            id,
            Listener {
                backlog,
                options: self.options.get(),
                sockets: Vec::new(),
                revision: 0,
            },
        );
        self.endpoint.set(Endpoint::Listener(address, id));
        Ok(())
    }

    pub(super) fn connect(&self, peer: SocketAddr, events: super::Events<'_>) -> Result<(), i32> {
        let peer = self.inet.destination(peer)?;
        // An IPv6 socket, including a mapped IPv4 destination, has no path
        // to the host broker or to a guest-to-host port redirect.
        if self.inet.family == Family::V4
            && let SocketAddr::V4(v4) = peer
            && (*v4.ip() != Ipv4Addr::LOCALHOST
                || self
                    .network
                    .borrow()
                    .egress
                    .as_ref()
                    .is_some_and(|egress| egress.redirects(v4, Transport::Tcp)))
        {
            return self.connect_remote(v4, events);
        }
        self.connect_local(peer)
    }

    pub(super) fn connect_local(&self, peer: impl Into<SocketAddr>) -> Result<(), i32> {
        let peer = peer.into();
        if Some(peer.ip()) != Scope::native(peer).loopback() {
            return Err(101); // ENETUNREACH
        }
        if peer.port() == 0 {
            return Err(111); // ECONNREFUSED
        }
        if matches!(self.endpoint.get(), Endpoint::Unbound) {
            self.reserve_address(SocketAddr::new(peer.ip(), 0), false)?;
        }
        let mut network = self.network.borrow_mut();
        let (handle, local, started) = match self.endpoint.get() {
            Endpoint::Bound(mut local) => {
                local.set_ip(peer.ip());
                // A shared local port still cannot identify two active
                // streams with identical endpoints.
                if self.reuse_port()
                    && network.sockets.iter().any(|(_, socket)| {
                        let smoltcp::socket::Socket::Tcp(socket) = socket;
                        socket.local_endpoint() == Some(local.into())
                            && socket.remote_endpoint() == Some(peer.into())
                    })
                {
                    return Err(99); // EADDRNOTAVAIL
                }
                network.prepare_incoming(peer)?;
                let handle = network.add_socket(self.options.get())?;
                let Network {
                    interface, sockets, ..
                } = &mut *network;
                match sockets.get_mut::<tcp::Socket>(handle).connect(
                    interface.context(),
                    peer,
                    local,
                ) {
                    Ok(()) => {}
                    Err(tcp::ConnectError::InvalidState | tcp::ConnectError::Unaddressable) => {
                        sockets.remove(handle);
                        return Err(22); // EINVAL
                    }
                }
                self.read_shutdown.set(false);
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
                        network.reserve(
                            (source, 0).into(),
                            Scope::V4,
                            self.reuse_address(),
                            None,
                        )?,
                        true,
                    ),
                    Endpoint::Bound(address) if address.ip().is_unspecified() => {
                        ((source, address.port()).into(), false)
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
                            network.release((local.port(), Scope::V4), true);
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
                self.endpoint.set(Endpoint::Bound(
                    (Ipv4Addr::UNSPECIFIED, local.port()).into(),
                ));
                Err(error)
            }
        }
    }

    pub(super) fn accept(&self, nonblocking: bool) -> Result<Self, i32> {
        let Endpoint::Listener(bound, id) = self.endpoint.get() else {
            return Err(22); // EINVAL
        };
        let mut network = self.network.borrow_mut();
        network.poll();
        let listener = network.listeners.get(&id).ok_or(22)?;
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
            .get_mut(&id)
            .ok_or(22)?
            .sockets
            .remove(index);
        let connection = network.sockets.get_mut::<tcp::Socket>(handle);
        let (Some(local), Some(peer)) = (connection.local_endpoint(), connection.remote_endpoint())
        else {
            network.sockets.remove(handle);
            return Err(103); // ECONNABORTED
        };
        connection.set_nagle_enabled(!self.no_delay());
        connection.set_keep_alive(self.keepalive_interval());
        network
            .ports
            .get_mut(&(bound.port(), self.inet.scope()))
            .ok_or(22)?
            .accepted += 1;
        let connection = Self::with_inet(
            self.network.clone(),
            nonblocking,
            self.inet.clone(),
            self.owner_uid,
        );
        connection.options.set(self.options.get());
        connection.linger.set(self.linger.get());
        connection.no_delay.set(self.no_delay());
        connection.reuse_address.set(self.reuse_address());
        connection.reuse_port.set(self.reuse_port());
        connection.keepalive.set(self.keepalive());
        connection.endpoint.set(Endpoint::Stream {
            handle,
            local: local.into(),
            peer: peer.into(),
            connecting: false,
            owns_port: false,
        });
        Ok(connection)
    }

    pub(super) fn local_addr(&self) -> SocketAddr {
        self.inet.name(match self.endpoint.get() {
            Endpoint::Unbound => self.inet.family.unspecified(),
            Endpoint::Bound(address)
            | Endpoint::Listener(address, _)
            | Endpoint::Stream { local: address, .. }
            | Endpoint::Remote { local: address, .. } => address,
        })
    }

    pub(super) fn peer_addr(&self) -> Result<SocketAddr, i32> {
        match self.endpoint.get() {
            Endpoint::Stream {
                peer,
                connecting: false,
                ..
            } => Ok(self.inet.name(peer)),
            Endpoint::Remote { id, peer, .. } => self
                .network
                .borrow_mut()
                .egress
                .as_mut()
                .expect("network broker")
                .stream(id)
                .connected()
                .map(|()| peer.into())
                .map_err(|_| 107),
            _ => Err(107), // ENOTCONN
        }
    }

    pub(super) fn shutdown(&self, how: u32) -> Result<(), i32> {
        if how > 2 {
            return Err(22); // EINVAL
        }
        if let Endpoint::Remote { id, .. } = self.endpoint.get() {
            let mut network = self.network.borrow_mut();
            let stream = network.egress.as_mut().expect("network broker").stream(id);
            if stream.connected().is_err() {
                return Err(107); // ENOTCONN
            }
            if how != 1 {
                stream.shutdown_read();
            }
            if how != 0 {
                stream.shutdown_write();
            }
            return Ok(());
        }
        if matches!(self.endpoint.get(), Endpoint::Listener(..)) {
            return Err(107);
        }
        // Linux records receive shutdown even on a fresh TCP socket that
        // returns ENOTCONN. A subsequent connect starts with a clean state.
        if how != 1 {
            self.read_shutdown.set(true);
        }
        let Endpoint::Stream {
            handle,
            connecting: false,
            ..
        } = self.endpoint.get()
        else {
            return Err(107);
        };
        let mut network = self.network.borrow_mut();
        let socket = network.sockets.get_mut::<tcp::Socket>(handle);
        if matches!(socket.state(), State::Closed | State::TimeWait) {
            return Err(107);
        }
        if how != 0 {
            socket.close();
        }
        if self.read_shutdown.get() && matches!(socket.state(), State::FinWait1 | State::FinWait2) {
            network.abort_on_data.insert(handle);
        }
        network.poll();
        Ok(())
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
        if let Some(errno) = network.resets.remove(&handle) {
            return Err(errno);
        }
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
        let count = match connection.send_slice(data) {
            Ok(count) => count,
            Err(tcp::SendError::InvalidState) => return Err(32), // EPIPE
        };
        if count > 0 && !network.abort_on_data.is_empty() {
            network.check_shutdown_peer(handle);
        }
        network.poll();
        Ok(count)
    }

    pub(super) fn peek_all<E>(
        &self,
        count: usize,
        nonblocking: bool,
        store: impl FnOnce(&[u8]) -> Result<usize, E>,
    ) -> Result<Result<usize, i32>, E> {
        // The broker can only supply its next chunk after consumption.
        let Endpoint::Stream { handle, .. } = self.endpoint.get() else {
            return self.receive(count, true, store);
        };
        let mut network = self.network.borrow_mut();
        network.poll();
        let socket = network.sockets.get_mut::<tcp::Socket>(handle);
        let target = count.min(socket.recv_capacity());
        let available = target.min(socket.recv_queue());
        if available < target
            && (!nonblocking || available == 0)
            && !self.read_shutdown.get()
            && matches!(
                socket.state(),
                State::Established | State::FinWait1 | State::FinWait2
            )
        {
            return Ok(Err(WOULD_BLOCK));
        }
        if available == 0 {
            return Ok(if let Some(errno) = network.resets.remove(&handle) {
                Err(errno)
            } else {
                Ok(0)
            });
        }
        let prefix = match socket.peek(available) {
            Ok(prefix) => prefix,
            Err(error) => return Ok(receive_end(error)),
        };
        let copied = if prefix.len() == available {
            store(prefix)?
        } else {
            // Only a prefix wrapping around the TCP receive ring needs a copy.
            let mut data = vec![0; available];
            let n = match socket.peek_slice(&mut data) {
                Ok(n) => n,
                Err(error) => return Ok(receive_end(error)),
            };
            store(&data[..n])?
        };
        Ok(match copied {
            0 => Err(14),
            copied => Ok(copied),
        })
    }

    pub(super) fn receive<E>(
        &self,
        count: usize,
        peek: bool,
        store: impl FnOnce(&[u8]) -> Result<usize, E>,
    ) -> Result<Result<usize, i32>, E> {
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
            return Ok(if connection.may_recv() && !self.read_shutdown.get() {
                Err(WOULD_BLOCK)
            } else if let Some(errno) = network.resets.remove(&handle) {
                Err(errno)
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
            Err(error) => Ok(receive_end(error)),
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
            Endpoint::Unbound | Endpoint::Bound(_) => {
                let read = if self.read_shutdown.get() {
                    READABLE | POLLRDHUP
                } else {
                    0
                };
                return (WRITABLE | POLLHUP | read, [0; 2]);
            }
            Endpoint::Listener(_, id) => {
                let Network {
                    listeners, sockets, ..
                } = &mut *network;
                let Some(listener) = listeners.get(&id) else {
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
                // tcp_poll reports peer FIN even with unread bytes. A send
                // after SHUT_WR completes immediately with EPIPE.
                let read_closed = self.read_shutdown.get()
                    || !matches!(
                        socket.state(),
                        State::Established | State::FinWait1 | State::FinWait2
                    );
                let write_closed = !socket.may_send();
                let read = if read_closed {
                    READABLE | POLLRDHUP
                } else if socket.can_recv() {
                    READABLE
                } else {
                    0
                };
                let write = if write_closed || socket.can_send() {
                    WRITABLE
                } else {
                    0
                };
                let hangup = if read_closed && write_closed {
                    POLLHUP
                } else {
                    0
                };
                read | write | hangup
            }
            _ => unreachable!("Unbound socket has no poll state"),
        };
        let reset = if network.resets.contains_key(&handle) {
            POLLERR
        } else {
            0
        };
        (flags | reset, revisions)
    }
}

impl Drop for TcpSocket {
    fn drop(&mut self) {
        let mut network = self.network.borrow_mut();
        match self.endpoint.get() {
            Endpoint::Unbound => {}
            Endpoint::Bound(address) => network.release((address.port(), self.inet.scope()), true),
            Endpoint::Listener(address, id) => {
                if let Some(port) = network.ports.get_mut(&(address.port(), self.inet.scope())) {
                    port.listeners.retain(|&member| member != id);
                }
                if let Some(listener) = network.listeners.remove(&id) {
                    for &handle in &listener.sockets {
                        network.sockets.get_mut::<tcp::Socket>(handle).abort();
                    }
                    network.poll();
                    for handle in listener.sockets {
                        network.sockets.remove(handle);
                    }
                }
                network.release((address.port(), self.inet.scope()), true);
            }
            Endpoint::Stream {
                handle,
                local,
                owns_port,
                ..
            } => {
                network.close_local(handle, self.linger.get());
                network.poll();
                network.release((local.port(), self.inet.scope()), owns_port);
            }
            Endpoint::Remote { id, local, .. } => {
                network.egress.as_mut().expect("network broker").close(id);
                network.release((local.port(), Scope::V4), true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finished_receive_is_eof_not_a_reset() {
        assert_eq!(receive_end(tcp::RecvError::Finished), Ok(0));
        assert_eq!(receive_end(tcp::RecvError::InvalidState), Err(104));
    }

    #[test]
    fn failed_forward_preserves_tcp_input_for_a_retry() {
        let network = Rc::new(RefCell::new(Network::new(None)));
        let listener = TcpSocket::new(network.clone(), false);
        listener.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        listener.listen(1).unwrap();
        let peer = TcpSocket::new(network, false);
        peer.connect_local(listener.local_addr()).unwrap();
        let connection = listener.accept(false).unwrap();
        assert_eq!(peer.send(b"forward"), Ok(7));
        assert_eq!(
            connection.receive(7, false, |_| Err(WOULD_BLOCK)),
            Err(WOULD_BLOCK)
        );
        assert_eq!(
            connection.receive(7, false, |data| {
                assert_eq!(data, b"forward");
                Ok::<_, i32>(data.len())
            }),
            Ok(Ok(7))
        );
        assert_eq!(
            connection.receive(7, false, |_| Ok::<_, i32>(0)),
            Ok(Err(WOULD_BLOCK))
        );
    }

    #[test]
    fn sharing_a_tcp_port_requires_the_same_socket_owner() {
        let network = Rc::new(RefCell::new(Network::new(None)));
        let open = |uid| TcpSocket::with_inet(network.clone(), false, Inet::new(Family::V4), uid);
        let listener = open(1000);
        assert_eq!(listener.set_reuse_port(true), Ok(()));
        assert_eq!(listener.bind((Ipv4Addr::LOCALHOST, 0).into()), Ok(()));
        assert_eq!(listener.listen(1), Ok(()));
        let address = listener.local_addr();
        let other = open(1001);
        assert_eq!(other.set_reuse_port(true), Ok(()));
        assert_eq!(other.bind(address), Err(98));
        let member = open(1000);
        assert_eq!(member.set_reuse_port(true), Ok(()));
        assert_eq!(member.bind(address), Ok(()));
        assert_eq!(member.listen(1), Ok(()));
        drop(listener);
        assert_eq!(other.bind(address), Err(98));
        drop(member);
        assert_eq!(other.bind(address), Ok(()));
    }
}
