use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::rc::Rc;
use std::time::Instant as HostInstant;

use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Loopback, Medium};
use smoltcp::socket::tcp::{self, State};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};

pub(super) type SharedNetwork = Rc<RefCell<Network>>;
pub(super) const WOULD_BLOCK: i32 = 11;
pub(super) const BUFFER_SIZE: usize = 16 * 1024;
const MAX_TCP_SOCKETS: usize = 256;
const FIRST_EPHEMERAL_PORT: u16 = 49152;

pub(super) struct Network {
    interface: Interface,
    device: Loopback,
    sockets: SocketSet<'static>,
    closing: Vec<SocketHandle>,
    ports: BTreeMap<u16, usize>,
    next_port: u16,
    start: HostInstant,
}

impl Network {
    pub(super) fn new() -> Self {
        let mut device = Loopback::new(Medium::Ip);
        let mut interface =
            Interface::new(Config::new(HardwareAddress::Ip), &mut device, Instant::ZERO);
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv4(Ipv4Addr::LOCALHOST), 8))
                .expect("room for the IPv4 loopback address");
        });
        Self {
            interface,
            device,
            sockets: SocketSet::new(Vec::new()),
            closing: Vec::new(),
            ports: BTreeMap::new(),
            next_port: FIRST_EPHEMERAL_PORT,
            start: HostInstant::now(),
        }
    }

    fn poll(&mut self) {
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
            tcp::SocketBuffer::new(vec![0; BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; BUFFER_SIZE]),
        )))
    }

    fn reserve(&mut self, mut address: SocketAddrV4) -> Result<SocketAddrV4, i32> {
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
        let std::collections::btree_map::Entry::Vacant(entry) = self.ports.entry(address.port())
        else {
            return Err(98); // EADDRINUSE
        };
        entry.insert(1);
        Ok(address)
    }

    fn release(&mut self, port: u16) {
        if let Some(count) = self.ports.get_mut(&port) {
            *count -= 1;
            if *count == 0 {
                self.ports.remove(&port);
            }
        }
    }

    fn listen(&mut self, address: SocketAddrV4) -> Result<SocketHandle, i32> {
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
}

#[derive(Clone, Copy)]
enum Endpoint {
    Unbound,
    Bound(SocketAddrV4),
    Listener(SocketAddrV4, SocketHandle),
    Stream {
        handle: SocketHandle,
        local: SocketAddrV4,
        peer: SocketAddrV4,
        connecting: bool,
    },
}

pub(super) struct TcpSocket {
    network: SharedNetwork,
    endpoint: Cell<Endpoint>,
    pub(super) nonblocking: Cell<bool>,
}

impl TcpSocket {
    pub(super) fn new(network: SharedNetwork, nonblocking: bool) -> Self {
        Self {
            network,
            endpoint: Cell::new(Endpoint::Unbound),
            nonblocking: Cell::new(nonblocking),
        }
    }

    pub(super) fn bind(&self, address: SocketAddrV4) -> Result<(), i32> {
        if !matches!(self.endpoint.get(), Endpoint::Unbound) {
            return Err(22); // EINVAL
        }
        if *address.ip() != Ipv4Addr::LOCALHOST && !address.ip().is_unspecified() {
            return Err(99); // EADDRNOTAVAIL
        }
        let address = self.network.borrow_mut().reserve(address)?;
        self.endpoint.set(Endpoint::Bound(address));
        Ok(())
    }

    pub(super) fn listen(&self) -> Result<(), i32> {
        if matches!(self.endpoint.get(), Endpoint::Unbound) {
            self.bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
        }
        let Endpoint::Bound(address) = self.endpoint.get() else {
            return if matches!(self.endpoint.get(), Endpoint::Listener(..)) {
                Ok(())
            } else {
                Err(22)
            };
        };
        let handle = self.network.borrow_mut().listen(address)?;
        self.endpoint.set(Endpoint::Listener(address, handle));
        Ok(())
    }

    pub(super) fn connect(&self, peer: SocketAddrV4) -> Result<(), i32> {
        if *peer.ip() != Ipv4Addr::LOCALHOST {
            return Err(101); // ENETUNREACH
        }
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
                });
                (handle, local, true)
            }
            Endpoint::Stream {
                handle,
                local,
                peer: pending,
                connecting: true,
            } if pending == peer => (handle, local, false),
            Endpoint::Stream { .. } => return Err(106), // EISCONN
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

    pub(super) fn accept(&self, nonblocking: bool) -> Result<Self, i32> {
        let Endpoint::Listener(bound, handle) = self.endpoint.get() else {
            return Err(22); // EINVAL
        };
        let mut network = self.network.borrow_mut();
        network.poll();
        let connection = network.sockets.get::<tcp::Socket>(handle);
        if matches!(connection.state(), State::Listen | State::SynReceived) {
            return Err(WOULD_BLOCK);
        }
        let (Some(local), Some(peer)) = (connection.local_endpoint(), connection.remote_endpoint())
        else {
            let replacement = network.listen(bound)?;
            self.endpoint.set(Endpoint::Listener(bound, replacement));
            network.sockets.remove(handle);
            return Err(103); // ECONNABORTED
        };
        let IpAddress::Ipv4(local_ip) = local.addr;
        let IpAddress::Ipv4(peer_ip) = peer.addr;
        let replacement = network.listen(bound)?;
        self.endpoint.set(Endpoint::Listener(bound, replacement));
        *network.ports.entry(bound.port()).or_default() += 1;
        let connection = Self::new(self.network.clone(), nonblocking);
        connection.endpoint.set(Endpoint::Stream {
            handle,
            local: SocketAddrV4::new(local_ip, local.port),
            peer: SocketAddrV4::new(peer_ip, peer.port),
            connecting: false,
        });
        Ok(connection)
    }

    pub(super) fn local_addr(&self) -> SocketAddrV4 {
        match self.endpoint.get() {
            Endpoint::Unbound => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            Endpoint::Bound(address)
            | Endpoint::Listener(address, _)
            | Endpoint::Stream { local: address, .. } => address,
        }
    }

    pub(super) fn peer_addr(&self) -> Result<SocketAddrV4, i32> {
        match self.endpoint.get() {
            Endpoint::Stream {
                peer,
                connecting: false,
                ..
            } => Ok(peer),
            _ => Err(107), // ENOTCONN
        }
    }

    pub(super) fn send(&self, data: &[u8]) -> Result<usize, i32> {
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
        const READABLE: u64 = 0x0041; // POLLIN | POLLRDNORM
        const WRITABLE: u64 = 0x0104; // POLLOUT | POLLWRNORM
        let mut network = self.network.borrow_mut();
        network.poll();
        match self.endpoint.get() {
            Endpoint::Unbound | Endpoint::Bound(_) => 0,
            Endpoint::Listener(_, handle) => {
                let socket = network.sockets.get::<tcp::Socket>(handle);
                if !matches!(socket.state(), State::Listen | State::SynReceived) {
                    READABLE
                } else {
                    0
                }
            }
            Endpoint::Stream { handle, .. } => {
                let socket = network.sockets.get::<tcp::Socket>(handle);
                let read = if socket.can_recv() || !socket.may_recv() {
                    READABLE
                } else {
                    0
                };
                let write = if socket.can_send() { WRITABLE } else { 0 };
                read | write
            }
        }
    }
}

impl Drop for TcpSocket {
    fn drop(&mut self) {
        let mut network = self.network.borrow_mut();
        match self.endpoint.get() {
            Endpoint::Unbound => {}
            Endpoint::Bound(address) => network.release(address.port()),
            Endpoint::Listener(address, handle) => {
                network.sockets.get_mut::<tcp::Socket>(handle).abort();
                network.poll();
                network.sockets.remove(handle);
                network.release(address.port());
            }
            Endpoint::Stream { handle, local, .. } => {
                network.sockets.get_mut::<tcp::Socket>(handle).close();
                network.closing.push(handle);
                network.poll();
                network.release(local.port());
            }
        }
    }
}
