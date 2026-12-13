use super::super::inet::{Family, Inet};
use super::Iovec;
use super::unix_socket_syscalls::MessageError;
use crate::kernel::FileSlotError;
use crate::kernel::{KernelError, KernelResult};
use std::cell::Cell;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::Rc;

use crate::image::FileData;

use super::super::initramfs::FileMetadata;
use super::super::netlink::RouteSocket;
use super::super::tcp_loopback::{BUFFER_SIZE, WOULD_BLOCK};
use super::super::udp::UdpSocket;
use super::super::unix_socket::UnixSocket;
use super::generated::numbers::{
    SYS_ACCEPT, SYS_ACCEPT4, SYS_BIND, SYS_CONNECT, SYS_GETPEERNAME, SYS_GETSOCKNAME,
    SYS_GETSOCKOPT, SYS_LISTEN, SYS_RECVFROM, SYS_RECVMSG, SYS_SENDMSG, SYS_SENDTO, SYS_SETSOCKOPT,
    SYS_SHUTDOWN, SYS_SOCKET, SYS_SOCKETPAIR,
};
use super::{
    Descriptor, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_READ, FMODE_STREAM, FMODE_WRITE, O_CLOEXEC,
    O_NONBLOCK, SyscallContext, TcpSocket, entry, io, read_u64, write_u16, write_u32, write_u64,
};

#[path = "netlink_syscalls.rs"]
mod netlink_syscalls;
#[path = "socket_options.rs"]
mod socket_options;

#[path = "udp_syscalls.rs"]
mod udp_syscalls;

pub(super) const SOCK_STREAM: u32 = 1;
const IPPROTO_TCP: u64 = 6;
pub(super) const SOCK_DGRAM: u32 = 2;
const IPPROTO_UDP: u64 = 17;
pub(super) const SOCK_FLAGS: u32 = O_CLOEXEC as u32 | O_NONBLOCK;
const SOCKADDR_IN_SIZE: usize = 16;
const SOCKADDR_IN6_SIZE: usize = 28;
pub(super) const MSG_PEEK: u64 = 0x02;
pub(super) const MSG_DONTWAIT: u64 = 0x40;
pub(super) const MSG_NOSIGNAL: u64 = 0x4000;
// MSG_MORE is a packetization hint for streams. The transport may still
// deliver data immediately. UDP needs actual datagram assembly instead.
pub(super) const MSG_MORE: u64 = 0x8000;
const TCP_SEND_FLAGS: u64 = MSG_DONTWAIT | MSG_NOSIGNAL | MSG_MORE;
pub(super) const EFAULT: i32 = 14;
pub(super) const SOCKADDR_STORAGE: u32 = 128;

#[derive(Debug, thiserror::Error)]
pub(super) enum AddressError {
    #[error("Socket address rejected with errno {0}")]
    Guest(i32),
    #[error(transparent)]
    Internal(KernelError),
}

pub(super) fn errno(error: i32) -> u64 {
    (-i64::from(error)) as u64
}

// Only for calls whose successful completion has no payload.
pub(super) fn address_result(result: Result<(), AddressError>) -> KernelResult<u64> {
    match result {
        Ok(()) => Ok(0),
        Err(AddressError::Guest(error)) => Ok(errno(error)),
        Err(AddressError::Internal(error)) => Err(error),
    }
}

pub(in super::super) enum Socket<'image> {
    Tcp(TcpSocket),
    Udp(UdpSocket),
    Route(RouteSocket),
    Unix(UnixSocket<'image>),
}

impl Socket<'_> {
    fn inet(&self) -> Option<&Inet> {
        match self {
            Self::Tcp(tcp) => Some(&tcp.inet),
            Self::Udp(udp) => Some(&udp.inet),
            Self::Unix(_) | Self::Route(_) => None,
        }
    }

    pub(super) fn nonblocking(&self) -> &Cell<bool> {
        match self {
            Self::Tcp(socket) => &socket.nonblocking,
            Self::Udp(socket) => &socket.nonblocking,
            Self::Unix(socket) => &socket.nonblocking,
            Self::Route(socket) => &socket.nonblocking,
        }
    }

    pub(super) fn poll_events(&self) -> u64 {
        match self {
            Self::Tcp(socket) => socket.poll_events(),
            Self::Udp(socket) => socket.poll_state().0,
            Self::Route(socket) => socket.poll_state().0,
            Self::Unix(socket) => socket.poll_events(),
        }
    }

    pub(super) fn poll_state(&self, edge: bool) -> (u64, [u64; 2]) {
        match self {
            Self::Tcp(socket) => socket.poll_state(edge),
            Self::Udp(socket) => socket.poll_state(),
            Self::Route(socket) => socket.poll_state(),
            Self::Unix(socket) => (socket.poll_events(), socket.poll_revisions()),
        }
    }
}

impl<'image> SyscallContext<'_, 'image> {
    pub(super) fn socket_call(
        &mut self,
        memory: &mut [u8],
        call: u64,
        regs: u64,
    ) -> KernelResult<u64> {
        if call == SYS_SOCKETPAIR {
            return self.socketpair(memory, regs);
        }
        let first = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let second = read_u64(memory, regs + 8)?;
        let third = read_u64(memory, regs + 16)?;
        if call == SYS_SOCKET {
            if first == u64::from(super::unix_socket_syscalls::AF_UNIX) {
                return self.open_unix_socket(memory, second as u32, third);
            }
            if first == netlink_syscalls::AF_NETLINK && third == 0 {
                return self.open_route_socket(memory, second as u32);
            }
            let family = match first {
                2 => Family::V4,
                10 => Family::V6,
                _ => {
                    self.events()
                        .unsupported_family(first as i32, second as i32, third as i32);
                    return Ok(errno(97)); // EAFNOSUPPORT
                }
            };
            let kind = second as u32;
            let Some(network) = self.network.clone() else {
                return Ok(errno(38)); // ENOSYS
            };
            let Some(fd) = self.free_fd(memory)? else {
                return Ok(errno(24)); // EMFILE
            };
            let nonblocking = kind & O_NONBLOCK != 0;
            let socket = match (kind & !SOCK_FLAGS, third) {
                (SOCK_STREAM, 0 | IPPROTO_TCP) => Socket::Tcp(TcpSocket::with_inet(
                    network,
                    nonblocking,
                    Inet::new(family),
                    self.task.credentials.effective().0,
                )),
                (SOCK_DGRAM, 0 | IPPROTO_UDP) => {
                    Socket::Udp(UdpSocket::new(network, nonblocking, family))
                }
                _ => return Ok(errno(93)), // EPROTONOSUPPORT
            };
            return self.install_socket(memory, fd, socket, kind);
        }

        let receiving = matches!(call, SYS_RECVFROM | SYS_RECVMSG);
        if receiving && let Some(pending) = self.receives.remove(&self.threads.tid()) {
            let result = self.resume_receive(memory, pending)?;
            if !self.waiting {
                self.unix_sockets.roots_changed();
            }
            return Ok(result);
        }
        let Some(file) = self.descriptor_file(first as u32) else {
            return Ok(errno(9)); // EBADF
        };
        let Some(socket) = self.sockets.get(&file).cloned() else {
            return Ok(errno(88)); // ENOTSOCK
        };
        if receiving && matches!(&*socket, Socket::Tcp(_) | Socket::Unix(_)) {
            return self.receive_call(memory, socket, call, regs, second, third);
        }
        if matches!(call, SYS_SETSOCKOPT | SYS_GETSOCKOPT)
            && socket_options::handles(&socket, second, third)
        {
            return self.socket_option(memory, &socket, call, regs, second, third);
        }
        let result = match &*socket {
            Socket::Route(route) => self.route_call(memory, call, regs, route, second, third),
            Socket::Tcp(tcp) => self.tcp_call(memory, call, regs, tcp, second, third),
            Socket::Udp(udp) => self.udp_call(memory, call, regs, udp, second, third),
            Socket::Unix(unix) => self.unix_socket_call(memory, unix, &socket, call, regs),
        }?;
        if result == errno(92)
            && matches!(call, SYS_GETSOCKOPT | SYS_SETSOCKOPT)
            && self.task.rootfs.event_log.is_some()
        {
            let protocol = match &*socket {
                Socket::Tcp(_) => "tcp",
                Socket::Route(_) => "netlink",
                Socket::Udp(_) => "udp",
                Socket::Unix(_) => "unix",
            };
            self.events().unsupported_socket_option(
                if call == SYS_GETSOCKOPT {
                    "getsockopt"
                } else {
                    "setsockopt"
                },
                protocol,
                second as i32,
                third as i32,
            );
        }
        Ok(result)
    }

    fn tcp_call(
        &mut self,
        memory: &mut [u8],
        call: u64,
        regs: u64,
        socket: &TcpSocket,
        second: u64,
        third: u64,
    ) -> KernelResult<u64> {
        let result = match call {
            SYS_BIND | SYS_CONNECT => {
                let address = match self.read_socket_address(&socket.inet, second, third as u32) {
                    Ok(address) => address,
                    Err(AddressError::Guest(error)) => return Ok(errno(error)),
                    Err(AddressError::Internal(error)) => return Err(error),
                };
                if call == SYS_BIND {
                    socket.bind(address)
                } else {
                    socket.connect(address, self.events())
                }
            }
            SYS_LISTEN => socket.listen(second as i32),
            SYS_SHUTDOWN => socket.shutdown(second as u32),
            SYS_SETSOCKOPT | SYS_GETSOCKOPT => {
                const TCP_NODELAY: u64 = 1;
                const TCP_KEEPIDLE: u64 = 4;
                const TCP_KEEPINTVL: u64 = 5;
                const TCP_KEEPCNT: u64 = 6;
                const SOL_SOCKET: u64 = 1;
                const SO_REUSEADDR: u64 = 2;
                const SO_REUSEPORT: u64 = 15;
                const SO_TYPE: u64 = 3;
                const SO_ERROR: u64 = 4;
                const SO_KEEPALIVE: u64 = 9;
                let value = read_u64(memory, regs + 24)?;
                let len = read_u64(memory, regs + 32)?;
                let mut keepalive = socket.keepalive();
                if call == SYS_GETSOCKOPT {
                    let option = match (second, third) {
                        (SOL_SOCKET, SO_ERROR) => socket.socket_error(),
                        (SOL_SOCKET, SO_TYPE) => SOCK_STREAM,
                        (SOL_SOCKET, 38) => IPPROTO_TCP as u32, // SO_PROTOCOL
                        (SOL_SOCKET, 39) => socket.inet.family as u32, // SO_DOMAIN
                        (SOL_SOCKET, SO_REUSEADDR) => u32::from(socket.reuse_address()),
                        (SOL_SOCKET, SO_REUSEPORT) => u32::from(socket.reuse_port()),
                        (SOL_SOCKET, SO_KEEPALIVE) => u32::from(keepalive.enabled),
                        (IPPROTO_TCP, TCP_NODELAY) => u32::from(socket.no_delay()),
                        (IPPROTO_TCP, TCP_KEEPIDLE) => u32::from(keepalive.idle),
                        (IPPROTO_TCP, TCP_KEEPINTVL) => u32::from(keepalive.interval),
                        (IPPROTO_TCP, TCP_KEEPCNT) => u32::from(keepalive.probes),
                        _ => return Ok(errno(92)), // ENOPROTOOPT
                    };
                    return self.store_socket_option(value, len, &option.to_le_bytes());
                }
                if len < 4 {
                    return Ok(errno(22));
                }
                let Some(bytes) = self.cpu.user_read(&self.task.user, value, 4)? else {
                    return Ok(errno(EFAULT));
                };
                let option = super::read_u32(&bytes, 0)? as u32;
                match (second, third) {
                    (SOL_SOCKET, SO_REUSEADDR) => socket.set_reuse_address(option != 0),
                    (SOL_SOCKET, SO_REUSEPORT) => {
                        if let Err(error) = socket.set_reuse_port(option != 0) {
                            return Ok(errno(error));
                        }
                    }
                    (IPPROTO_TCP, TCP_NODELAY) => socket.set_no_delay(option != 0),
                    (SOL_SOCKET, SO_KEEPALIVE) => {
                        keepalive.enabled = option != 0;
                        socket.set_keepalive(keepalive);
                    }
                    (IPPROTO_TCP, TCP_KEEPIDLE | TCP_KEEPINTVL | TCP_KEEPCNT) => {
                        match (third, option) {
                            (TCP_KEEPIDLE, 1..=32767) => keepalive.idle = option as u16,
                            (TCP_KEEPINTVL, 1..=32767) => keepalive.interval = option as u16,
                            (TCP_KEEPCNT, 1..=127) => keepalive.probes = option as u8,
                            _ => return Ok(errno(22)), // EINVAL
                        }
                        socket.set_keepalive(keepalive);
                    }
                    _ => return Ok(errno(92)),
                }
                return Ok(0);
            }
            SYS_GETSOCKNAME | SYS_GETPEERNAME => {
                let address = if call == SYS_GETSOCKNAME {
                    socket.local_addr()
                } else {
                    match socket.peer_addr() {
                        Ok(address) => address,
                        Err(error) => return Ok(errno(error)),
                    }
                };
                return address_result(self.write_socket_address(second, third, address));
            }
            SYS_ACCEPT | SYS_ACCEPT4 => {
                let flags = if call == SYS_ACCEPT4 {
                    read_u64(memory, regs + 24)? as u32
                } else {
                    0
                };
                if flags & !SOCK_FLAGS != 0 {
                    return Ok(errno(22)); // EINVAL
                }
                let Some(fd) = self.free_fd(memory)? else {
                    return Ok(errno(24));
                };
                let accepted = match socket.accept(flags & O_NONBLOCK != 0) {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        let result = self.socket_result(socket.nonblocking.get(), Err(error), 0);
                        self.poll_wait.allow_idle = self.waiting;
                        return Ok(result);
                    }
                };
                if second != 0 {
                    let peer = match accepted.peer_addr() {
                        Ok(peer) => peer,
                        Err(error) => return Ok(errno(error)),
                    };
                    match self.write_socket_address(second, third, peer) {
                        Ok(()) => {}
                        Err(AddressError::Guest(error)) => return Ok(errno(error)),
                        Err(AddressError::Internal(error)) => return Err(error),
                    }
                }
                return self.install_socket(memory, fd, Socket::Tcp(accepted), flags);
            }
            SYS_SENDTO => {
                let flags = read_u64(memory, regs + 24)?;
                return self.tcp_send(socket, second, third, flags);
            }
            SYS_SENDMSG => return self.tcp_sendmsg(socket, second, third),
            _ => return Ok(errno(38)), // ENOSYS
        };
        Ok(self.socket_result(socket.nonblocking.get(), result.map(|()| 0), 0))
    }

    pub(super) fn install_socket(
        &mut self,
        memory: &mut [u8],
        fd: u32,
        socket: Socket<'image>,
        flags: u32,
    ) -> KernelResult<u64> {
        const S_IFSOCK: u16 = 0o140000;
        let inode = self.task.rootfs.new_stream_inode();
        let owner = self.task.credentials.effective();
        let (file, handle) = match self.task.open(memory, FileData::Bytes(b"")) {
            Ok(pair) => pair,
            Err(FileSlotError::Full) => return Ok(-23i64 as u64),
            Err(FileSlotError::Occupied(error)) => return Err(KernelError::Diagnostic(error)),
            Err(FileSlotError::Memory(error)) => return Err(KernelError::Memory(error)),
        };
        let mode = S_IFSOCK | 0o777;
        write_u16(memory, handle.inode, mode)?;
        handle.metadata = Some(FileMetadata {
            inode,
            mode,
            owner,
            links: 1,
            size: 0,
            device: 0,
            filesystem: crate::kernel::initramfs::Filesystem::Socket,
            ..FileMetadata::default()
        });
        let fmode = FMODE_STREAM | FMODE_READ | FMODE_WRITE | FMODE_CAN_READ | FMODE_CAN_WRITE;
        write_u32(memory, file + io::FILE_FIELD_1 as u64, fmode)?;
        write_u64(
            memory,
            file + io::FILE_FIELD_2 as u64,
            self.stream_operations,
        )?;
        write_u32(
            memory,
            file + io::FILE_FIELD_6 as u64,
            2 | (flags & O_NONBLOCK),
        )?;
        self.files.insert(
            fd,
            Descriptor {
                file: Some(file),
                close_on_exec: flags & O_CLOEXEC as u32 != 0,
            },
        );
        let socket = Rc::new(socket);
        if matches!(&*socket, Socket::Unix(_)) {
            self.unix_sockets.track(inode, &socket);
        }
        self.sockets.insert(file, socket);
        Ok(u64::from(fd))
    }

    // Linux move_addr_to_kernel copies the entire declared range before
    // any protocol-specific fields are inspected.
    pub(super) fn load_sockaddr(
        &mut self,
        address: u64,
        length: u32,
    ) -> Result<Vec<u8>, AddressError> {
        if length > SOCKADDR_STORAGE {
            return Err(AddressError::Guest(22)); // EINVAL, including negative lengths
        }
        match self
            .cpu
            .user_read(&self.task.user, address, length as usize)
        {
            Ok(Some(bytes)) => Ok(bytes),
            Ok(None) => Err(AddressError::Guest(EFAULT)),
            Err(error) => Err(AddressError::Internal(error)),
        }
    }

    fn read_socket_address(
        &mut self,
        inet: &Inet,
        address: u64,
        length: u32,
    ) -> Result<SocketAddr, AddressError> {
        let bytes = self.load_sockaddr(address, length)?;
        // Linux accepts the legacy sockaddr_in6 without sin6_scope_id.
        // Neither loopback nor a wildcard address needs a scope.
        let size = match inet.family {
            Family::V4 => SOCKADDR_IN_SIZE,
            Family::V6 => SOCKADDR_IN6_SIZE - 4,
        };
        if bytes.len() < size {
            return Err(AddressError::Guest(22)); // EINVAL
        }
        if u16::from_le_bytes([bytes[0], bytes[1]]) != inet.family as u16 {
            return Err(AddressError::Guest(97)); // EAFNOSUPPORT
        }
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        let addr = match inet.family {
            Family::V4 => (Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]), port).into(),
            Family::V6 => {
                let mut address = [0; 16];
                address.copy_from_slice(&bytes[8..24]);
                let ip = Ipv6Addr::from(address);
                if let Some(v4) = ip.to_ipv4_mapped() {
                    (v4, port).into()
                } else {
                    (ip, port).into()
                }
            }
        };
        Ok(addr)
    }

    fn write_socket_address(
        &mut self,
        address: u64,
        length: u64,
        endpoint: SocketAddr,
    ) -> Result<(), AddressError> {
        let mut bytes = [0; SOCKADDR_IN6_SIZE];
        bytes[2..4].copy_from_slice(&endpoint.port().to_be_bytes());
        let written = match endpoint {
            SocketAddr::V4(v4) => {
                bytes[..2].copy_from_slice(&(Family::V4 as u16).to_le_bytes());
                bytes[4..8].copy_from_slice(&v4.ip().octets());
                SOCKADDR_IN_SIZE
            }
            SocketAddr::V6(v6) => {
                bytes[..2].copy_from_slice(&(Family::V6 as u16).to_le_bytes());
                bytes[8..24].copy_from_slice(&v6.ip().octets());
                SOCKADDR_IN6_SIZE
            }
        };
        self.store_sockaddr(address, length, &bytes[..written])
    }

    // move_addr_to_user reports the full length even when the address is truncated.
    pub(super) fn store_sockaddr(
        &mut self,
        address: u64,
        length: u64,
        value: &[u8],
    ) -> Result<(), AddressError> {
        let size = match self.cpu.user_read(&self.task.user, length, 4) {
            Ok(Some(bytes)) => i32::from_le_bytes(bytes.as_chunks::<4>().0[0]),
            Ok(None) => return Err(AddressError::Guest(EFAULT)),
            Err(error) => return Err(AddressError::Internal(error)),
        };
        if size < 0 {
            return Err(AddressError::Guest(22));
        }
        let bytes = &value[..value.len().min(size as usize)];
        let full_size = (value.len() as u32).to_le_bytes();
        for (pointer, data) in [(length, full_size.as_slice()), (address, bytes)] {
            match self.store_user(pointer, data) {
                Ok(0) => {}
                Ok(_) => return Err(AddressError::Guest(EFAULT)),
                Err(error) => return Err(AddressError::Internal(error)),
            }
        }
        Ok(())
    }

    pub(super) fn store_socket_option(
        &mut self,
        address: u64,
        length: u64,
        value: &[u8],
    ) -> KernelResult<u64> {
        let Some(size) = self.cpu.user_read(&self.task.user, length, 4)? else {
            return Ok(errno(EFAULT));
        };
        let size = u32::from_le_bytes(size.as_chunks::<4>().0[0]);
        if (size as i32) < 0 {
            return Ok(errno(22));
        }
        let count = value.len().min(size as usize);
        if self.store_user(address, &value[..count])? != 0
            || self.store_user(length, &(count as u32).to_le_bytes())? != 0
        {
            return Ok(errno(EFAULT));
        }
        Ok(0)
    }

    pub(super) fn send_socket(
        &mut self,
        socket: &Socket<'image>,
        address: u64,
        count: u64,
        flags: u64,
    ) -> KernelResult<u64> {
        match socket {
            Socket::Route(socket) => self.route_send(socket, address, count, flags),
            Socket::Tcp(socket) => self.tcp_send(socket, address, count, flags),
            Socket::Udp(socket) => self.udp_send(socket, address, count, flags, None),
            Socket::Unix(socket) => self.unix_send(socket, address, count, flags),
        }
    }

    pub(super) fn write_socket_vectors(
        &mut self,
        socket: &Socket<'image>,
        vectors: &[Iovec],
        count: u64,
    ) -> KernelResult<u64> {
        let result = match socket {
            Socket::Unix(socket) => {
                let sender = self.message_credentials();
                socket.send(count, sender, Default::default(), |limit| {
                    self.load_vectors(vectors, 0, limit)
                })?
            }
            Socket::Udp(socket) => {
                if count > crate::network::MAX_DATAGRAM as u64 {
                    return Ok(errno(90)); // EMSGSIZE
                }
                let Some(bytes) = self.load_vectors(vectors, 0, count as usize)? else {
                    return Ok(errno(EFAULT));
                };
                socket.send(&bytes, None, false, self.events())
            }
            Socket::Route(socket) => {
                if count > super::super::netlink::MAX_REQUEST as u64 {
                    return Ok(errno(90));
                }
                let Some(bytes) = self.load_vectors(vectors, 0, count as usize)? else {
                    return Ok(errno(EFAULT));
                };
                socket.send(&bytes, self.task.pid as u32)
            }
            Socket::Tcp(socket) => {
                let Some(bytes) =
                    self.load_vectors(vectors, 0, count.min(BUFFER_SIZE as u64) as usize)?
                else {
                    return Ok(errno(EFAULT));
                };
                socket.send(&bytes)
            }
        };
        Ok(self.socket_result(socket.nonblocking().get(), result, 0))
    }

    pub(super) fn read_socket(
        &mut self,
        socket: &Socket<'image>,
        vectors: &[Iovec],
        count: u64,
    ) -> KernelResult<u64> {
        let store = |bytes: &[u8]| self.store_socket_chunk(vectors, 0, bytes);
        let result = match socket {
            Socket::Tcp(socket) => {
                socket.receive(count.min(BUFFER_SIZE as u64) as usize, false, store)?
            }
            Socket::Route(socket) => {
                return self.route_receive_vectors(socket, vectors, 0, None, None);
            }
            Socket::Udp(socket) => return self.udp_receive(socket, vectors, count, 0, None),
            Socket::Unix(socket) => {
                let received = socket.receive(count as usize, false, false, store)?;
                if matches!(received, Err(EFAULT))
                    || received
                        .as_ref()
                        .is_ok_and(|result| !result.files.is_empty())
                {
                    self.unix_sockets.roots_changed();
                }
                received.map(|result| result.copied)
            }
        };
        Ok(self.socket_result(socket.nonblocking().get(), result, 0))
    }

    fn tcp_send(
        &mut self,
        socket: &TcpSocket,
        address: u64,
        count: u64,
        flags: u64,
    ) -> KernelResult<u64> {
        if flags & !TCP_SEND_FLAGS != 0 {
            return Ok(errno(95)); // EOPNOTSUPP
        }
        let count = count.min(BUFFER_SIZE as u64) as usize;
        let Some(bytes) = self.cpu.user_read(&self.task.user, address, count)? else {
            return Ok(errno(EFAULT));
        };
        Ok(self.socket_result(socket.nonblocking.get(), socket.send(&bytes), flags))
    }

    fn tcp_sendmsg(&mut self, socket: &TcpSocket, address: u64, flags: u64) -> KernelResult<u64> {
        if flags & !TCP_SEND_FLAGS != 0 {
            return Ok(errno(95));
        }
        let message = match self.load_message(address) {
            Ok(message) => message,
            Err(MessageError::InvalidLength) => return Ok(errno(22)),
            Err(MessageError::TooManyVectors) => return Ok(errno(90)),
            Err(MessageError::Fault) => return Ok(errno(EFAULT)),
            Err(MessageError::Internal(error)) => return Err(error),
        };
        let count = message.len.min(BUFFER_SIZE as u64) as usize;
        if message.control_len != 0 {
            return Ok(errno(95));
        }
        let Some(data) = self.load_vectors(&message.vectors, 0, count)? else {
            return Ok(errno(EFAULT));
        };
        Ok(self.socket_result(socket.nonblocking.get(), socket.send(&data), flags))
    }

    pub(super) fn socket_result(
        &mut self,
        nonblocking: bool,
        result: Result<usize, i32>,
        flags: u64,
    ) -> u64 {
        match result {
            Ok(value) => value as u64,
            Err(error) => {
                if error == WOULD_BLOCK && !nonblocking && flags & MSG_DONTWAIT == 0 {
                    self.waiting = true;
                }
                errno(error)
            }
        }
    }
}
