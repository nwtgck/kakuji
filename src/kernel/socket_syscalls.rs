use super::super::inet::{Family, Inet};
use std::cell::Cell;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::Rc;

use crate::image::FileData;
use anyhow::Context as _;

use super::super::initramfs::FileMetadata;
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

pub(super) fn errno(error: i32) -> u64 {
    (-i64::from(error)) as u64
}

pub(in super::super) enum Socket<'image> {
    Tcp(TcpSocket),
    Udp(UdpSocket),
    Unix(UnixSocket<'image>),
}

impl Socket<'_> {
    fn inet(&self) -> Option<&Inet> {
        match self {
            Self::Tcp(tcp) => Some(&tcp.inet),
            Self::Udp(udp) => Some(&udp.inet),
            Self::Unix(_) => None,
        }
    }

    pub(super) fn nonblocking(&self) -> &Cell<bool> {
        match self {
            Self::Tcp(socket) => &socket.nonblocking,
            Self::Udp(socket) => &socket.nonblocking,
            Self::Unix(socket) => &socket.nonblocking,
        }
    }

    pub(super) fn poll_events(&self) -> u64 {
        match self {
            Self::Tcp(socket) => socket.poll_events(),
            Self::Udp(socket) => socket.poll_state().0,
            Self::Unix(socket) => socket.poll_events(),
        }
    }

    pub(super) fn poll_state(&self, edge: bool) -> (u64, [u64; 2]) {
        match self {
            Self::Tcp(socket) => socket.poll_state(edge),
            Self::Udp(socket) => socket.poll_state(),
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
    ) -> anyhow::Result<u64> {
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
            let family = match first {
                2 => Family::V4,
                10 => Family::V6,
                _ => return Ok(errno(97)), // EAFNOSUPPORT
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
        if receiving && !matches!(&*socket, Socket::Udp(_)) {
            return self.receive_call(memory, socket, call, regs, second, third);
        }
        if matches!(call, SYS_SETSOCKOPT | SYS_GETSOCKOPT)
            && socket_options::handles(&socket, second, third)
        {
            return self.socket_option(memory, &socket, call, regs, second, third);
        }
        let result = match &*socket {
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
    ) -> anyhow::Result<u64> {
        let result = match call {
            SYS_BIND | SYS_CONNECT => {
                let address = match self.read_socket_address(&socket.inet, second, third as u32)? {
                    Ok(address) => address,
                    Err(error) => return Ok(errno(error)),
                };
                if call == SYS_BIND {
                    socket.bind(address)
                } else {
                    socket.connect(address, self.events())
                }
            }
            SYS_LISTEN => socket.listen(second as i32),
            SYS_SHUTDOWN if second == 1 => socket.peer_addr().map(|_| socket.shutdown_write()),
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
                    return self.store_socket_value(value, len, &option.to_le_bytes(), false);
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
                self.write_socket_address(second, third, address)?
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
                        self.poll_wait.tcp_listener = self.waiting;
                        return Ok(result);
                    }
                };
                if second != 0 {
                    let peer = accepted.peer_addr().ok().context("Missing accepted peer")?;
                    if let Err(error) = self.write_socket_address(second, third, peer)? {
                        return Ok(errno(error));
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
    ) -> anyhow::Result<u64> {
        const S_IFSOCK: u16 = 0o140000;
        let file = self.task.open(memory, FileData::Bytes(b""))?;
        let handle = self
            .task
            .files
            .get_mut(&file)
            .context("Missing socket file")?;
        let mode = S_IFSOCK | 0o777;
        write_u16(memory, handle.inode, mode)?;
        handle.metadata = Some(FileMetadata {
            inode: (3u64 << 62) | self.task.pid << 32 | u64::from(fd),
            mode,
            owner: (0, 0),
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
            self.unix_sockets.track(&socket);
        }
        self.sockets.insert(file, socket);
        Ok(u64::from(fd))
    }

    fn read_socket_address(
        &mut self,
        inet: &Inet,
        address: u64,
        length: u32,
    ) -> anyhow::Result<Result<SocketAddr, i32>> {
        // Linux accepts the legacy sockaddr_in6 without sin6_scope_id.
        // Neither loopback nor a wildcard address needs a scope.
        let size = match inet.family {
            Family::V4 => SOCKADDR_IN_SIZE,
            Family::V6 => SOCKADDR_IN6_SIZE - 4,
        };
        if length < size as u32 {
            return Ok(Err(22)); // EINVAL
        }
        let Some(bytes) = self.cpu.user_read(&self.task.user, address, size)? else {
            return Ok(Err(EFAULT));
        };
        if u16::from_le_bytes([bytes[0], bytes[1]]) != inet.family as u16 {
            return Ok(Err(97)); // EAFNOSUPPORT
        }
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        let addr = match inet.family {
            Family::V4 => (Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]), port).into(),
            Family::V6 => {
                let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24])?);
                if let Some(v4) = ip.to_ipv4_mapped() {
                    (v4, port).into()
                } else {
                    (ip, port).into()
                }
            }
        };
        Ok(Ok(addr))
    }

    fn write_socket_address(
        &mut self,
        address: u64,
        length: u64,
        endpoint: SocketAddr,
    ) -> anyhow::Result<Result<(), i32>> {
        let Some(size) = self.cpu.user_read(&self.task.user, length, 4)? else {
            return Ok(Err(EFAULT));
        };
        let size = u32::from_le_bytes(size.try_into().expect("four-byte socklen_t"));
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
        if self.store_user(address, &bytes[..written.min(size as usize)])? != 0
            || self.store_user(length, &(written as u32).to_le_bytes())? != 0
        {
            return Ok(Err(EFAULT));
        }
        Ok(Ok(()))
    }

    pub(super) fn send_socket(
        &mut self,
        socket: &Socket<'image>,
        address: u64,
        count: u64,
        flags: u64,
    ) -> anyhow::Result<u64> {
        match socket {
            Socket::Tcp(socket) => self.tcp_send(socket, address, count, flags),
            Socket::Udp(socket) => self.udp_send(socket, address, count, flags, None),
            Socket::Unix(socket) => self.unix_send(socket, address, count, flags),
        }
    }

    pub(super) fn read_socket(
        &mut self,
        socket: &Socket<'image>,
        address: u64,
        count: u64,
    ) -> anyhow::Result<u64> {
        let store = |bytes: &[u8]| Ok(bytes.len() - self.store_user(address, bytes)?);
        let result = match socket {
            Socket::Tcp(socket) => {
                socket.receive(count.min(BUFFER_SIZE as u64) as usize, false, store)?
            }
            Socket::Udp(socket) => return self.udp_receive(socket, address, count, 0, None),
            Socket::Unix(socket) => {
                let received = socket.receive(count as usize, false, false, store)?;
                if received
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
    ) -> anyhow::Result<u64> {
        if flags & !TCP_SEND_FLAGS != 0 {
            return Ok(errno(95)); // EOPNOTSUPP
        }
        let count = count.min(BUFFER_SIZE as u64) as usize;
        let Some(bytes) = self.cpu.user_read(&self.task.user, address, count)? else {
            return Ok(errno(EFAULT));
        };
        Ok(self.socket_result(socket.nonblocking.get(), socket.send(&bytes), flags))
    }

    fn tcp_sendmsg(&mut self, socket: &TcpSocket, address: u64, flags: u64) -> anyhow::Result<u64> {
        if flags & !TCP_SEND_FLAGS != 0 {
            return Ok(errno(95));
        }
        let message = match self.load_message(address)? {
            Ok(message) => message,
            Err(error) => return Ok(errno(error)),
        };
        let count = message.len.min(BUFFER_SIZE as u64) as usize;
        if message.control_len != 0 {
            return Ok(errno(95));
        }
        let mut data = Vec::with_capacity(count);
        for vector in &message.vectors {
            if data.len() == count {
                break;
            }
            let length = vector.len.min((count - data.len()) as u64) as usize;
            let Some(bytes) = self
                .cpu
                .user_read(&self.task.user, vector.address, length)?
            else {
                return Ok(errno(EFAULT));
            };
            data.extend_from_slice(&bytes);
        }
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
