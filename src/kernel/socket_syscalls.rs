use std::cell::Cell;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::rc::Rc;

use crate::image::FileData;
use anyhow::Context as _;

use super::super::initramfs::FileMetadata;
use super::super::tcp_loopback::{BUFFER_SIZE, WOULD_BLOCK};
use super::super::unix_socket::UnixSocket;
use super::generated::numbers::{
    SYS_ACCEPT, SYS_ACCEPT4, SYS_BIND, SYS_CONNECT, SYS_GETPEERNAME, SYS_GETSOCKNAME, SYS_LISTEN,
    SYS_RECVFROM, SYS_SENDTO, SYS_SOCKET, SYS_SOCKETPAIR,
};
use super::{
    Descriptor, FILE_TABLE_SIZE, FMODE_CAN_READ, FMODE_CAN_WRITE, FMODE_READ, FMODE_STREAM,
    FMODE_WRITE, O_CLOEXEC, O_NONBLOCK, SyscallContext, TcpSocket, entry, io, read_u64, write_u16,
    write_u32, write_u64,
};

const AF_INET: u16 = 2;
pub(super) const SOCK_STREAM: u32 = 1;
const IPPROTO_TCP: u64 = 6;
pub(super) const SOCK_FLAGS: u32 = O_CLOEXEC as u32 | O_NONBLOCK;
const SOCKADDR_IN_SIZE: usize = 16;
pub(super) const MSG_PEEK: u64 = 0x02;
pub(super) const MSG_DONTWAIT: u64 = 0x40;
pub(super) const MSG_NOSIGNAL: u64 = 0x4000;
pub(super) const EFAULT: i32 = 14;

pub(super) fn errno(error: i32) -> u64 {
    (-i64::from(error)) as u64
}

pub(in super::super) enum Socket<'image> {
    Tcp(TcpSocket),
    Unix(UnixSocket<'image>),
}

impl Socket<'_> {
    pub(super) fn nonblocking(&self) -> &Cell<bool> {
        match self {
            Self::Tcp(socket) => &socket.nonblocking,
            Self::Unix(socket) => &socket.nonblocking,
        }
    }

    pub(super) fn poll_events(&self) -> u64 {
        match self {
            Self::Tcp(socket) => socket.poll_events(),
            Self::Unix(socket) => socket.poll_events(),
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
            if first != u64::from(AF_INET) {
                return Ok(errno(97)); // EAFNOSUPPORT
            }
            let kind = second as u32;
            if kind & !SOCK_FLAGS != SOCK_STREAM || !matches!(third, 0 | IPPROTO_TCP) {
                return Ok(errno(93)); // EPROTONOSUPPORT
            }
            let Some(network) = self.network.clone() else {
                return Ok(errno(38)); // ENOSYS
            };
            let Some(fd) = self.free_socket_fd() else {
                return Ok(errno(24)); // EMFILE
            };
            let socket = TcpSocket::new(network, kind & O_NONBLOCK != 0);
            return self.install_socket(memory, fd, Socket::Tcp(socket), kind);
        }

        let Some(file) = self.descriptor_file(first as u32) else {
            return Ok(errno(9)); // EBADF
        };
        let Some(socket) = self.sockets.get(&file).cloned() else {
            return Ok(errno(88)); // ENOTSOCK
        };
        let socket = match &*socket {
            Socket::Tcp(socket) => socket,
            Socket::Unix(socket) => return self.unix_socket_call(memory, socket, call, regs),
        };
        let result = match call {
            SYS_BIND | SYS_CONNECT => {
                let address = match self.read_socket_address(second, third as u32)? {
                    Ok(address) => address,
                    Err(error) => return Ok(errno(error)),
                };
                if call == SYS_BIND {
                    socket.bind(address)
                } else {
                    socket.connect(address)
                }
            }
            SYS_LISTEN => socket.listen(),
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
                let Some(fd) = self.free_socket_fd() else {
                    return Ok(errno(24));
                };
                let accepted = match socket.accept(flags & O_NONBLOCK != 0) {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        return Ok(self.socket_result(socket.nonblocking.get(), Err(error), 0));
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
            SYS_RECVFROM => {
                let flags = read_u64(memory, regs + 24)?;
                let address = read_u64(memory, regs + 32)?;
                let result = self.tcp_receive(socket, second, third, flags)?;
                if address != 0 && (result as i64) >= 0 {
                    let peer = socket.peer_addr().ok().context("Missing socket peer")?;
                    let length = read_u64(memory, regs + 40)?;
                    if let Err(error) = self.write_socket_address(address, length, peer)? {
                        return Ok(errno(error));
                    }
                }
                return Ok(result);
            }
            _ => return Ok(errno(38)), // ENOSYS
        };
        Ok(self.socket_result(socket.nonblocking.get(), result.map(|()| 0), 0))
    }

    fn free_socket_fd(&self) -> Option<u32> {
        (0..FILE_TABLE_SIZE).find(|fd| !self.files.contains_key(fd))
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
        address: u64,
        length: u32,
    ) -> anyhow::Result<Result<SocketAddrV4, i32>> {
        if length < SOCKADDR_IN_SIZE as u32 {
            return Ok(Err(22)); // EINVAL
        }
        let Some(bytes) = self
            .cpu
            .user_read(&self.task.user, address, SOCKADDR_IN_SIZE)?
        else {
            return Ok(Err(EFAULT));
        };
        if u16::from_le_bytes([bytes[0], bytes[1]]) != AF_INET {
            return Ok(Err(97)); // EAFNOSUPPORT
        }
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
        Ok(Ok(SocketAddrV4::new(ip, port)))
    }

    fn write_socket_address(
        &mut self,
        address: u64,
        length: u64,
        endpoint: SocketAddrV4,
    ) -> anyhow::Result<Result<(), i32>> {
        let Some(size) = self.cpu.user_read(&self.task.user, length, 4)? else {
            return Ok(Err(EFAULT));
        };
        let size = u32::from_le_bytes(size.try_into().expect("four-byte socklen_t"));
        let mut bytes = [0; SOCKADDR_IN_SIZE];
        bytes[..2].copy_from_slice(&AF_INET.to_le_bytes());
        bytes[2..4].copy_from_slice(&endpoint.port().to_be_bytes());
        bytes[4..8].copy_from_slice(&endpoint.ip().octets());
        if self.store_user(address, &bytes[..bytes.len().min(size as usize)])? != 0
            || self.store_user(length, &(SOCKADDR_IN_SIZE as u32).to_le_bytes())? != 0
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
            Socket::Unix(socket) => self.unix_send(socket, address, count, flags),
        }
    }

    pub(super) fn receive_socket(
        &mut self,
        socket: &Socket<'image>,
        address: u64,
        count: u64,
        flags: u64,
    ) -> anyhow::Result<u64> {
        match socket {
            Socket::Tcp(socket) => self.tcp_receive(socket, address, count, flags),
            Socket::Unix(socket) => self.unix_receive(socket, address, count, flags),
        }
    }

    fn tcp_send(
        &mut self,
        socket: &TcpSocket,
        address: u64,
        count: u64,
        flags: u64,
    ) -> anyhow::Result<u64> {
        if flags & !(MSG_DONTWAIT | MSG_NOSIGNAL) != 0 {
            return Ok(errno(95)); // EOPNOTSUPP
        }
        let count = count.min(BUFFER_SIZE as u64) as usize;
        let Some(bytes) = self.cpu.user_read(&self.task.user, address, count)? else {
            return Ok(errno(EFAULT));
        };
        Ok(self.socket_result(socket.nonblocking.get(), socket.send(&bytes), flags))
    }

    fn tcp_receive(
        &mut self,
        socket: &TcpSocket,
        address: u64,
        count: u64,
        flags: u64,
    ) -> anyhow::Result<u64> {
        if flags & !(MSG_DONTWAIT | MSG_PEEK) != 0 {
            return Ok(errno(95));
        }
        let count = count.min(BUFFER_SIZE as u64) as usize;
        let result = socket.receive(count, flags & MSG_PEEK != 0, |bytes| {
            Ok(bytes.len() - self.store_user(address, bytes)?)
        })?;
        Ok(self.socket_result(socket.nonblocking.get(), result, flags))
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
