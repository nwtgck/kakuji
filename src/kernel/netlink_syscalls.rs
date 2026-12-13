//! Linux arm64 socket ABI for guest-local route queries.
use super::super::super::netlink::MAX_REQUEST;
use super::super::Iovec;
use super::super::unix_socket_syscalls::MessageError;
use super::{
    AddressError, EFAULT, MSG_DONTWAIT, MSG_NOSIGNAL, MSG_PEEK, O_NONBLOCK, RouteSocket,
    SOCK_DGRAM, SOCK_FLAGS, SYS_BIND, SYS_CONNECT, SYS_GETPEERNAME, SYS_GETSOCKNAME,
    SYS_GETSOCKOPT, SYS_RECVFROM, SYS_RECVMSG, SYS_SENDMSG, SYS_SENDTO, SYS_SETSOCKOPT, Socket,
    SyscallContext, address_result, errno, read_u64,
};
use crate::kernel::KernelResult;

pub(super) const AF_NETLINK: u64 = 16;
const SOCK_RAW: u32 = 3;
const MSG_TRUNC: u64 = 0x20;

fn sockaddr(port: u32) -> [u8; 12] {
    let mut name = [0; 12];
    name[..2].copy_from_slice(&(AF_NETLINK as u16).to_le_bytes());
    name[4..8].copy_from_slice(&port.to_le_bytes());
    name
}

impl SyscallContext<'_, '_> {
    pub(super) fn open_route_socket(&mut self, memory: &mut [u8], flags: u32) -> KernelResult<u64> {
        let kind = flags & !SOCK_FLAGS;
        if !matches!(kind, SOCK_RAW | SOCK_DGRAM) {
            return Ok(errno(94));
        }
        let Some(network) = self.network.clone() else {
            return Ok(errno(97));
        };
        let Some(fd) = self.free_fd(memory)? else {
            return Ok(errno(24));
        };
        let route = RouteSocket::new(network, kind, flags & O_NONBLOCK != 0);
        self.install_socket(memory, fd, Socket::Route(route), flags)
    }

    fn route_address(&mut self, address: u64, len: u64, bind: bool) -> Result<u32, AddressError> {
        let bytes = self.load_sockaddr(address, len as u32)?;
        if bytes.len() < 12 || u16::from_le_bytes([bytes[0], bytes[1]]) != AF_NETLINK as u16 {
            return Err(AddressError::Guest(22));
        }
        let port = u32::from_le_bytes(bytes.as_chunks::<4>().0[1]);
        // Only unicast requests to the guest kernel are supported.
        if bytes[8..12] != [0; 4] || (!bind && port != 0) {
            return Err(AddressError::Guest(95));
        }
        Ok(port)
    }

    pub(super) fn route_call(
        &mut self,
        memory: &[u8],
        call: u64,
        regs: u64,
        socket: &RouteSocket,
        second: u64,
        third: u64,
    ) -> KernelResult<u64> {
        match call {
            SYS_BIND | SYS_CONNECT => {
                let requested = match self.route_address(second, third, call == SYS_BIND) {
                    Ok(port) => port,
                    Err(AddressError::Guest(error)) => return Ok(errno(error)),
                    Err(AddressError::Internal(error)) => return Err(error),
                };
                if call == SYS_CONNECT && socket.port.get() != 0 {
                    return Ok(0);
                }
                Ok(socket
                    .bind(requested, self.task.pid as u32)
                    .map_or_else(errno, |()| 0))
            }
            SYS_GETSOCKNAME | SYS_GETPEERNAME => {
                let port = if call == SYS_GETSOCKNAME {
                    socket.port.get()
                } else {
                    0
                };
                address_result(self.store_sockaddr(second, third, &sockaddr(port)))
            }
            SYS_GETSOCKOPT if second == 1 => {
                let value = match third {
                    3 => socket.kind,
                    4 | 38 => 0,
                    39 => AF_NETLINK as u32,
                    _ => return Ok(errno(92)),
                };
                self.store_socket_option(
                    read_u64(memory, regs + 24)?,
                    read_u64(memory, regs + 32)?,
                    &value.to_le_bytes(),
                )
            }
            SYS_SETSOCKOPT | SYS_GETSOCKOPT => Ok(errno(92)),
            SYS_SENDTO | SYS_RECVFROM => {
                let flags = read_u64(memory, regs + 24)?;
                let addr = read_u64(memory, regs + 32)?;
                let len = read_u64(memory, regs + 40)?;
                if call == SYS_SENDTO {
                    if addr != 0 {
                        match self.route_address(addr, len, false) {
                            Ok(_) => {}
                            Err(AddressError::Guest(error)) => return Ok(errno(error)),
                            Err(AddressError::Internal(error)) => return Err(error),
                        }
                    }
                    self.route_send(socket, second, third, flags)
                } else {
                    self.route_receive(
                        socket,
                        second,
                        third,
                        flags,
                        (addr != 0).then_some((addr, len)),
                    )
                }
            }
            SYS_SENDMSG | SYS_RECVMSG => {
                let message = match self.load_message(second) {
                    Ok(message) => message,
                    Err(MessageError::InvalidLength) => return Ok(errno(22)),
                    Err(MessageError::TooManyVectors) => return Ok(errno(90)),
                    Err(MessageError::Fault) => return Ok(errno(EFAULT)),
                    Err(MessageError::Internal(error)) => return Err(error),
                };
                if call == SYS_SENDMSG {
                    if message.name_len != 0 {
                        match self.route_address(message.name, message.name_len, false) {
                            Ok(_) => {}
                            Err(AddressError::Guest(error)) => return Ok(errno(error)),
                            Err(AddressError::Internal(error)) => return Err(error),
                        }
                    }
                    if message.control_len != 0 || third & !(MSG_DONTWAIT | MSG_NOSIGNAL) != 0 {
                        return Ok(errno(95));
                    }
                    if message.len > MAX_REQUEST as u64 {
                        return Ok(errno(90));
                    }
                    let Some(bytes) =
                        self.load_vectors(&message.vectors, 0, message.len as usize)?
                    else {
                        return Ok(errno(EFAULT));
                    };
                    let result = socket.send(&bytes, self.task.pid as u32);
                    Ok(self.socket_result(socket.nonblocking.get(), result, third))
                } else {
                    self.route_receive_vectors(
                        socket,
                        &message.vectors,
                        third,
                        (message.name != 0).then_some((message.name, second + 8)),
                        Some(second),
                    )
                }
            }
            _ => Ok(errno(95)),
        }
    }

    pub(super) fn route_send(
        &mut self,
        socket: &RouteSocket,
        address: u64,
        count: u64,
        flags: u64,
    ) -> KernelResult<u64> {
        if flags & !(MSG_DONTWAIT | MSG_NOSIGNAL) != 0 {
            return Ok(errno(95));
        }
        if count > MAX_REQUEST as u64 {
            return Ok(errno(90));
        }
        let Some(data) = self
            .cpu
            .user_read(&self.task.user, address, count as usize)?
        else {
            return Ok(errno(EFAULT));
        };
        let result = socket.send(&data, self.task.pid as u32);
        Ok(self.socket_result(socket.nonblocking.get(), result, flags))
    }

    pub(super) fn route_receive(
        &mut self,
        socket: &RouteSocket,
        address: u64,
        count: u64,
        flags: u64,
        peer: Option<(u64, u64)>,
    ) -> KernelResult<u64> {
        self.route_receive_vectors(
            socket,
            &[Iovec {
                address,
                len: count,
            }],
            flags,
            peer,
            None,
        )
    }

    pub(super) fn route_receive_vectors(
        &mut self,
        socket: &RouteSocket,
        vectors: &[Iovec],
        flags: u64,
        peer: Option<(u64, u64)>,
        header: Option<u64>,
    ) -> KernelResult<u64> {
        if flags & !(MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT) != 0 {
            return Ok(errno(95));
        }
        let result = socket.receive(flags & MSG_PEEK != 0, |bytes| {
            self.store_vectors(vectors, 0, bytes)
        })?;
        let (copied, size) = match result {
            Ok(counts) => counts,
            Err(error) => {
                return Ok(self.socket_result(socket.nonblocking.get(), Err(error), flags));
            }
        };
        if copied < size && vectors.iter().map(|v| v.len).sum::<u64>() > copied as u64 {
            return Ok(errno(EFAULT));
        }
        if let Some((addr, len)) = peer {
            match self.store_sockaddr(addr, len, &sockaddr(0)) {
                Ok(()) => {}
                Err(AddressError::Guest(error)) => return Ok(errno(error)),
                Err(AddressError::Internal(error)) => return Err(error),
            }
        }
        if let Some(msg) = header {
            let output = if copied < size { MSG_TRUNC as u32 } else { 0 };
            if self.store_user(msg + 40, &0u64.to_le_bytes())? != 0
                || self.store_user(msg + 48, &output.to_le_bytes())? != 0
            {
                return Ok(errno(EFAULT));
            }
        }
        Ok(if flags & MSG_TRUNC != 0 { size } else { copied } as u64)
    }
}
