use super::super::unix_socket_syscalls::MessageError;
use crate::kernel::KernelResult;
use std::net::SocketAddr;

use crate::network::MAX_DATAGRAM;

use super::super::super::udp::UdpSocket;
use super::super::generated::numbers::{
    SYS_BIND, SYS_CONNECT, SYS_GETPEERNAME, SYS_GETSOCKNAME, SYS_GETSOCKOPT, SYS_RECVFROM,
    SYS_RECVMSG, SYS_SENDMMSG, SYS_SENDMSG, SYS_SENDTO, SYS_SETSOCKOPT,
};
use super::super::{Iovec, SyscallContext, read_u64};
use super::{
    AddressError, EFAULT, IPPROTO_UDP, MSG_DONTWAIT, MSG_MORE, MSG_NOSIGNAL, MSG_PEEK, SOCK_DGRAM,
    address_result, errno,
};

const SOL_IP: u64 = 0;
const IP_RECVERR: u64 = 11;
const MSG_TRUNC: u64 = 0x20;

impl SyscallContext<'_, '_> {
    pub(super) fn udp_call(
        &mut self,
        memory: &[u8],
        call: u64,
        regs: u64,
        socket: &UdpSocket,
        second: u64,
        third: u64,
    ) -> KernelResult<u64> {
        match call {
            SYS_BIND | SYS_CONNECT => {
                let address = match self.read_socket_address(&socket.inet, second, third as u32) {
                    Ok(address) => address,
                    Err(AddressError::Guest(error)) => return Ok(errno(error)),
                    Err(AddressError::Internal(error)) => return Err(error),
                };
                let result = if call == SYS_BIND {
                    socket.bind(address)
                } else {
                    socket.connect(address, self.events())
                };
                Ok(result.map_or_else(errno, |()| 0))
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
                address_result(self.write_socket_address(second, third, address))
            }
            SYS_GETSOCKOPT if second == 1 && matches!(third, 3 | 4 | 38 | 39) => {
                let value = match third {
                    3 => SOCK_DGRAM,
                    4 => socket.take_error().unwrap_or_default() as u32, // SO_ERROR
                    38 => IPPROTO_UDP as u32,
                    _ => socket.inet.family as u32,
                };
                let address = read_u64(memory, regs + 24)?;
                let length = read_u64(memory, regs + 32)?;
                self.store_socket_option(address, length, &value.to_le_bytes())
            }
            SYS_GETSOCKOPT if (second, third) == (SOL_IP, IP_RECVERR) => {
                let value = u32::from(socket.receive_errors.get());
                let address = read_u64(memory, regs + 24)?;
                let length = read_u64(memory, regs + 32)?;
                self.store_socket_option(address, length, &value.to_le_bytes())
            }
            SYS_SETSOCKOPT if (second, third) == (SOL_IP, IP_RECVERR) => {
                // glibc requests ICMP errors before using a DNS socket. The resolver
                // is in the guest network and responds without sending ICMP packets.
                let address = read_u64(memory, regs + 24)?;
                let length = read_u64(memory, regs + 32)?;
                if length == 0 {
                    return Ok(errno(22)); // EINVAL
                }
                let Some(bytes) =
                    self.cpu
                        .user_read(&self.task.user, address, length.min(4) as usize)?
                else {
                    return Ok(errno(EFAULT));
                };
                socket
                    .receive_errors
                    .set(bytes.iter().any(|&byte| byte != 0));
                Ok(0)
            }
            SYS_GETSOCKOPT | SYS_SETSOCKOPT => Ok(errno(92)), // ENOPROTOOPT
            SYS_SENDTO => {
                let flags = read_u64(memory, regs + 24)?;
                let address = read_u64(memory, regs + 32)?;
                let peer = if address == 0 {
                    None
                } else {
                    let length = read_u64(memory, regs + 40)?;
                    match self.read_socket_address(&socket.inet, address, length as u32) {
                        Ok(peer) => Some(peer),
                        Err(AddressError::Guest(error)) => return Ok(errno(error)),
                        Err(AddressError::Internal(error)) => return Err(error),
                    }
                };
                self.udp_send(socket, second, third, flags, peer)
            }
            SYS_RECVFROM => {
                let flags = read_u64(memory, regs + 24)?;
                let address = read_u64(memory, regs + 32)?;
                let length = read_u64(memory, regs + 40)?;
                self.udp_receive(
                    socket,
                    &[Iovec {
                        address: second,
                        len: third,
                    }],
                    third,
                    flags,
                    (address != 0).then_some((address, length)),
                )
            }
            SYS_SENDMSG | SYS_RECVMSG => {
                self.udp_message(socket, second, third, call == SYS_SENDMSG)
            }
            SYS_SENDMMSG => {
                const MMSG_SIZE: u64 = 64;
                let flags = read_u64(memory, regs + 24)?;
                let mut sent = 0;
                for index in 0..third.min(1024) {
                    let Some(address) = second
                        .checked_add(index * MMSG_SIZE)
                        .filter(|&value| value <= u64::MAX - MMSG_SIZE)
                    else {
                        return Ok(if sent == 0 { errno(EFAULT) } else { sent });
                    };
                    let result = self.udp_message(socket, address, flags, true)?;
                    if (result as i64) < 0 {
                        return Ok(if sent == 0 { result } else { sent });
                    }
                    if self.store_user(address + 56, &(result as u32).to_le_bytes())? != 0 {
                        return Ok(if sent == 0 { errno(EFAULT) } else { sent });
                    }
                    sent += 1;
                }
                Ok(sent)
            }
            _ => Ok(errno(95)), // EOPNOTSUPP
        }
    }

    pub(super) fn udp_send(
        &mut self,
        socket: &UdpSocket,
        address: u64,
        count: u64,
        flags: u64,
        peer: Option<SocketAddr>,
    ) -> KernelResult<u64> {
        if flags & !(MSG_DONTWAIT | MSG_NOSIGNAL | MSG_MORE) != 0 {
            return Ok(errno(95));
        }
        if count > MAX_DATAGRAM as u64 {
            return Ok(errno(90)); // EMSGSIZE
        }
        let Some(bytes) = self
            .cpu
            .user_read(&self.task.user, address, count as usize)?
        else {
            return Ok(errno(EFAULT));
        };
        Ok(self.socket_result(
            socket.nonblocking.get(),
            socket.send(&bytes, peer, flags & MSG_MORE != 0, self.events()),
            flags,
        ))
    }

    pub(super) fn udp_receive(
        &mut self,
        socket: &UdpSocket,
        vectors: &[Iovec],
        count: u64,
        flags: u64,
        source: Option<(u64, u64)>,
    ) -> KernelResult<u64> {
        if flags & !(MSG_DONTWAIT | MSG_PEEK | MSG_TRUNC) != 0 {
            return Ok(errno(95));
        }
        let result = socket.receive(
            count.min(MAX_DATAGRAM as u64) as usize,
            flags & MSG_PEEK != 0,
            |data| self.store_vectors(vectors, 0, data),
        )?;
        if let (Ok((_, _, peer, _)), Some((address, length))) = (result, source) {
            match self.write_socket_address(address, length, peer) {
                Ok(()) => {}
                Err(AddressError::Guest(error)) => return Ok(errno(error)),
                Err(AddressError::Internal(error)) => return Err(error),
            }
        }
        Ok(self.socket_result(
            socket.nonblocking.get(),
            result.map(|(count, size, _, _)| if flags & MSG_TRUNC != 0 { size } else { count }),
            flags,
        ))
    }

    fn udp_message(
        &mut self,
        socket: &UdpSocket,
        address: u64,
        flags: u64,
        send: bool,
    ) -> KernelResult<u64> {
        let allowed = MSG_DONTWAIT
            | if send {
                MSG_NOSIGNAL | MSG_MORE
            } else {
                MSG_PEEK | MSG_TRUNC
            };
        if flags & !allowed != 0 {
            return Ok(errno(95));
        }
        let message = match self.load_message(address) {
            Ok(message) => message,
            Err(MessageError::InvalidLength) => return Ok(errno(22)),
            Err(MessageError::TooManyVectors) => return Ok(errno(90)),
            Err(MessageError::Fault) => return Ok(errno(EFAULT)),
            Err(MessageError::Internal(error)) => return Err(error),
        };
        let result = if send {
            if message.control_len != 0 {
                return Ok(errno(95));
            }
            if message.len > MAX_DATAGRAM as u64 {
                return Ok(errno(90));
            }
            let peer = if message.name_len == 0 {
                None
            } else {
                match self.read_socket_address(&socket.inet, message.name, message.name_len as u32)
                {
                    Ok(peer) => Some(peer),
                    Err(AddressError::Guest(error)) => return Ok(errno(error)),
                    Err(AddressError::Internal(error)) => return Err(error),
                }
            };
            let Some(data) = self.load_vectors(&message.vectors, 0, message.len as usize)? else {
                return Ok(errno(EFAULT));
            };
            socket.send(&data, peer, flags & MSG_MORE != 0, self.events())
        } else {
            let count = message.len.min(MAX_DATAGRAM as u64) as usize;
            let result = socket.receive(count, flags & MSG_PEEK != 0, |data| {
                self.store_vectors(&message.vectors, 0, data)
            })?;
            if let Ok((copied, size, peer, ttl)) = result {
                if message.name != 0 {
                    match self.write_socket_address(message.name, address + 8, peer) {
                        Ok(()) => {}
                        Err(AddressError::Guest(error)) => return Ok(errno(error)),
                        Err(AddressError::Internal(error)) => return Err(error),
                    }
                }
                let mut output_flags: u32 = if copied < size { MSG_TRUNC as u32 } else { 0 };
                let mut control_len = 0u64;
                if socket.receive_ttl.get() {
                    const MSG_CTRUNC: u32 = 8;
                    // Linux arm64 cmsghdr plus a four-byte TTL, padded to 8.
                    let room = if message.control == 0 {
                        0
                    } else {
                        message.control_len
                    };
                    if room < 20 {
                        output_flags |= MSG_CTRUNC;
                    }
                    if room >= 16 {
                        let mut control = [0; 24];
                        control[..8].copy_from_slice(&room.min(20).to_le_bytes());
                        control[12..16]
                            .copy_from_slice(&(super::socket_options::IP_TTL as u32).to_le_bytes());
                        control[16] = ttl;
                        control_len = room.min(24);
                        if self.store_user(message.control, &control[..control_len as usize])? != 0
                        {
                            return Ok(errno(EFAULT));
                        }
                    }
                }
                if self.store_user(address + 40, &control_len.to_le_bytes())? != 0
                    || self.store_user(address + 48, &output_flags.to_le_bytes())? != 0
                {
                    return Ok(errno(EFAULT));
                }
            }
            result.map(|(count, size, _, _)| if flags & MSG_TRUNC != 0 { size } else { count })
        };
        Ok(self.socket_result(socket.nonblocking.get(), result, flags))
    }
}
