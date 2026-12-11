use std::net::SocketAddrV4;

use super::super::super::dns::{self, DnsSocket};
use super::super::generated::numbers::{
    SYS_BIND, SYS_CONNECT, SYS_GETPEERNAME, SYS_GETSOCKNAME, SYS_GETSOCKOPT, SYS_RECVFROM,
    SYS_RECVMSG, SYS_SENDMMSG, SYS_SENDMSG, SYS_SENDTO, SYS_SETSOCKOPT,
};
use super::super::{SyscallContext, read_u64};
use super::{
    AF_INET, EFAULT, IPPROTO_UDP, MSG_DONTWAIT, MSG_NOSIGNAL, MSG_PEEK, SOCK_DGRAM, errno,
};

const SOL_IP: u64 = 0;
const IP_RECVERR: u64 = 11;

impl SyscallContext<'_, '_> {
    pub(super) fn dns_call(
        &mut self,
        memory: &[u8],
        call: u64,
        regs: u64,
        socket: &DnsSocket,
        second: u64,
        third: u64,
    ) -> anyhow::Result<u64> {
        match call {
            SYS_BIND | SYS_CONNECT => {
                let address = match self.read_socket_address(second, third as u32)? {
                    Ok(address) => address,
                    Err(error) => return Ok(errno(error)),
                };
                let result = if call == SYS_BIND {
                    socket.bind(address)
                } else {
                    socket.connect(address)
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
                Ok(self
                    .write_socket_address(second, third, address)?
                    .map_or_else(errno, |()| 0))
            }
            SYS_GETSOCKOPT if second == 1 && matches!(third, 3 | 4 | 38 | 39) => {
                let value = match third {
                    3 => SOCK_DGRAM,
                    4 => 0,
                    38 => IPPROTO_UDP as u32,
                    _ => u32::from(AF_INET),
                };
                let address = read_u64(memory, regs + 24)?;
                let length = read_u64(memory, regs + 32)?;
                self.store_socket_value(address, length, &value.to_le_bytes(), false)
            }
            SYS_GETSOCKOPT if (second, third) == (SOL_IP, IP_RECVERR) => {
                let value = u32::from(socket.receive_errors.get());
                let address = read_u64(memory, regs + 24)?;
                let length = read_u64(memory, regs + 32)?;
                self.store_socket_value(address, length, &value.to_le_bytes(), false)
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
                    match self.read_socket_address(address, length as u32)? {
                        Ok(peer) => Some(peer),
                        Err(error) => return Ok(errno(error)),
                    }
                };
                self.dns_send(socket, second, third, flags, peer)
            }
            SYS_RECVFROM => {
                let flags = read_u64(memory, regs + 24)?;
                let result = self.dns_receive(socket, second, third, flags)?;
                let address = read_u64(memory, regs + 32)?;
                if address != 0 && (result as i64) >= 0 {
                    let length = read_u64(memory, regs + 40)?;
                    if let Err(error) = self.write_socket_address(address, length, dns::ENDPOINT)? {
                        return Ok(errno(error));
                    }
                }
                Ok(result)
            }
            SYS_SENDMSG | SYS_RECVMSG => {
                self.dns_message(socket, second, third, call == SYS_SENDMSG)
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
                    let result = self.dns_message(socket, address, flags, true)?;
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

    pub(super) fn dns_send(
        &mut self,
        socket: &DnsSocket,
        address: u64,
        count: u64,
        flags: u64,
        peer: Option<SocketAddrV4>,
    ) -> anyhow::Result<u64> {
        if flags & !(MSG_DONTWAIT | MSG_NOSIGNAL) != 0 {
            return Ok(errno(95));
        }
        if count > dns::MAX_QUERY as u64 {
            return Ok(errno(90)); // EMSGSIZE
        }
        let Some(bytes) = self
            .cpu
            .user_read(&self.task.user, address, count as usize)?
        else {
            return Ok(errno(EFAULT));
        };
        Ok(self.socket_result(socket.nonblocking.get(), socket.send(&bytes, peer), flags))
    }

    pub(super) fn dns_receive(
        &mut self,
        socket: &DnsSocket,
        address: u64,
        count: u64,
        flags: u64,
    ) -> anyhow::Result<u64> {
        if flags & !(MSG_DONTWAIT | MSG_PEEK) != 0 {
            return Ok(errno(95));
        }
        let result = socket.receive(
            count.min(dns::MAX_QUERY as u64) as usize,
            flags & MSG_PEEK != 0,
            |data| Ok(data.len() - self.store_user(address, data)?),
        )?;
        Ok(self.socket_result(
            socket.nonblocking.get(),
            result.map(|(count, _)| count),
            flags,
        ))
    }

    fn dns_message(
        &mut self,
        socket: &DnsSocket,
        address: u64,
        flags: u64,
        send: bool,
    ) -> anyhow::Result<u64> {
        let allowed = MSG_DONTWAIT | if send { MSG_NOSIGNAL } else { MSG_PEEK };
        if flags & !allowed != 0 {
            return Ok(errno(95));
        }
        let message = match self.load_message(address)? {
            Ok(message) => message,
            Err(error) => return Ok(errno(error)),
        };
        let result = if send {
            if message.control_len != 0 {
                return Ok(errno(95));
            }
            if message.len > dns::MAX_QUERY as u64 {
                return Ok(errno(90));
            }
            let peer = if message.name == 0 {
                None
            } else {
                match self.read_socket_address(message.name, message.name_len as u32)? {
                    Ok(peer) => Some(peer),
                    Err(error) => return Ok(errno(error)),
                }
            };
            let mut data = Vec::with_capacity(message.len as usize);
            for vector in &message.vectors {
                let Some(bytes) =
                    self.cpu
                        .user_read(&self.task.user, vector.address, vector.len as usize)?
                else {
                    return Ok(errno(EFAULT));
                };
                data.extend_from_slice(&bytes);
            }
            socket.send(&data, peer)
        } else {
            let count = message.len.min(dns::MAX_QUERY as u64) as usize;
            let result = socket.receive(count, flags & MSG_PEEK != 0, |mut data| {
                let mut received = 0;
                for vector in &message.vectors {
                    if data.is_empty() {
                        break;
                    }
                    let length = vector.len.min(data.len() as u64) as usize;
                    let remaining = self.store_user(vector.address, &data[..length])?;
                    received += length - remaining;
                    if remaining != 0 {
                        break;
                    }
                    data = &data[length..];
                }
                Ok(received)
            })?;
            if let Ok((_, truncated)) = result {
                if message.name != 0
                    && let Err(error) =
                        self.write_socket_address(message.name, address + 8, dns::ENDPOINT)?
                {
                    return Ok(errno(error));
                }
                let output_flags: u32 = if truncated { 0x20 } else { 0 }; // MSG_TRUNC
                if self.store_user(address + 40, &[0; 8])? != 0
                    || self.store_user(address + 48, &output_flags.to_le_bytes())? != 0
                {
                    return Ok(errno(EFAULT));
                }
            }
            result.map(|(count, _)| count)
        };
        Ok(self.socket_result(socket.nonblocking.get(), result, flags))
    }
}
