//! Socket options for guest sockets. No option grants permission to
//! forward traffic or modifies host socket settings.
use super::{EFAULT, Family, SYS_GETSOCKOPT, Socket, SyscallContext, errno, read_u64};
use crate::kernel::KernelResult;

const SOL_SOCKET: u64 = 1;
const SO_BROADCAST: u64 = 6;
const SO_SNDBUF: u64 = 7;
const SO_RCVBUF: u64 = 8;
const SO_LINGER: u64 = 13;
const SOL_IP: u64 = 0;
pub(super) const IP_TTL: u64 = 2;
const IP_RECVTTL: u64 = 12;
const SOL_IPV6: u64 = 41;
const IPV6_V6ONLY: u64 = 26;
const EINVAL: i32 = 22;

// Linux doubles user requests to leave room for bookkeeping. Guest limits
// are independent of host sysctls and bound per-connection allocations.
fn buffer_size(value: u32, receive: bool) -> usize {
    const MAX_REQUEST: usize = 128 * 1024;
    let minimum = if receive { 2304 } else { 4608 };
    ((value as usize).min(MAX_REQUEST) * 2).max(minimum)
}

pub(super) fn handles(socket: &Socket<'_>, level: u64, key: u64) -> bool {
    if (level, key) == (SOL_IPV6, IPV6_V6ONLY) {
        return socket.inet().is_some_and(|inet| inet.family == Family::V6);
    }
    matches!(
        (socket, level, key),
        (_, SOL_SOCKET, SO_SNDBUF | SO_RCVBUF)
            | (Socket::Tcp(_) | Socket::Udp(_), SOL_IP, IP_TTL)
            | (Socket::Tcp(_), SOL_SOCKET, SO_LINGER)
            | (Socket::Udp(_), SOL_SOCKET, SO_BROADCAST)
            | (Socket::Udp(_), SOL_IP, IP_RECVTTL)
    )
}

impl SyscallContext<'_, '_> {
    pub(super) fn socket_option(
        &mut self,
        memory: &[u8],
        socket: &Socket<'_>,
        call: u64,
        regs: u64,
        level: u64,
        key: u64,
    ) -> KernelResult<u64> {
        let address = read_u64(memory, regs + 24)?;
        let len = read_u64(memory, regs + 32)?;
        if call == SYS_GETSOCKOPT {
            let value = match (socket, level, key) {
                (Socket::Tcp(tcp), SOL_SOCKET, SO_LINGER) => {
                    let (on, seconds) = tcp.linger.get();
                    let mut data = [0; 8];
                    data[..4].copy_from_slice(&u32::from(on).to_le_bytes());
                    data[4..].copy_from_slice(&seconds.to_le_bytes());
                    return self.store_socket_option(address, len, &data);
                }
                (Socket::Tcp(tcp), SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                    tcp.buffer(key == SO_RCVBUF) as u32
                }
                (Socket::Udp(udp), SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                    udp.buffer(key == SO_RCVBUF) as u32
                }
                (Socket::Unix(unix), SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                    unix.buffer(key == SO_RCVBUF) as u32
                }
                (Socket::Route(route), SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                    route.buffers[usize::from(key == SO_RCVBUF)].get() as u32
                }
                (_, SOL_IPV6, IPV6_V6ONLY) => {
                    u32::from(socket.inet().is_some_and(|inet| inet.only_v6()))
                }
                (Socket::Udp(udp), SOL_SOCKET, SO_BROADCAST) => u32::from(udp.broadcast.get()),
                (Socket::Udp(udp), SOL_IP, IP_RECVTTL) => u32::from(udp.receive_ttl.get()),
                (Socket::Udp(udp), SOL_IP, IP_TTL) => u32::from(udp.ttl.get()),
                (Socket::Tcp(tcp), SOL_IP, IP_TTL) => u32::from(tcp.ttl()),
                _ => return Ok(errno(92)),
            };
            return self.store_socket_option(address, len, &value.to_le_bytes());
        }
        let len = len as i32;
        let size = match (level, key) {
            (SOL_SOCKET, SO_LINGER) => 8,
            (SOL_IP, _) if len < 4 => 1,
            _ => 4,
        };
        if len < size {
            return Ok(errno(EINVAL));
        }
        let Some(bytes) = self
            .cpu
            .user_read(&self.task.user, address, size as usize)?
        else {
            return Ok(errno(EFAULT));
        };
        let mut option = [0; 8];
        option[..size as usize].copy_from_slice(&bytes);
        let (words, _) = option.as_chunks::<4>();
        let value = u32::from_le_bytes(words[0]);
        match (socket, level, key) {
            (Socket::Tcp(tcp), SOL_SOCKET, SO_LINGER) => {
                let seconds = if value != 0 {
                    u32::from_le_bytes(words[1])
                } else {
                    tcp.linger.get().1
                };
                tcp.linger.set((value != 0, seconds));
            }
            (Socket::Tcp(tcp), SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                let receive = key == SO_RCVBUF;
                if let Err(error) = tcp.set_buffer(receive, buffer_size(value, receive)) {
                    return Ok(errno(error));
                }
            }
            (Socket::Udp(udp), SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                let receive = key == SO_RCVBUF;
                udp.set_buffer(receive, buffer_size(value, receive));
            }
            (Socket::Route(route), SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                let receive = key == SO_RCVBUF;
                route.buffers[usize::from(receive)].set(buffer_size(value, receive));
            }
            (Socket::Unix(unix), SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                let receive = key == SO_RCVBUF;
                unix.set_buffer(receive, buffer_size(value, receive));
            }
            (_, SOL_IPV6, IPV6_V6ONLY) => {
                let Some(inet) = socket.inet() else {
                    return Ok(errno(92));
                };
                return Ok(inet.set_only_v6(value != 0).map_or_else(errno, |()| 0));
            }
            (Socket::Udp(udp), SOL_SOCKET, SO_BROADCAST) => udp.broadcast.set(value != 0),
            (Socket::Udp(udp), SOL_IP, IP_RECVTTL) => udp.receive_ttl.set(value != 0),
            (_, SOL_IP, IP_TTL) => {
                let ttl = match value as i32 {
                    -1 => 64,
                    1..=255 => value as u8,
                    _ => return Ok(errno(EINVAL)),
                };
                match socket {
                    Socket::Tcp(tcp) => tcp.set_ttl(ttl),
                    Socket::Udp(udp) => udp.ttl.set(ttl),
                    _ => return Ok(errno(92)),
                }
            }
            _ => return Ok(errno(92)),
        }
        Ok(0)
    }
}
