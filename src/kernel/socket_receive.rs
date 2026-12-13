use crate::kernel::KernelResult;
use std::rc::Rc;

use super::super::tcp_loopback::{BUFFER_SIZE, WOULD_BLOCK};
use super::super::unix_socket::{Credentials, Received};
use super::Iovec;
use super::generated::numbers::SYS_RECVMSG;
use super::socket_syscalls::{EFAULT, MSG_DONTWAIT, MSG_PEEK, SOCK_STREAM, errno};
use super::unix_socket_syscalls::{Message, MessageError, RECV_FLAGS, received_len};
use super::{Socket, SyscallContext, read_u64};

const MSG_WAITALL: u64 = 0x100;

enum Destination {
    Buffer { data: Iovec, peer_len: Option<u64> },
    Message { address: u64, header: Message },
}

// Keep the original socket and iovecs across scheduler retries. The payload
// goes straight into guest memory, even for reads larger than either queue.
pub(super) struct PendingReceive<'image> {
    socket: Rc<Socket<'image>>,
    destination: Destination,
    flags: u64,
    copied: usize,
    credentials: Option<Credentials>,
}

impl Destination {
    fn buffers(&self) -> (&[Iovec], usize) {
        match self {
            Self::Buffer { data, .. } => (std::slice::from_ref(data), data.len as usize),
            Self::Message { header, .. } => (&header.vectors, header.len as usize),
        }
    }
}

impl<'image> SyscallContext<'_, 'image> {
    // The socket already limited this chunk to the available iovec space.
    // A short user copy means EFAULT. Commit none of this chunk so a stream
    // retry starts at the same byte, even if earlier vectors were written.
    pub(super) fn store_socket_chunk(
        &mut self,
        buffers: &[Iovec],
        offset: usize,
        bytes: &[u8],
    ) -> KernelResult<usize> {
        let copied = self.store_vectors(buffers, offset, bytes)?;
        Ok(if copied == bytes.len() { copied } else { 0 })
    }

    // A receive in progress keeps the socket alive even if another thread
    // closes the descriptor. Its queued SCM_RIGHTS are still reachable.
    pub(in super::super) fn socket_roots(&self) -> impl Iterator<Item = Rc<Socket<'image>>> + '_ {
        self.sockets
            .values()
            .chain(self.receives.values().map(|wait| &wait.socket))
            .cloned()
    }

    pub(super) fn receive_call(
        &mut self,
        memory: &mut [u8],
        socket: Rc<Socket<'image>>,
        call: u64,
        regs: u64,
        address: u64,
        count_or_flags: u64,
    ) -> KernelResult<u64> {
        let flags = if call == SYS_RECVMSG {
            count_or_flags
        } else {
            read_u64(memory, regs + 24)?
        };
        let allowed = match &*socket {
            Socket::Tcp(_) => MSG_DONTWAIT | MSG_PEEK | MSG_WAITALL,
            Socket::Unix(_) => RECV_FLAGS | MSG_WAITALL,
            Socket::Udp(_) | Socket::Route(_) => unreachable!(),
        };
        if flags & !allowed != 0 {
            return Ok(errno(95)); // EOPNOTSUPP
        }
        let destination = if call == SYS_RECVMSG {
            let header = match self.load_message(address) {
                Ok(header) => header,
                Err(MessageError::InvalidLength) => return Ok(errno(22)),
                Err(MessageError::TooManyVectors) => return Ok(errno(90)),
                Err(MessageError::Fault) => return Ok(errno(EFAULT)),
                Err(MessageError::Internal(error)) => return Err(error),
            };
            Destination::Message { address, header }
        } else {
            Destination::Buffer {
                data: Iovec {
                    address,
                    len: count_or_flags,
                },
                peer_len: (read_u64(memory, regs + 32)? != 0)
                    .then_some(read_u64(memory, regs + 40)?),
            }
        };
        self.resume_receive(
            memory,
            PendingReceive {
                socket,
                destination,
                flags,
                copied: 0,
                credentials: None,
            },
        )
    }

    pub(super) fn resume_receive(
        &mut self,
        memory: &mut [u8],
        mut request: PendingReceive<'image>,
    ) -> KernelResult<u64> {
        let flags = request.flags;
        let peek = flags & MSG_PEEK != 0;
        let nonblocking = flags & MSG_DONTWAIT != 0 || request.socket.nonblocking().get();
        let wait_all = flags & MSG_WAITALL != 0
            && match &*request.socket {
                Socket::Tcp(_) => true,
                // Unix stream peeks stop at the end of the queued data. Packet
                // sockets must never combine records from separate sends.
                Socket::Unix(socket) => socket.kind() == SOCK_STREAM && !peek,
                Socket::Udp(_) | Socket::Route(_) => unreachable!(),
            };
        let (buffers, len) = request.destination.buffers();
        let result = loop {
            let offset = request.copied;
            let remaining = len - offset;
            let store = |bytes: &[u8]| self.store_socket_chunk(buffers, offset, bytes);
            let received = match &*request.socket {
                Socket::Tcp(socket) => {
                    let result = if peek && wait_all {
                        socket.peek_all(remaining, nonblocking, store)?
                    } else {
                        socket.receive(remaining.min(BUFFER_SIZE), peek, store)?
                    };
                    result.map(|copied| Received {
                        copied,
                        ..Received::default()
                    })
                }
                Socket::Unix(socket) => {
                    if offset != 0 && socket.sender_changed(request.credentials) {
                        break Received::default();
                    }
                    let result = socket.receive(remaining, peek, nonblocking, store)?;
                    if !peek && matches!(result, Err(EFAULT)) {
                        self.unix_sockets.roots_changed();
                    }
                    result
                }
                Socket::Udp(_) | Socket::Route(_) => unreachable!(),
            };
            match received {
                Err(WOULD_BLOCK) if !nonblocking => {
                    if wait_all {
                        self.receives.insert(self.threads.tid(), request);
                    }
                    self.waiting = true;
                    return Ok(errno(WOULD_BLOCK));
                }
                Err(_) if offset != 0 => break Received::default(),
                Err(error) => return Ok(errno(error)),
                Ok(chunk) => {
                    request.copied += chunk.copied;
                    if offset == 0 {
                        request.credentials = chunk.credentials;
                    }
                    if !wait_all
                        || peek
                        || chunk.copied == 0
                        || request.copied == len
                        || !chunk.files.is_empty()
                    {
                        break chunk;
                    }
                }
            }
        };
        self.finish_receive(memory, request, result)
    }

    pub(super) fn interrupt_receive(&mut self, memory: &mut [u8]) -> KernelResult<Option<u64>> {
        let Some(mut request) = self.receives.remove(&self.threads.tid()) else {
            return Ok(None);
        };
        self.unix_sockets.roots_changed();
        if request.flags & MSG_PEEK != 0 {
            // A TCP peek waits without consuming the buffered prefix.
            request.flags |= MSG_DONTWAIT;
            let result = self.resume_receive(memory, request)?;
            return Ok((result != errno(WOULD_BLOCK)).then_some(result));
        }
        if request.copied == 0 {
            return Ok(None);
        }
        self.finish_receive(memory, request, Received::default())
            .map(Some)
    }

    fn finish_receive(
        &mut self,
        memory: &mut [u8],
        request: PendingReceive<'image>,
        mut result: Received<'image>,
    ) -> KernelResult<u64> {
        result.copied = request.copied;
        result.credentials = request.credentials;
        match request.destination {
            Destination::Buffer { peer_len, .. } => {
                if !result.files.is_empty() {
                    self.unix_sockets.roots_changed();
                }
                // TCP and unnamed Unix peers do not supply a source address.
                if let Some(address) = peer_len
                    && self.store_user(address, &0u32.to_le_bytes())? != 0
                {
                    return Ok(errno(EFAULT));
                }
                Ok(received_len(&result, request.flags) as u64)
            }
            Destination::Message { address, header } => {
                if matches!(&*request.socket, Socket::Unix(_)) {
                    return self.finish_unix_message(
                        memory,
                        address,
                        header,
                        request.flags,
                        result,
                    );
                }
                if header.name != 0 && self.store_user(address + 8, &0u32.to_le_bytes())? != 0
                    || self.store_user(address + 40, &[0; 12])? != 0
                {
                    return Ok(errno(EFAULT));
                }
                Ok(request.copied as u64)
            }
        }
    }
}
