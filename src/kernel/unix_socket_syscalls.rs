use super::Iovec;
use super::tmpfs_syscalls::DirectoryError;
use crate::kernel::{KernelError, KernelResult};
use std::rc::Rc;

use super::super::unix_socket::{Ancillary, Credentials, Received, SocketKind, UnixSocket};
use super::generated::numbers::{
    SYS_ACCEPT, SYS_ACCEPT4, SYS_BIND, SYS_CONNECT, SYS_GETPEERNAME, SYS_GETSOCKNAME,
    SYS_GETSOCKOPT, SYS_LISTEN, SYS_SENDMSG, SYS_SENDTO, SYS_SETSOCKOPT, SYS_SHUTDOWN,
};
use super::socket_syscalls::{
    AddressError, EFAULT, MSG_DONTWAIT, MSG_MORE, MSG_NOSIGNAL, MSG_PEEK, SOCK_DGRAM, SOCK_FLAGS,
    SOCK_STREAM, SOCKADDR_STORAGE, address_result, errno,
};
use super::{AT_FDCWD, O_NONBLOCK, Socket, SyscallContext, entry, read_u32, read_u64};
use crate::kernel::credentials::WRITE;
use crate::kernel::initramfs::GuestPath;
use crate::kernel::tmpfs::NodeKind;

pub(super) const AF_UNIX: u16 = 1;
const SOCK_SEQPACKET: u32 = 5;
const SOL_SOCKET: u64 = 1;
const SO_REUSEADDR: u64 = 2;
const SO_TYPE: u64 = 3;
const SO_ERROR: u64 = 4;
const SO_PASSCRED: u64 = 16;
const SO_PEERCRED: u64 = 17;
const SO_ACCEPTCONN: u64 = 30;
const SO_PROTOCOL: u64 = 38;
const SO_DOMAIN: u64 = 39;
const SCM_RIGHTS: u32 = 1;
const SCM_CREDENTIALS: u32 = 2;
const MSG_CTRUNC: u64 = 0x08;
const MSG_TRUNC: u64 = 0x20;
const MSG_EOR: u64 = 0x80;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
const SEND_FLAGS: u64 = MSG_DONTWAIT | MSG_NOSIGNAL | MSG_EOR | MSG_MORE;
pub(super) const RECV_FLAGS: u64 = MSG_DONTWAIT | MSG_PEEK | MSG_TRUNC | MSG_CMSG_CLOEXEC;
const UIO_MAXIOV: u64 = 1024;
const IOVEC_SIZE: usize = 16;
const MSGHDR_SIZE: usize = 56;
const CMSG_HEADER_SIZE: usize = 16;
const MAX_CONTROL_BYTES: u64 = 64 * 1024;
const SCM_MAX_FD: usize = 253;
// Both process creation and control exec enforce this bound before
// allocating a PID. Guest credentials always fit in a Linux pid_t.
const _: () = assert!(super::PID_MAX <= i32::MAX as u64);

#[derive(Debug, thiserror::Error)]
pub(super) enum MessageError {
    #[error("Invalid socket message length")]
    InvalidLength,
    #[error("Too many socket message vectors")]
    TooManyVectors,
    #[error("Inaccessible socket message")]
    Fault,
    #[error(transparent)]
    Internal(crate::kernel::KernelError),
}

#[derive(Debug, thiserror::Error)]
enum AncillaryError {
    #[error("Invalid socket control message")]
    Invalid,
    #[error("Bad file descriptor in SCM_RIGHTS")]
    BadDescriptor,
    #[error("Unauthorized SCM_CREDENTIALS")]
    Forbidden,
}

#[derive(Default)]
struct ParsedControl {
    credentials: Option<Credentials>,
    files: Vec<u64>,
}

pub(super) struct Message {
    pub(super) name: u64,
    pub(super) name_len: u64,
    pub(super) control: u64,
    pub(super) control_len: u64,
    pub(super) vectors: Vec<Iovec>,
    pub(super) len: u64,
}

impl<'image> SyscallContext<'_, 'image> {
    pub(super) fn open_unix_socket(
        &mut self,
        memory: &mut [u8],
        flags: u32,
        protocol: u64,
    ) -> KernelResult<u64> {
        if protocol != 0 {
            return Ok(errno(93));
        }
        let kind = match flags & !SOCK_FLAGS {
            SOCK_STREAM => SocketKind::Stream,
            SOCK_SEQPACKET => SocketKind::SeqPacket,
            _ => return Ok(errno(94)),
        };
        let Some(fd) = self.free_fd(memory)? else {
            return Ok(errno(24));
        };
        let (uid, gid) = self.task.credentials.effective();
        let cred = Credentials {
            pid: self.task.pid as u32,
            uid,
            gid,
        };
        let socket = UnixSocket::new(kind, cred, flags & O_NONBLOCK != 0);
        self.install_socket(memory, fd, Socket::Unix(socket), flags)
    }

    pub(super) fn socketpair(&mut self, memory: &mut [u8], regs: u64) -> KernelResult<u64> {
        let domain = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let flags = read_u32(memory, regs + 8)? as u32;
        let protocol = read_u32(memory, regs + 16)?;
        let output = read_u64(memory, regs + 24)?;
        if domain != u64::from(AF_UNIX) {
            return Ok(errno(97)); // EAFNOSUPPORT
        }
        if protocol != 0 {
            return Ok(errno(93)); // EPROTONOSUPPORT
        }
        let kind = match flags & !SOCK_FLAGS {
            SOCK_STREAM => SocketKind::Stream,
            SOCK_DGRAM => SocketKind::Datagram,
            SOCK_SEQPACKET => SocketKind::SeqPacket,
            _ => return Ok(errno(94)), // ESOCKTNOSUPPORT
        };
        let Some([first, second]) = self.free_fd_pair(memory)? else {
            return Ok(errno(24)); // EMFILE
        };
        let mut pair = [0; 8];
        pair[..4].copy_from_slice(&first.to_le_bytes());
        pair[4..].copy_from_slice(&second.to_le_bytes());
        if self.store_user(output, &pair)? != 0 {
            return Ok(errno(EFAULT));
        }
        let (uid, gid) = self.task.credentials.effective();
        let peer = Credentials {
            pid: self.task.pid as u32,
            uid,
            gid,
        };
        let [left, right] = UnixSocket::pair(kind, peer, flags & O_NONBLOCK != 0);
        self.install_socket(memory, first, Socket::Unix(left), flags)?;
        self.install_socket(memory, second, Socket::Unix(right), flags)?;
        Ok(0)
    }

    pub(super) fn unix_socket_call(
        &mut self,
        memory: &mut [u8],
        socket: &UnixSocket<'image>,
        handle: &Rc<Socket<'image>>,
        call: u64,
        regs: u64,
    ) -> KernelResult<u64> {
        let second = read_u64(memory, regs + 8)?;
        let third = read_u64(memory, regs + 16)?;
        match call {
            // Datagram socketpairs have a fixed peer. Named datagram sockets
            // require destination lookup and per-message sender addresses.
            SYS_BIND | SYS_CONNECT | SYS_LISTEN | SYS_ACCEPT | SYS_ACCEPT4
                if socket.kind() == SOCK_DGRAM =>
            {
                Ok(errno(95))
            }
            SYS_BIND | SYS_CONNECT => {
                let name = match self.unix_path(second, third as u32) {
                    Ok(name) => name,
                    Err(AddressError::Guest(error)) => return Ok(errno(error)),
                    Err(AddressError::Internal(error)) => return Err(error),
                };
                let path = match self.lookup_at(AT_FDCWD, &name) {
                    Ok(path) => path,
                    Err(DirectoryError::Guest(error)) => return Ok(errno(error)),
                    Err(DirectoryError::InvalidState(error)) => {
                        return Err(KernelError::Diagnostic(error));
                    }
                };
                let identity = self.task.credentials.file_identity(false);
                let rootfs = self.task.rootfs;
                let path = if call == SYS_CONNECT {
                    rootfs.resolve_at(&path.name, true, identity, path.start)
                } else {
                    rootfs.resolve_entry_at(&path.name, identity, path.start)
                };
                let path = match path {
                    Ok(GuestPath::Temporary(path)) => path,
                    Ok(GuestPath::Image(_)) => {
                        return Ok(errno(if call == SYS_BIND { 30 } else { 2 }));
                    }
                    Err(error) => return Ok(errno(error)),
                };
                if call == SYS_BIND {
                    if !socket.can_bind() {
                        return Ok(errno(22));
                    }
                    let node = match rootfs.temporary.borrow_mut().create(
                        &path,
                        0o777 & !self.umask,
                        NodeKind::Socket,
                        identity,
                    ) {
                        Ok(node) => node,
                        Err(17) => return Ok(errno(98)),
                        Err(error) => return Ok(errno(error)),
                    };
                    let result = socket.bind(name);
                    self.unix_sockets.bind(node.metadata().inode, handle);
                    return Ok(result.map_or_else(errno, |()| 0));
                }
                let Some(node) = path.node else {
                    return Ok(errno(2));
                };
                if !node.allows(identity, WRITE) {
                    return Ok(errno(13));
                }
                let Some(peer) = self.unix_sockets.bound(node.metadata().inode) else {
                    return Ok(errno(111));
                };
                let Socket::Unix(peer) = &*peer else {
                    return Ok(errno(111));
                };
                let result = socket.connect(peer);
                Ok(self.socket_result(socket.nonblocking.get(), result.map(|()| 0), 0))
            }
            SYS_LISTEN => Ok(socket.listen(second as u32).map_or_else(errno, |()| 0)),
            SYS_ACCEPT | SYS_ACCEPT4 => {
                let flags = if call == SYS_ACCEPT4 {
                    read_u32(memory, regs + 24)? as u32
                } else {
                    0
                };
                if flags & !SOCK_FLAGS != 0 {
                    return Ok(errno(22));
                }
                let Some(fd) = self.free_fd(memory)? else {
                    return Ok(errno(24));
                };
                let peer = match socket.accept(flags & O_NONBLOCK != 0) {
                    Ok(peer) => peer,
                    Err(error) => {
                        return Ok(self.socket_result(socket.nonblocking.get(), Err(error), 0));
                    }
                };
                if second != 0 {
                    match self.store_unix_name(second, third, peer.peer_name().unwrap_or_default())
                    {
                        Ok(()) => {}
                        Err(AddressError::Guest(error)) => return Ok(errno(error)),
                        Err(AddressError::Internal(error)) => return Err(error),
                    }
                }
                self.install_socket(memory, fd, Socket::Unix(peer), flags)
            }
            SYS_SENDMSG => self.unix_sendmsg(memory, socket, second, third),
            SYS_SHUTDOWN => {
                if second > 2 {
                    return Ok(errno(22)); // EINVAL
                }
                socket.shutdown(second != 1, second != 0);
                Ok(0)
            }
            SYS_SENDTO => {
                let flags = read_u64(memory, regs + 24)?;
                if read_u64(memory, regs + 32)? != 0 {
                    if socket.kind() == SOCK_STREAM {
                        return Ok(errno(106)); // EISCONN
                    }
                    if socket.kind() == SOCK_DGRAM && read_u32(memory, regs + 40)? != 0 {
                        return Ok(errno(95));
                    }
                }
                self.unix_send(socket, second, third, flags)
            }
            SYS_GETSOCKNAME => {
                address_result(self.store_unix_name(second, third, socket.local_name()))
            }
            SYS_GETPEERNAME => match socket.peer_name() {
                Ok(name) => address_result(self.store_unix_name(second, third, name)),
                Err(error) => Ok(errno(error)),
            },
            SYS_GETSOCKOPT => {
                if second != SOL_SOCKET {
                    return Ok(errno(92)); // ENOPROTOOPT
                }
                let address = read_u64(memory, regs + 24)?;
                let length = read_u64(memory, regs + 32)?;
                let value = match third {
                    SO_REUSEADDR => u32::from(socket.reuse_address.get()),
                    SO_TYPE => socket.kind(),
                    SO_PASSCRED => u32::from(socket.pass_credentials()),
                    SO_DOMAIN => u32::from(AF_UNIX),
                    SO_ACCEPTCONN => u32::from(socket.listening()),
                    SO_ERROR | SO_PROTOCOL => 0,
                    SO_PEERCRED => {
                        // The peer credentials belong to the creator of the socketpair.
                        let credentials = socket.peer_credentials().bytes();
                        return self.store_socket_option(address, length, &credentials);
                    }
                    _ => return Ok(errno(92)),
                };
                self.store_socket_option(address, length, &value.to_le_bytes())
            }
            SYS_SETSOCKOPT => {
                if second != SOL_SOCKET || !matches!(third, SO_PASSCRED | SO_REUSEADDR) {
                    return Ok(errno(92)); // ENOPROTOOPT
                }
                if (read_u32(memory, regs + 32)? as i32) < 4 {
                    return Ok(errno(22)); // EINVAL
                }
                let address = read_u64(memory, regs + 24)?;
                let Some(value) = self.cpu.user_read(&self.task.user, address, 4)? else {
                    return Ok(errno(EFAULT));
                };
                let enabled = read_u32(&value, 0)? != 0;
                if third == SO_REUSEADDR {
                    socket.reuse_address.set(enabled);
                } else {
                    socket.set_pass_credentials(enabled);
                }
                Ok(0)
            }
            _ => Ok(errno(95)), // EOPNOTSUPP
        }
    }

    fn unix_path(&mut self, address: u64, length: u32) -> Result<Vec<u8>, AddressError> {
        let bytes = self.load_sockaddr(address, length)?;
        if !(3..=110).contains(&length) {
            return Err(AddressError::Guest(22));
        }
        if bytes[..2] != AF_UNIX.to_le_bytes() || bytes[2] == 0 {
            return Err(AddressError::Guest(97));
        }
        let path = bytes[2..]
            .split(|&byte| byte == 0)
            .next()
            .unwrap_or_default();
        Ok(path.to_vec())
    }

    fn store_unix_name(
        &mut self,
        address: u64,
        length: u64,
        name: &[u8],
    ) -> Result<(), AddressError> {
        let mut bytes = AF_UNIX.to_le_bytes().to_vec();
        if !name.is_empty() {
            bytes.extend_from_slice(name);
            bytes.push(0);
        }
        self.store_sockaddr(address, length, &bytes)
    }

    pub(super) fn unix_send(
        &mut self,
        socket: &UnixSocket<'image>,
        address: u64,
        count: u64,
        flags: u64,
    ) -> KernelResult<u64> {
        if flags & !SEND_FLAGS != 0 {
            return Ok(errno(95));
        }
        let sender = self.message_credentials();
        let sent = socket.send(count, sender, Ancillary::default(), |count| {
            self.cpu.user_read(&self.task.user, address, count)
        })?;
        Ok(self.socket_result(socket.nonblocking.get(), sent, flags))
    }

    pub(super) fn message_credentials(&self) -> Credentials {
        Credentials {
            pid: self.task.pid as u32,
            uid: self.task.credentials.user.real,
            gid: self.task.credentials.group.real,
        }
    }

    pub(super) fn load_message(&mut self, address: u64) -> Result<Message, MessageError> {
        let header = match self.cpu.user_read(&self.task.user, address, MSGHDR_SIZE) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Err(MessageError::Fault),
            Err(error) => return Err(MessageError::Internal(error)),
        };
        // user_read returns the full arm64 msghdr or no data. Its length field
        // occupies only four bytes; the following four are alignment padding.
        let words = header.as_chunks::<8>().0;
        let name = u64::from_le_bytes(words[0]);
        let name_len = if name == 0 {
            0
        } else {
            i32::from_le_bytes(header.as_chunks::<4>().0[2])
        };
        // Linux copy_msghdr_from_user checks the name before dequeueing data.
        if name_len < 0 {
            return Err(MessageError::InvalidLength);
        }
        let vector_address = u64::from_le_bytes(words[2]);
        let iov_count = u64::from_le_bytes(words[3]);
        if iov_count > UIO_MAXIOV {
            return Err(MessageError::TooManyVectors);
        }
        let iovecs = match self.cpu.user_read(
            &self.task.user,
            vector_address,
            iov_count as usize * IOVEC_SIZE,
        ) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Err(MessageError::Fault),
            Err(error) => return Err(MessageError::Internal(error)),
        };
        let mut vectors = Vec::with_capacity(iov_count as usize);
        let mut len = 0u64;
        for value in iovecs.as_chunks::<IOVEC_SIZE>().0 {
            let fields = value.as_chunks::<8>().0;
            let size = u64::from_le_bytes(fields[1]);
            let Some(total) = len
                .checked_add(size)
                .filter(|&total| total <= i64::MAX as u64)
            else {
                return Err(MessageError::InvalidLength);
            };
            len = total;
            vectors.push(Iovec {
                address: u64::from_le_bytes(fields[0]),
                len: size,
            });
        }
        Ok(Message {
            name,
            name_len: u64::from((name_len as u32).min(SOCKADDR_STORAGE)),
            control: u64::from_le_bytes(words[4]),
            control_len: u64::from_le_bytes(words[5]),
            vectors,
            len,
        })
    }

    fn unix_sendmsg(
        &mut self,
        memory: &[u8],
        socket: &UnixSocket<'image>,
        address: u64,
        flags: u64,
    ) -> KernelResult<u64> {
        if flags & !SEND_FLAGS != 0 {
            return Ok(errno(95));
        }
        let message = match self.load_message(address) {
            Ok(message) => message,
            Err(MessageError::InvalidLength) => return Ok(errno(22)),
            Err(MessageError::TooManyVectors) => return Ok(errno(90)),
            Err(MessageError::Fault) => return Ok(errno(EFAULT)),
            Err(MessageError::Internal(error)) => return Err(error),
        };
        if message.name != 0 && message.name_len != 0 {
            match socket.kind() {
                SOCK_STREAM => return Ok(errno(106)),
                SOCK_DGRAM => return Ok(errno(95)),
                _ => {}
            }
        }
        if message.control_len > MAX_CONTROL_BYTES {
            return Ok(errno(105)); // ENOBUFS
        }
        let Some(bytes) = self.cpu.user_read(
            &self.task.user,
            message.control,
            message.control_len as usize,
        )?
        else {
            return Ok(errno(EFAULT));
        };
        let parsed = match self.parse_ancillary(&bytes) {
            Ok(parsed) => parsed,
            Err(AncillaryError::Invalid) => return Ok(errno(22)),
            Err(AncillaryError::BadDescriptor) => return Ok(errno(9)),
            Err(AncillaryError::Forbidden) => return Ok(errno(1)),
        };
        // Do not attach shared file state before checking the entire message.
        let mut ancillary = Ancillary {
            credentials: parsed.credentials,
            files: Vec::with_capacity(parsed.files.len()),
        };
        for file in parsed.files {
            ancillary.files.push(self.describe_file(memory, file)?);
        }
        let passed_socket = ancillary
            .files
            .iter()
            .any(|file| matches!(file.socket.as_deref(), Some(Socket::Unix(_))));
        let sender = self.message_credentials();
        let sent = socket.send(message.len, sender, ancillary, |count| {
            self.load_vectors(&message.vectors, 0, count)
        })?;
        if sent.is_ok() && passed_socket {
            self.unix_sockets.passed_sockets();
        }
        Ok(self.socket_result(socket.nonblocking.get(), sent, flags))
    }

    fn parse_ancillary(&self, mut control: &[u8]) -> Result<ParsedControl, AncillaryError> {
        let mut parsed = ParsedControl::default();
        while let Some((header, _)) = control.split_first_chunk::<CMSG_HEADER_SIZE>() {
            let size = u64::from_le_bytes(header.as_chunks::<8>().0[0]);
            if size < CMSG_HEADER_SIZE as u64 || size > control.len() as u64 {
                return Err(AncillaryError::Invalid);
            }
            let size = size as usize;
            let words = header.as_chunks::<4>().0;
            if u64::from(u32::from_le_bytes(words[2])) == SOL_SOCKET {
                let body = &control[CMSG_HEADER_SIZE..size];
                match u32::from_le_bytes(words[3]) {
                    SCM_RIGHTS => {
                        let rights = body.as_chunks::<4>().0;
                        if parsed.files.len() + rights.len() > SCM_MAX_FD {
                            return Err(AncillaryError::Invalid);
                        }
                        // Linux checks each descriptor before reading the next
                        // control message. A later bad header cannot mask EBADF.
                        for &bytes in rights {
                            let Some(file) = self
                                .descriptor_file(u32::from_le_bytes(bytes))
                                .filter(|file| Some(*file) != self.control_file)
                            else {
                                return Err(AncillaryError::BadDescriptor);
                            };
                            parsed.files.push(file);
                        }
                    }
                    SCM_CREDENTIALS => {
                        let ([pid, uid, gid], []) = body.as_chunks::<4>() else {
                            return Err(AncillaryError::Invalid);
                        };
                        let pid = u32::from_le_bytes(*pid);
                        let uid = u32::from_le_bytes(*uid);
                        let gid = u32::from_le_bytes(*gid);
                        if uid == u32::MAX || gid == u32::MAX {
                            return Err(AncillaryError::Invalid);
                        }
                        // Guest capability sets are empty. Linux permits the
                        // sender's thread group and its real, effective or saved IDs.
                        let ids = &self.task.credentials;
                        if u64::from(pid) != self.task.pid
                            || !ids.user.contains(uid)
                            || !ids.group.contains(gid)
                        {
                            return Err(AncillaryError::Forbidden);
                        }
                        parsed.credentials = Some(Credentials { pid, uid, gid });
                    }
                    _ => return Err(AncillaryError::Invalid),
                }
            }
            control = control.get(size.next_multiple_of(8)..).unwrap_or(&[]);
        }
        Ok(parsed)
    }

    pub(super) fn finish_unix_message(
        &mut self,
        memory: &mut [u8],
        address: u64,
        message: Message,
        flags: u64,
        result: Received<'image>,
    ) -> KernelResult<u64> {
        let truncated = result.packet_size.is_some_and(|len| len > result.copied);
        let mut returned_flags = (flags & MSG_CMSG_CLOEXEC) as u32;
        if truncated {
            returned_flags |= MSG_TRUNC as u32;
        }
        let mut control = Vec::new();
        let limit = if message.control == 0 {
            0
        } else {
            message.control_len as usize
        };
        if let Some(credentials) = result.credentials {
            let body = credentials.bytes();
            let fit = limit.saturating_sub(CMSG_HEADER_SIZE).min(body.len());
            if limit >= CMSG_HEADER_SIZE {
                append_control(&mut control, limit, SCM_CREDENTIALS, &body[..fit]);
            }
            if fit < body.len() {
                returned_flags |= MSG_CTRUNC as u32;
            }
        }
        let mut descriptors = Vec::new();
        if !result.files.is_empty() {
            self.unix_sockets.roots_changed();
            let fit = limit.saturating_sub(control.len() + CMSG_HEADER_SIZE) / 4;
            descriptors.extend(
                self.available_fds(0, self.fd_limit(memory)?)
                    .take(fit.min(result.files.len()).min(self.available_slots())),
            );
            if !descriptors.is_empty() {
                let bytes: Vec<_> = descriptors.iter().flat_map(|fd| fd.to_le_bytes()).collect();
                append_control(&mut control, limit, SCM_RIGHTS, &bytes);
            }
            if descriptors.len() < result.files.len() {
                returned_flags |= MSG_CTRUNC as u32;
            }
        }
        let control_len = control.len() as u64;
        if !control.is_empty() && self.store_user(message.control, &control)? != 0 {
            return Ok(errno(EFAULT));
        }
        if self.store_user(address + 8, &0u32.to_le_bytes())? != 0
            || self.store_user(address + 40, &control_len.to_le_bytes())? != 0
            || self.store_user(address + 48, &returned_flags.to_le_bytes())? != 0
        {
            return Ok(errno(EFAULT));
        }
        let len = received_len(&result, flags);
        self.receive_files(
            memory,
            descriptors,
            result.files,
            flags & MSG_CMSG_CLOEXEC != 0,
        )?;
        Ok(len as u64)
    }
}

fn append_control(control: &mut Vec<u8>, limit: usize, kind: u32, body: &[u8]) {
    let len = CMSG_HEADER_SIZE + body.len();
    control.extend_from_slice(&(len as u64).to_le_bytes());
    control.extend_from_slice(&(SOL_SOCKET as u32).to_le_bytes());
    control.extend_from_slice(&kind.to_le_bytes());
    control.extend_from_slice(body);
    control.resize(control.len().next_multiple_of(8).min(limit), 0);
}

pub(super) fn received_len(result: &Received<'_>, flags: u64) -> usize {
    if flags & MSG_TRUNC != 0 {
        result.packet_size.unwrap_or(result.copied)
    } else {
        result.copied
    }
}
