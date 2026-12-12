use std::fs::File;
use std::io::{self, IoSlice, Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

// The control socket is fd 0 in the worker. Use unbuffered I/O so that
// recvmsg can collect the next file descriptor without losing its marker.
pub(super) struct Control;
impl io::Read for Control {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        Ok(rustix::io::read(io::stdin(), out)?)
    }
}

impl io::Write for Control {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(rustix::io::write(io::stdin(), bytes)?)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const LENGTH: usize = 2;

// Both endpoints run the same executable, so changes to this framing can be
// made together with the protocol layered on it.
pub(crate) struct FramedChannel<const CAPACITY: usize> {
    socket: File,
    pending: Vec<u8>,
    sent: usize,
    frame: Box<[u8]>,
    received: usize,
}

impl<const CAPACITY: usize> FramedChannel<CAPACITY> {
    pub(super) fn pair() -> io::Result<(Self, Self)> {
        let (launcher, worker) = UnixStream::pair()?;
        for stream in [&launcher, &worker] {
            stream.set_nonblocking(true)?;
            #[cfg(target_os = "macos")]
            rustix::net::sockopt::set_socket_nosigpipe(stream, true)?;
        }
        Ok((
            File::from(OwnedFd::from(launcher)).into(),
            File::from(OwnedFd::from(worker)).into(),
        ))
    }

    pub(crate) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub(crate) fn flush_pending(&mut self) -> io::Result<bool> {
        while self.sent < self.pending.len() {
            match self.socket.write(&self.pending[self.sent..]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => self.sent += written,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        self.pending.clear();
        self.sent = 0;
        Ok(true)
    }

    pub(super) fn try_send(&mut self, [header, first, second]: [&[u8]; 3]) -> io::Result<bool> {
        if !self.flush_pending()? {
            return Ok(false);
        }
        let size = header.len() + first.len() + second.len();
        if size == 0 || size > CAPACITY || size > usize::from(u16::MAX) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let length = (size as u16).to_le_bytes();
        let parts = [
            IoSlice::new(&length),
            IoSlice::new(header),
            IoSlice::new(first),
            IoSlice::new(second),
        ];
        loop {
            match self.socket.write_vectored(&parts) {
                Ok(n) if n == LENGTH + size => return Ok(true),
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    // Accept this frame and finish writing it before accepting another.
                    for part in parts {
                        self.pending.extend_from_slice(&part);
                    }
                    self.sent = n;
                    return Ok(true);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }

    fn read_to(&mut self, end: usize) -> io::Result<bool> {
        while self.received < end {
            match self.socket.read(&mut self.frame[self.received..end]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(read) => self.received += read,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(true)
    }

    pub(super) fn try_receive<'a>(
        &mut self,
        buffer: &'a mut [u8; CAPACITY],
    ) -> io::Result<Option<&'a [u8]>> {
        if !self.read_to(LENGTH)? {
            return Ok(None);
        }
        let len = usize::from(u16::from_le_bytes([self.frame[0], self.frame[1]]));
        if len == 0 || len > CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid worker frame length",
            ));
        }
        if !self.read_to(LENGTH + len)? {
            return Ok(None);
        }
        buffer[..len].copy_from_slice(&self.frame[LENGTH..LENGTH + len]);
        self.received = 0;
        Ok(Some(&buffer[..len]))
    }
}

impl<const CAPACITY: usize> From<File> for FramedChannel<CAPACITY> {
    fn from(file: File) -> Self {
        Self {
            socket: file,
            pending: Vec::new(),
            sent: 0,
            frame: vec![0; LENGTH + CAPACITY].into_boxed_slice(),
            received: 0,
        }
    }
}

impl<const CAPACITY: usize> AsFd for FramedChannel<CAPACITY> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

#[test]
fn waits_for_a_complete_frame() -> io::Result<()> {
    let (mut sender, mut receiver) = FramedChannel::<5>::pair()?;
    let mut buffer = [0; 5];
    sender.socket.write_all(&[5])?;
    assert_eq!(receiver.try_receive(&mut buffer)?, None);
    sender.socket.write_all(&[0, b'a', b'b'])?;
    assert_eq!(receiver.try_receive(&mut buffer)?, None);
    sender.socket.write_all(b"cde")?;
    assert_eq!(
        receiver.try_receive(&mut buffer)?,
        Some(b"abcde".as_slice())
    );
    assert!(sender.try_send([b"a", b"bc", b"de"])?);
    assert_eq!(
        receiver.try_receive(&mut buffer)?,
        Some(b"abcde".as_slice())
    );
    Ok(())
}
