//! Bounded nonblocking frames for launcher IPC and guest serial streams.
use std::fs::File;
use std::io::{self, IoSlice, Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd};

const LENGTH: usize = 2;

// Both endpoints ship together, so changes to this framing can be
// made together with the protocol layered on it.
pub(crate) struct FramedChannel<const CAPACITY: usize> {
    socket: File,
    pending: Vec<u8>,
    sent: usize,
    frame: Box<[u8]>,
    received: usize,
}

impl<const CAPACITY: usize> FramedChannel<CAPACITY> {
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

    pub(crate) fn try_send(&mut self, [header, first, second]: [&[u8]; 3]) -> io::Result<bool> {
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

    pub(crate) fn try_receive<'a>(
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
