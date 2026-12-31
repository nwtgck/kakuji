//! X.224 runs in cleartext. After the negotiation response, only rustls
//! reads the socket, including any ClientHello bytes that arrived early.
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::ops::Range;
use std::sync::Arc;

use rustix::event::{PollFd, PollFlags};
use rustls::{ServerConfig, ServerConnection};
use zeroize::{Zeroize, Zeroizing};

use super::protocol::{Disconnect, Event, MAX_FRAME, Protocol};
use crate::host::gui::{display::DisplayMode, retry, write_pending};
use crate::secret::Secret;

// A bitmap batch is at most 16 packets of 16,033 bytes. Leave room for
// protocol replies, but don't queue arbitrary responses behind a slow viewer.
const MAX_OUTPUT: usize = 512 * 1024;

pub(super) struct Peer {
    stream: TcpStream,
    tls: Option<ServerConnection>,
    // The preallocated frame can include Client Info credentials. Never
    // reallocate it or include it in diagnostics. Clear each consumed prefix.
    input: Secret<Zeroizing<Vec<u8>>>,
    unread: Range<usize>,
    parse_next: bool,
    pub(super) protocol: Protocol,
    pub(super) output: Vec<u8>,
    sent: usize,
}

impl Peer {
    pub(super) fn new(stream: TcpStream, mode: DisplayMode) -> Self {
        Self {
            stream,
            tls: None,
            input: Secret::new(Zeroizing::new(vec![0; MAX_FRAME])),
            unread: 0..0,
            parse_next: false,
            protocol: Protocol::new(mode.width, mode.height),
            output: Vec::new(),
            sent: 0,
        }
    }

    pub(super) fn upgrade(&mut self, config: &Arc<ServerConfig>) -> io::Result<()> {
        debug_assert!(self.tls.is_none() && self.output.is_empty());
        let mut tls = ServerConnection::new(Arc::clone(config)).map_err(io::Error::other)?;
        let buffer = self.input.expose_secret_mut();
        let mut early = &buffer[self.unread.clone()];
        while !early.is_empty() {
            if tls.read_tls(&mut early)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            tls.process_new_packets()
                .map_err(|_| io::ErrorKind::InvalidData)?;
        }
        buffer[self.unread.clone()].zeroize();
        self.unread = 0..0;
        self.parse_next = false;
        self.tls = Some(tls);
        Ok(())
    }

    pub(super) fn poll_fd(&self, read: bool) -> Option<PollFd<'_>> {
        let mut interest = PollFlags::empty();
        if read && self.tls.as_ref().is_none_or(|tls| tls.wants_read()) {
            interest |= PollFlags::IN;
        }
        if !self.output.is_empty() || self.tls.as_ref().is_some_and(|tls| tls.wants_write()) {
            interest |= PollFlags::OUT;
        }
        (!interest.is_empty()).then(|| PollFd::new(&self.stream, interest))
    }

    // Already-buffered frames, decrypted bytes and close_notify won't cause
    // a new readability notification on the underlying TCP socket.
    pub(super) fn buffered(&self) -> bool {
        self.parse_next
            || self
                .tls
                .as_ref()
                .is_some_and(|tls| !tls.is_handshaking() && !tls.wants_read())
    }

    // Handle one frame at most. The event only borrows the input during
    // its callback, so even coalesced packets require no per-frame copies.
    pub(super) fn receive(
        &mut self,
        handle: impl FnOnce(Event<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        let buffer = self.input.expose_secret_mut();
        if !self.parse_next {
            if self.unread.end == MAX_FRAME {
                let len = self.unread.len();
                if len == MAX_FRAME {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                buffer.copy_within(self.unread.clone(), 0);
                buffer[len..].zeroize();
                self.unread = 0..len;
            }
            let space = &mut buffer[self.unread.end..];
            let result = match &mut self.tls {
                Some(tls) => read_secure(&mut self.stream, tls, space),
                None => self.stream.read(space),
            };
            match result {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.unread.end += n,
                Err(error) if retry(&error) => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        self.parse_next = false;
        let bytes = &mut buffer[self.unread.clone()];
        if let Some((n, event)) = self.protocol.receive(bytes, &mut self.output)? {
            handle(event)?;
            bytes[..n].zeroize();
            self.unread.start += n;
            if self.unread.is_empty() {
                self.unread = 0..0;
            } else {
                self.parse_next = true;
            }
        }
        Ok(())
    }

    pub(super) fn disconnect(&mut self, reason: Disconnect) -> io::Result<()> {
        // Never insert a disconnect inside a partially sent bitmap. If TCP
        // can't accept it immediately, let the socket close without waiting.
        if !self.flush()? {
            return Ok(());
        }
        self.protocol.disconnect(reason, &mut self.output)?;
        if self.flush()?
            && let Some(tls) = &mut self.tls
        {
            tls.send_close_notify();
            self.flush()?;
        }
        Ok(())
    }

    // Only encode another batch when both queues have drained. Accepting
    // plaintext into rustls does not mean TCP has accepted the ciphertext.
    pub(super) fn flush(&mut self) -> io::Result<bool> {
        if self.output.len() > MAX_OUTPUT {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let Some(tls) = &mut self.tls else {
            write_pending(&mut self.stream, &mut self.output, &mut self.sent)?;
            return Ok(self.output.is_empty());
        };
        for _ in 0..16 {
            if tls.wants_write() {
                match tls.write_tls(&mut self.stream) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(_) => continue,
                    Err(error) if retry(&error) => return Ok(false),
                    Err(error) => return Err(error),
                }
            }
            if self.sent == self.output.len() {
                self.output.clear();
                self.sent = 0;
                return Ok(true);
            }
            let n = tls.writer().write(&self.output[self.sent..])?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.sent += n;
        }
        Ok(false)
    }
}

fn read_secure(
    stream: &mut TcpStream,
    tls: &mut ServerConnection,
    space: &mut [u8],
) -> io::Result<usize> {
    if tls.wants_read() {
        if tls.read_tls(stream)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        tls.process_new_packets()
            .map_err(|_| io::ErrorKind::InvalidData)?;
    }
    tls.reader().read(space)
}
