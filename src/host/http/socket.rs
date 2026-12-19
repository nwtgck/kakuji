use std::fs::File;
use std::io::{self, IoSlice, Read, Write};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;

const CANCEL_INTERVAL: Duration = Duration::from_millis(100);

pub(super) struct Socket {
    file: File,
    stop: Arc<AtomicBool>,
    pub(super) timeout: Duration,
    pub(super) header_deadline: Option<Instant>,
}

impl Socket {
    pub(super) fn new(file: File, stop: Arc<AtomicBool>) -> io::Result<Self> {
        fcntl_setfl(&file, fcntl_getfl(&file)? | OFlags::NONBLOCK)?;
        #[cfg(target_os = "macos")]
        rustix::net::sockopt::set_socket_nosigpipe(&file, true)?;
        Ok(Self {
            file,
            stop,
            timeout: Duration::from_secs(10),
            header_deadline: None,
        })
    }

    pub(super) fn disconnected(&self) -> io::Result<bool> {
        if self.stop.load(Ordering::Relaxed) {
            return Ok(true);
        }
        // A client may finish sending the request and keep reading the
        // response. Check for a hangup or socket error, never read EOF.
        let mut fds = [PollFd::new(&self.file, PollFlags::empty())];
        match poll(&mut fds, Some(&Timespec::default())) {
            Ok(_) => Ok(fds[0]
                .revents()
                .intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)),
            Err(Errno::INTR) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    // Frame a chunk without copying the payload or issuing three socket writes.
    pub(super) fn write_parts(&mut self, parts: [&[u8]; 3]) -> io::Result<()> {
        let mut slices = parts.map(IoSlice::new);
        let mut remaining = &mut slices[..];
        while !remaining.is_empty() {
            let written = self.transfer(PollFlags::OUT, |file| file.write_vectored(remaining))?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            IoSlice::advance_slices(&mut remaining, written);
        }
        Ok(())
    }

    // Try the socket first. Only idle readers and backpressured writers poll.
    // A short poll interval bounds shutdown latency even for an idle peer.
    fn transfer(
        &mut self,
        events: PollFlags,
        mut op: impl FnMut(&mut File) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let deadline = self
            .header_deadline
            .unwrap_or_else(|| Instant::now() + self.timeout);
        loop {
            // A shutdown can race the last chunk of an accepted response.
            // Finish immediately writable output, but never wait for a slow
            // reader or accept new input once shutdown has started.
            let stopping = self.stop.load(Ordering::Relaxed);
            if stopping && events != PollFlags::OUT {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match op(&mut self.file) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
            if stopping {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let wait = Timespec {
                tv_sec: 0,
                tv_nsec: left.min(CANCEL_INTERVAL).subsec_nanos().into(),
            };
            match poll(&mut [PollFd::new(&self.file, events)], Some(&wait)) {
                Ok(_) | Err(Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Read for Socket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.transfer(PollFlags::IN, |file| file.read(bytes))
    }
}

impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.transfer(PollFlags::OUT, |file| file.write(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
