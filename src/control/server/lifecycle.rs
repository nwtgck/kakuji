//! Private to a single container launcher. Ordinary control clients cannot
//! request termination through the public exec protocol.
use std::io;
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant};

use super::{Command, Launcher};

pub(crate) type Ready = Box<dyn FnOnce((u64, u64)) -> io::Result<()> + Send>;

pub(super) struct Lifecycle {
    pub(super) stop: UnixDatagram,
    ready: Option<(Ready, (u64, u64))>,
    deadline: Option<Instant>,
    pending: Option<bool>,
}

impl Lifecycle {
    pub(super) fn new(stop: UnixDatagram, ready: Ready, socket: (u64, u64)) -> Self {
        Self {
            stop,
            ready: Some((ready, socket)),
            deadline: None,
            pending: None,
        }
    }

    pub(super) fn started(&mut self) -> io::Result<()> {
        if let Some((publish, identity)) = self.ready.take() {
            publish(identity)?;
        }
        Ok(())
    }

    pub(super) fn timeout(&self) -> Option<Duration> {
        self.deadline
            .map(|at| at.saturating_duration_since(Instant::now()))
    }

    pub(super) fn request(&mut self) -> io::Result<()> {
        // One datagram per caller. Another stop can shorten the grace period
        // but cannot postpone a kill. Disconnecting the caller has no effect.
        let mut bytes = [0; 5];
        match self.stop.recv(&mut bytes) {
            Ok(4) if self.ready.is_none() && self.pending != Some(true) => {
                let [a, b, c, d, _] = bytes;
                let seconds = u32::from_le_bytes([a, b, c, d]);
                let when = Instant::now() + Duration::from_secs(u64::from(seconds));
                if self.deadline.is_none() {
                    self.pending = Some(false);
                }
                self.deadline = Some(self.deadline.map_or(when, |at| at.min(when)));
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }

    pub(super) fn flush(&mut self, link: &mut Launcher) -> io::Result<()> {
        if self.deadline.is_some_and(|at| Instant::now() >= at) {
            self.pending = Some(true);
            self.deadline = None;
        }
        if let Some(force) = self.pending
            && link.try_send(&Command::StopPrimary { force })?
        {
            self.pending = None;
        }
        Ok(())
    }
}
