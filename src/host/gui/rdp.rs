//! One RDP viewer controls a desktop. The listening endpoint owns the TLS
//! identity. Each attempt at connecting gets its own negotiation and buffers.
mod bitmap;
mod input;
mod protocol;
mod tls;
mod transport;

use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustls::ServerConfig;

use super::bridge::{GuiChannel, PACKET_CAPACITY};
use super::display::DisplayMode;
use super::framebuffer;
use super::scene::Scene;
use super::session::DisplaySession;
use bitmap::Bitmap;
use input::Input;
use protocol::{Disconnect, Event};
use transport::Peer;

// Allow time to check the fingerprint without extending the deadline on
// partial reads. A new connection can always replace an unfinished attempt.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) struct Server {
    config: Arc<ServerConfig>,
    fingerprint: String,
}

impl Server {
    pub(super) fn new(ip: IpAddr) -> io::Result<Self> {
        let (config, fingerprint) = tls::configure(ip)?;
        Ok(Self {
            config,
            fingerprint,
        })
    }

    pub(super) fn announcement(&self, address: SocketAddr) -> String {
        let mut text = format!(
            "RDP at {address}\nRDP certificate SHA-256: {}",
            self.fingerprint
        );
        if !address.ip().is_loopback() {
            text.push_str("\nRDP clients are not authenticated. Anyone who can connect can control the guest.");
        }
        text
    }

    pub(super) fn run(
        self,
        listener: TcpListener,
        mut channel: GuiChannel,
        stop: &AtomicBool,
        mode: DisplayMode,
    ) -> io::Result<()> {
        let mut display = DisplaySession::default();
        let mut candidate = None;
        let mut viewer: Option<Viewer> = None;
        let mut packet = [0; PACKET_CAPACITY];
        while !stop.load(Ordering::Relaxed) {
            channel.flush_pending()?;
            if let Some(stream) = crate::host::tcp::accept(&listener)? {
                candidate = Some(Candidate::new(stream, mode));
            }
            if let Some(mut pending) = candidate.take() {
                match pending.advance(&self.config) {
                    Ok(true) => {
                        // Activation is the only point that can displace a
                        // viewer. DisplaySession releases the previous seat.
                        display.attach();
                        if let Some(previous) = &mut viewer {
                            previous.disconnect = Disconnect::ProviderInitiated;
                        }
                        viewer = Some(Viewer::new(pending, mode));
                    }
                    Ok(false) => candidate = Some(pending),
                    Err(_) => {}
                }
            }
            display.flush(&mut channel, false)?;
            if let Some(active) = &mut viewer
                && !display.has_pending(false)
                && active.receive(display.input_buffer()).is_err()
            {
                display.detach();
                viewer = None;
            }
            framebuffer::receive_guest(
                &mut channel,
                &mut display,
                &mut packet,
                &mut viewer,
                |v| &mut v.scene,
            )?;
            let mut again = false;
            if let Some(active) = &mut viewer {
                match active.update() {
                    Ok(more) => again = more,
                    Err(_) => {
                        display.detach();
                        viewer = None;
                    }
                }
            }
            display.flush(&mut channel, false)?;
            let read = !display.has_pending(false);
            if again
                || candidate
                    .as_ref()
                    .is_some_and(|c| c.reading() && c.peer.buffered())
                || viewer.as_ref().is_some_and(|v| read && v.peer.buffered())
            {
                continue;
            }
            framebuffer::wait(
                &listener,
                &channel,
                &display,
                candidate.as_ref().and_then(|c| c.peer.poll_fd(c.reading())),
                viewer.as_ref().and_then(|v| v.peer.poll_fd(read)),
            )?;
        }
        Ok(())
    }
}

enum Step {
    Request,
    Upgrade,
    Secure,
    Ready,
    Rejected,
}

struct Candidate {
    peer: Peer,
    step: Step,
    initial_locks: Option<(bool, bool)>,
    deadline: Instant,
}

impl Candidate {
    fn new(stream: TcpStream, mode: DisplayMode) -> Self {
        Self {
            peer: Peer::new(stream, mode),
            step: Step::Request,
            initial_locks: None,
            deadline: Instant::now() + HANDSHAKE_TIMEOUT,
        }
    }

    fn reading(&self) -> bool {
        matches!(self.step, Step::Request | Step::Secure)
    }

    fn advance(&mut self, config: &Arc<ServerConfig>) -> io::Result<bool> {
        if Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if self.reading() {
            self.peer.receive(|event| {
                self.step = match (&self.step, event) {
                    (Step::Request, Event::Tls) => Step::Upgrade,
                    (Step::Secure, Event::Continue) => Step::Secure,
                    // Clients may synchronize after Confirm Active, before
                    // Font List. Never send early input to the current owner.
                    (
                        Step::Secure,
                        Event::Input {
                            fast,
                            count,
                            events,
                        },
                    ) => {
                        if let Some(locks) = input::initial_locks(fast, count, events)? {
                            self.initial_locks = Some(locks);
                        }
                        Step::Secure
                    }
                    (Step::Secure, Event::Ready) => Step::Ready,
                    (_, Event::Closed) => Step::Rejected,
                    _ => return Err(io::ErrorKind::InvalidData.into()),
                };
                Ok(())
            })?;
        }
        if !self.peer.flush()? {
            return Ok(false);
        }
        match self.step {
            Step::Request | Step::Secure => Ok(false),
            Step::Upgrade => {
                self.peer.upgrade(config)?;
                self.step = Step::Secure;
                Ok(false)
            }
            Step::Ready => Ok(true),
            Step::Rejected => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }
}

struct Viewer {
    peer: Peer,
    disconnect: Disconnect,
    scene: Scene,
    input: Input,
    bitmap: Bitmap,
}

impl Drop for Viewer {
    fn drop(&mut self) {
        // Guest EOF, shutdown and takeover can all end this display. The
        // final notification is best effort on the same nonblocking socket.
        let _ = self.peer.disconnect(self.disconnect);
    }
}

impl Viewer {
    fn new(candidate: Candidate, mode: DisplayMode) -> Self {
        let mut scene = Scene::with_mode(mode);
        if let Some((caps, num)) = candidate.initial_locks {
            // The scene emits the lock state with its initial display reply.
            scene.synchronize_input(caps, num, &mut Vec::new());
        }
        Self {
            peer: candidate.peer,
            disconnect: Disconnect::UserRequested,
            scene,
            input: Input::default(),
            bitmap: Bitmap::new(mode),
        }
    }

    fn receive(&mut self, commands: &mut Vec<u8>) -> io::Result<()> {
        self.peer.receive(|event| {
            match event {
                Event::Continue => {}
                Event::Input {
                    fast,
                    count,
                    events,
                } => {
                    self.input
                        .handle(fast, count, events, &mut self.scene, commands)?;
                }
                Event::Refresh(areas) => self.bitmap.refresh(areas, &mut self.scene)?,
                Event::Suppress(on) => {
                    self.bitmap.suppress(on);
                    self.scene.set_suspended(on, commands);
                }
                Event::Closed => return Err(io::ErrorKind::UnexpectedEof.into()),
                Event::Ready | Event::Tls => return Err(io::ErrorKind::InvalidData.into()),
            }
            Ok(())
        })
    }

    fn update(&mut self) -> io::Result<bool> {
        if !self.peer.flush()? {
            return Ok(false);
        }
        let continuing = self.bitmap.pending();
        self.bitmap
            .update(&self.peer.protocol, &mut self.scene, &mut self.peer.output)?;
        // A partial update may finish just as new scene damage arrives.
        // Revisit it even if no new socket event is forthcoming.
        Ok(self.peer.flush()? && (continuing || self.bitmap.pending()))
    }
}

#[cfg(test)]
mod test;
