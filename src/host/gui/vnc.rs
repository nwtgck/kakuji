//! One VNC desktop per active client. The guest compositor, applications and
//! Wayland sockets outlive the viewer. HTTP clients never enter this module.
mod updates;

use std::io::{self, Read};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};
use zeroize::Zeroizing;

use super::bridge::{GuiChannel, PACKET_CAPACITY};
use super::display::DisplayMode;
use super::framebuffer;
use super::rfb::{MAX_RFB_INPUT, RfbClient, RfbEvent, VncPassword};
use super::scene::{MAX_COMMAND_BATCH, Scene};
use super::session::DisplaySession;
use super::wheel::WheelDetents;
use super::{REQUEST_TIMEOUT, retry, write_pending};
use crate::secret::Secret;
use updates::Updates;

const PASSWORD_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) fn run(
    listener: TcpListener,
    mut channel: GuiChannel,
    stop: &AtomicBool,
    password: Option<&VncPassword>,
    mode: DisplayMode,
) -> io::Result<()> {
    let mut display = DisplaySession::default();
    let mut handshake = None;
    let mut viewer = None;
    let mut packet = [0; PACKET_CAPACITY];
    while !stop.load(Ordering::Relaxed) {
        channel.flush_pending()?;
        // A probe or an incomplete handshake must not take over the display.
        // Keep at most one incoming candidate alongside the current viewer.
        if let Some(stream) = crate::host::tcp::accept(&listener)? {
            handshake = Some(PendingViewer::new(stream, password, mode));
        }
        if let Some(mut pending) = handshake.take()
            && Instant::now() < pending.deadline
        {
            match pending.handshake() {
                Ok(true) => {
                    display.attach();
                    viewer = Some(Viewer::new(pending.peer));
                }
                Ok(false) => handshake = Some(pending),
                Err(_) => {}
            }
        }
        display.flush(&mut channel, false)?;
        if let Some(active) = &mut viewer
            && !display.has_pending(false)
            && active.read_input(display.input_buffer()).is_err()
        {
            display.detach();
            viewer = None;
        }
        framebuffer::receive_guest(&mut channel, &mut display, &mut packet, &mut viewer, |v| {
            &mut v.scene
        })?;
        if let Some(active) = &mut viewer
            && active.update().is_err()
        {
            display.detach();
            viewer = None;
        }
        display.flush(&mut channel, false)?;
        let read = !display.has_pending(false);
        framebuffer::wait(
            &listener,
            &channel,
            &display,
            handshake
                .as_ref()
                .map(|pending| pending.peer.poll_fd(!pending.peer.protocol.rejected())),
            viewer
                .as_ref()
                .filter(|v| read || !v.peer.output.is_empty())
                .map(|v| v.peer.poll_fd(read)),
        )?;
    }
    Ok(())
}

struct Peer<'password> {
    stream: TcpStream,
    protocol: RfbClient<'password>,
    input: Vec<u8>,
    output: Vec<u8>,
    sent: usize,
}

impl<'password> Peer<'password> {
    fn new(stream: TcpStream, password: Option<&'password VncPassword>, mode: DisplayMode) -> Self {
        let mut output = Vec::new();
        let protocol = RfbClient::new(&mut output, password, mode);
        Self {
            stream,
            protocol,
            input: Vec::new(),
            output,
            sent: 0,
        }
    }

    fn poll_fd(&self, read: bool) -> PollFd<'_> {
        let mut interest = PollFlags::empty();
        if read {
            interest |= PollFlags::IN;
        }
        if !self.output.is_empty() {
            interest |= PollFlags::OUT;
        }
        PollFd::new(&self.stream, interest)
    }

    fn flush(&mut self) -> io::Result<()> {
        write_pending(&mut self.stream, &mut self.output, &mut self.sent)
    }

    // Consume all complete messages from a bounded read.
    fn receive(&mut self, mut process: impl FnMut(RfbEvent) -> io::Result<()>) -> io::Result<()> {
        let mut buf = [0; 1024];
        let limit = buf.len().min(MAX_RFB_INPUT - self.input.len());
        if limit == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        match self.stream.read(&mut buf[..limit]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => self.input.extend_from_slice(&buf[..n]),
            Err(e) if retry(&e) => {}
            Err(e) => return Err(e),
        }
        let mut offset = 0;
        while offset < self.input.len() {
            let (n, event) = self
                .protocol
                .consume(&self.input[offset..], &mut self.output)?;
            if n == 0 {
                break;
            }
            offset += n;
            if let Some(event) = event {
                process(event)?;
            }
        }
        self.input.drain(..offset);
        Ok(())
    }
}

// Longest possible client handshake: version, security choice, VNC response,
// ClientInit. Keep the response out of the viewer's reusable input buffer.
const MAX_HANDSHAKE: usize = 12 + 1 + 16 + 1;

struct PendingViewer<'password> {
    peer: Peer<'password>,
    deadline: Instant,
    handshake_bytes: Secret<Zeroizing<[u8; MAX_HANDSHAKE]>>,
    received: usize,
    consumed: usize,
}

impl<'password> PendingViewer<'password> {
    fn new(stream: TcpStream, password: Option<&'password VncPassword>, mode: DisplayMode) -> Self {
        // Allow time to enter a password, without extending the deadline on
        // every partial read or delaying input from the current viewer.
        let timeout = match password {
            Some(_) => PASSWORD_TIMEOUT,
            None => REQUEST_TIMEOUT,
        };
        Self {
            peer: Peer::new(stream, password, mode),
            deadline: Instant::now() + timeout,
            handshake_bytes: Secret::new(Zeroizing::new([0; MAX_HANDSHAKE])),
            received: 0,
            consumed: 0,
        }
    }

    fn handshake(&mut self) -> io::Result<bool> {
        let peer = &mut self.peer;
        if !peer.protocol.rejected() {
            let buf = self.handshake_bytes.expose_secret_mut();
            match peer.stream.read(&mut buf[self.received..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.received += n,
                Err(e) if retry(&e) => {}
                Err(e) => return Err(e),
            }
            while self.consumed < self.received {
                let (n, event) = peer
                    .protocol
                    .consume(&buf[self.consumed..self.received], &mut peer.output)?;
                if n == 0 {
                    break;
                }
                self.consumed += n;
                match event {
                    Some(RfbEvent::Ready) => {
                        // The first request may have arrived with ClientInit.
                        peer.input
                            .extend_from_slice(&buf[self.consumed..self.received]);
                        peer.flush()?;
                        return Ok(true);
                    }
                    Some(_) => return Err(io::ErrorKind::InvalidData.into()),
                    None => {}
                }
            }
        }
        peer.flush()?;
        // Deliver SecurityResult even if the socket accepts a partial write.
        if peer.protocol.rejected() && peer.output.is_empty() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(false)
    }
}

struct Viewer<'password> {
    peer: Peer<'password>,
    scene: Scene,
    updates: Updates,
}

impl<'password> Viewer<'password> {
    fn new(peer: Peer<'password>) -> Self {
        let mode = peer.protocol.display_mode();
        Self {
            peer,
            scene: Scene::with_mode(mode),
            updates: Updates::new(mode),
        }
    }

    fn read_input(&mut self, commands: &mut Vec<u8>) -> io::Result<()> {
        self.peer.receive(|event| {
            match event {
                RfbEvent::Ready => return Err(io::ErrorKind::InvalidData.into()),
                RfbEvent::Request { incremental, area } => self.updates.request(incremental, area),
                RfbEvent::Keys(keys) => {
                    for (code, down) in keys {
                        self.scene.key(code, down, commands);
                    }
                }
                RfbEvent::Pointer {
                    x,
                    y,
                    buttons,
                    horizontal,
                    vertical,
                } => {
                    self.scene.pointer(x, y, buttons, commands);
                    if horizontal != WheelDetents::ZERO || vertical != WheelDetents::ZERO {
                        self.scene.wheel(
                            horizontal.to_delta_120(),
                            vertical.to_delta_120(),
                            commands,
                        );
                    }
                }
            }
            if commands.len() > MAX_COMMAND_BATCH {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(())
        })
    }

    fn update(&mut self) -> io::Result<()> {
        self.peer.flush()?;
        if !self.peer.output.is_empty() || !self.updates.requested() {
            return Ok(());
        }
        if let Some(rect) = self.updates.take(self.scene.take_damage()) {
            let areas = if rect.width == 0 || rect.height == 0 {
                &[]
            } else {
                std::slice::from_ref(&rect)
            };
            self.peer
                .protocol
                .encode(self.scene.framebuffer(), areas, &mut self.peer.output)?;
            self.peer.flush()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod test;
