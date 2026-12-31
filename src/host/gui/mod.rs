use crate::host::{HostError, HostResult, policy::GuiListenerHostPolicy};
mod audio;
pub(crate) mod bridge;
pub(crate) mod display;
mod evdev;
mod framebuffer;
mod http;
mod password_file;
mod rdp;
mod rfb;
mod scene;
mod session;
mod viewer_call;
mod vnc;
mod websocket;
mod wheel;

use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixDatagram;
use std::str::FromStr;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

use self::bridge::{GuiChannel, MAX_PAYLOAD, PACKET_CAPACITY};
use self::display::DisplayOptions;
use self::http::{MAX_HEADER, Response, Route, ViewerTag, WebSocketRoute, header_end, route};
use self::rfb::VncPassword;
use self::session::{DisplayEvent, DisplaySession};
use self::websocket::{BrowserOutput, ClientAction, ClientDecoder, RecordEncoder};

const MAX_HTTP_CONNECTIONS: usize = 16;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DISPLAY_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GuiAddress(SocketAddr);

impl GuiAddress {
    pub(crate) fn bind_address(self) -> SocketAddr {
        self.0
    }
}

impl FromStr for GuiAddress {
    type Err = &'static str;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let error = "Expected a port or an IP address with a port";
        if !input.is_empty() && input.bytes().all(|byte| byte.is_ascii_digit()) {
            let port = input.parse().map_err(|_| error)?;
            return Ok(Self(SocketAddr::from((Ipv4Addr::LOCALHOST, port))));
        }
        input.parse().map(Self).map_err(|_| error)
    }
}

enum Transport {
    Http(UnixDatagram),
    Rdp(rdp::Server),
    Vnc(Option<VncPassword>),
}

// The launcher consumes the read grant once, before starting any helpers.
// Only the listener grant is needed later. Neither the password nor its path
// is part of GuiWorker or the guest display protocol.
pub(crate) struct PreparedGui {
    gui_host_policy: GuiListenerHostPolicy,
    password: Option<VncPassword>,
    display: DisplayOptions,
}

pub(crate) fn prepare(
    mut gui_host_policy: GuiListenerHostPolicy,
    display: DisplayOptions,
) -> HostResult<PreparedGui> {
    let password = match &mut gui_host_policy {
        GuiListenerHostPolicy::Http(_) | GuiListenerHostPolicy::Rdp(_) => None,
        GuiListenerHostPolicy::Vnc { password_file, .. } => {
            password_file.take().map(password_file::read).transpose()?
        }
    };
    Ok(PreparedGui {
        gui_host_policy,
        password,
        display,
    })
}

pub(super) struct GuiListener {
    tcp: TcpListener,
    channel: GuiChannel,
    transport: Transport,
    display: DisplayOptions,
}

pub(super) struct GuiWorker {
    pub(super) display: GuiChannel,
    pub(super) playback: Option<UnixDatagram>,
}

impl GuiListener {
    pub(super) fn bind(gui: PreparedGui) -> HostResult<(Self, GuiWorker)> {
        let PreparedGui {
            gui_host_policy,
            password,
            display,
        } = gui;
        let (name, address) = match gui_host_policy {
            GuiListenerHostPolicy::Http(address) => ("GUI", address),
            GuiListenerHostPolicy::Rdp(address) => ("RDP", address),
            GuiListenerHostPolicy::Vnc { address, .. } => ("VNC", address),
        };
        let tcp = TcpListener::bind(address).map_err(|e| {
            HostError::Io(e).context(format!("Opening {name} listener on {address}"))
        })?;
        tcp.set_nonblocking(true)?;
        let (launcher, worker) = crate::framed::FramedChannel::pair()
            .map_err(|e| HostError::Io(e).context("Creating the GUI bridge"))?;
        let (transport, playback) = match gui_host_policy {
            GuiListenerHostPolicy::Http(_) => {
                // Lossy audio must never block the worker or compete with the
                // reliable display and input channel for buffer space.
                let (source, audio) = UnixDatagram::pair()?;
                source.set_nonblocking(true)?;
                audio.set_nonblocking(true)?;
                (Transport::Http(audio), Some(source))
            }
            GuiListenerHostPolicy::Rdp(_) => {
                let server = rdp::Server::new(tcp.local_addr()?.ip()).map_err(|error| {
                    HostError::Io(error).context("Preparing the RDP server certificate")
                })?;
                (Transport::Rdp(server), None)
            }
            GuiListenerHostPolicy::Vnc { .. } => (Transport::Vnc(password), None),
        };
        Ok((
            Self {
                tcp,
                channel: GuiChannel(launcher),
                transport,
                display,
            },
            GuiWorker {
                display: GuiChannel(worker),
                playback,
            },
        ))
    }

    pub(super) fn serve(self) -> HostResult<GuiServer> {
        let address = self.tcp.local_addr()?;
        let mut url_address = address;
        if address.ip().is_unspecified() {
            url_address.set_ip(if address.is_ipv4() {
                Ipv4Addr::LOCALHOST.into()
            } else {
                Ipv6Addr::LOCALHOST.into()
            });
        }
        let announcement = match &self.transport {
            Transport::Http(_) => format!("GUI at http://{url_address}/"),
            Transport::Rdp(server) => server.announcement(address),
            Transport::Vnc(_) => format!("VNC at {url_address}"),
        };
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = stopped.clone();
        let thread = thread::Builder::new()
            .name("kakuji-gui".into())
            .spawn(move || {
                let result = match self.transport {
                    Transport::Http(audio) => Server {
                        listener: self.tcp,
                        address,
                        channel: self.channel,
                        audio: Some(audio),
                        pending: Vec::new(),
                        viewer: None,
                        display_options: self.display,
                        display: DisplaySession::default(),
                    }
                    .run(&stop),
                    Transport::Rdp(server) => server.run(
                        self.tcp,
                        self.channel,
                        &stop,
                        self.display.framebuffer_mode(),
                    ),
                    Transport::Vnc(password) => vnc::run(
                        self.tcp,
                        self.channel,
                        &stop,
                        password.as_ref(),
                        self.display.framebuffer_mode(),
                    ),
                };
                if let Err(error) = result
                    && !matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                    )
                {
                    eprintln!("kakuji: GUI server: {error:#}");
                }
            })
            .map_err(|e| HostError::Io(e).context("Starting the GUI server"))?;
        eprintln!("{announcement}");
        Ok(GuiServer {
            stopped,
            thread: Some(thread),
        })
    }
}

pub(super) struct GuiServer {
    stopped: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for GuiServer {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Server {
    listener: TcpListener,
    address: SocketAddr,
    channel: GuiChannel,
    audio: Option<UnixDatagram>,
    pending: Vec<HttpClient>,
    viewer: Option<Viewer>,
    display_options: DisplayOptions,
    display: DisplaySession,
}

impl Server {
    fn run(&mut self, stop: &AtomicBool) -> io::Result<()> {
        while !stop.load(Ordering::Relaxed) {
            self.channel.flush_pending()?;
            self.accept()?;
            self.handle_http();
            self.handle_viewer()?;
            self.receive_guest()?;
            self.wait()?;
        }
        Ok(())
    }

    fn accept(&mut self) -> io::Result<()> {
        while self.pending.len() < MAX_HTTP_CONNECTIONS {
            let Some(stream) = super::tcp::accept(&self.listener)? else {
                break;
            };
            self.pending.push(HttpClient {
                stream,
                exchange: Exchange::Request(Vec::new()),
                deadline: Instant::now() + REQUEST_TIMEOUT,
            });
        }
        Ok(())
    }

    fn handle_http(&mut self) {
        // Keep acceptance order when several upgrades are ready together.
        // Swapping a removed request with the last one could give an older
        // tab control of the display. The queue is capped at 16 requests.
        let mut index = 0;
        while index < self.pending.len() {
            match self.pending[index].drive(self.address, self.display_options) {
                Ok(HttpStep::Keep) => index += 1,
                Ok(HttpStep::Upgrade(WebSocketRoute::Display(tag), response)) => {
                    let client = self.pending.remove(index);
                    if let Some(viewer) = &mut self.viewer {
                        // Code 4000 signals takeover. Don't wait for a slow
                        // old tab before letting a new viewer take its place.
                        viewer.close(4000);
                        let _ = viewer.flush_client();
                    }
                    self.display.attach();
                    self.viewer = Some(Viewer::new(client.stream, response, tag));
                }
                Ok(HttpStep::Upgrade(WebSocketRoute::Audio(tag), response)) => {
                    // Opening audio never takes over the display. Discard a
                    // late request from the previous tab after a handoff.
                    if let Some(viewer) = &mut self.viewer
                        && viewer.tag == Some(tag)
                        && viewer.responded
                        && !viewer.closed
                        && self.audio.is_some()
                    {
                        let client = self.pending.remove(index);
                        viewer.playback = Some(audio::Playback::new(client.stream, response));
                    } else {
                        self.pending[index].exchange = Exchange::Reply(Response::inactive_viewer());
                        index += 1;
                    }
                }
                _ => {
                    self.pending.remove(index);
                }
            }
        }
    }

    fn remove_viewer(&mut self) -> Option<Viewer> {
        self.display.detach();
        self.viewer.take()
    }

    fn handle_viewer(&mut self) -> io::Result<()> {
        let Some(viewer) = &mut self.viewer else {
            return self.display.flush(&mut self.channel, false);
        };
        if !viewer.responded && Instant::now() >= viewer.deadline {
            self.guest_disconnected();
            return Ok(());
        }
        if viewer.closed && Instant::now() >= viewer.deadline
            || viewer.flush_client().is_err()
            || viewer.read_client(&mut self.display).is_err()
        {
            self.remove_viewer();
        } else {
            self.display.flush(&mut self.channel, viewer.closed)?;
            if viewer.closed
                && !self.display.has_pending(viewer.closed)
                && viewer.to_browser.is_empty()
            {
                self.remove_viewer();
            }
        }
        Ok(())
    }

    fn receive_guest(&mut self) -> io::Result<()> {
        let mut buffer = [0; PACKET_CAPACITY];
        for _ in 0..32 {
            if !self.display.draining()
                && self.viewer.as_ref().is_some_and(Viewer::has_pending_client)
            {
                break;
            }
            let Some(packet) = self.channel.try_receive(&mut buffer)? else {
                break;
            };
            let event = self.display.event(packet);
            let Some(viewer) = &mut self.viewer else {
                continue;
            };
            if viewer.closed {
                continue;
            }
            match event {
                Some(DisplayEvent::Bytes(data)) => {
                    let before = viewer.to_browser.len();
                    if let Err(error) = viewer.encoder.encode(data, &mut viewer.to_browser) {
                        if !viewer.responded {
                            self.guest_disconnected();
                            continue;
                        }
                        viewer.close(error.close_code());
                    }
                    // Keep the upgrade pending until the first record starts.
                    // Return HTTP 503 until the display server is ready so the viewer
                    // can retry without claiming it was connected.
                    viewer.responded |= viewer.to_browser.len() > before;
                    if viewer.flush_client().is_err() {
                        self.remove_viewer();
                    }
                }
                Some(DisplayEvent::End) => {
                    if viewer.responded {
                        viewer.close(if viewer.encoder.complete() {
                            1000
                        } else {
                            1011
                        });
                    } else {
                        self.guest_disconnected();
                    }
                }
                Some(DisplayEvent::Close) => self.guest_disconnected(),
                None => {}
            }
        }
        Ok(())
    }

    fn guest_disconnected(&mut self) {
        if let Some(viewer) = &mut self.viewer
            && viewer.responded
        {
            viewer.close(1011);
            return;
        }
        if let Some(viewer) = self.remove_viewer()
            && self.pending.len() < MAX_HTTP_CONNECTIONS
        {
            self.pending.push(HttpClient {
                stream: viewer.stream,
                exchange: Exchange::Reply(Response::unavailable()),
                deadline: Instant::now() + REQUEST_TIMEOUT,
            });
        }
    }

    fn wait(&mut self) -> io::Result<()> {
        let mut descriptors = Vec::with_capacity(self.pending.len() + 5);
        if self.pending.len() < MAX_HTTP_CONNECTIONS {
            descriptors.push(PollFd::new(&self.listener, PollFlags::IN));
        }
        let mut bridge_events = PollFlags::empty();
        if self.channel.has_pending()
            || (!self.display.draining()
                && self
                    .display
                    .has_pending(self.viewer.as_ref().is_some_and(|v| v.closed)))
        {
            bridge_events |= PollFlags::OUT;
        }
        if let Some(viewer) = &self.viewer {
            if !viewer.has_pending_client() || self.display.draining() {
                bridge_events |= PollFlags::IN;
            }
            let mut events = PollFlags::empty();
            if viewer.can_read_client(&self.display) {
                events |= PollFlags::IN;
            }
            if viewer.has_pending_client() {
                events |= PollFlags::OUT;
            }
            if !events.is_empty() {
                descriptors.push(PollFd::new(&viewer.stream, events));
            }
        } else {
            bridge_events |= PollFlags::IN;
        }
        if !bridge_events.is_empty() {
            descriptors.push(PollFd::new(&self.channel, bridge_events));
        }
        for client in &self.pending {
            let events = match client.exchange {
                Exchange::Request(_) => PollFlags::IN,
                Exchange::Reply(_) => PollFlags::OUT,
            };
            descriptors.push(PollFd::new(&client.stream, events));
        }
        let audio_index = descriptors.len();
        if let Some(source) = &self.audio {
            descriptors.push(PollFd::new(source, PollFlags::IN));
            if let Some(playback) = self.viewer.as_ref().and_then(|v| v.playback.as_ref()) {
                descriptors.push(playback.poll_fd());
            }
        }
        // The launcher checks for shutdown while no socket is active.
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: 50_000_000,
        };
        match poll(&mut descriptors, Some(&timeout)) {
            Ok(_) => {}
            Err(Errno::INTR) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        let ready = |i| {
            descriptors
                .get(i)
                .is_some_and(|fd: &PollFd<'_>| !fd.revents().is_empty())
        };
        let incoming = ready(audio_index);
        let browser = ready(audio_index + 1);
        drop(descriptors);
        if incoming || browser {
            audio::service(&mut self.audio, self.viewer.as_mut(), incoming, browser);
        }
        Ok(())
    }
}

struct HttpClient {
    stream: TcpStream,
    exchange: Exchange,
    deadline: Instant,
}

enum Exchange {
    Request(Vec<u8>),
    Reply(Response),
}

enum HttpStep {
    Keep,
    Done,
    Upgrade(WebSocketRoute, Vec<u8>),
}

impl HttpClient {
    fn drive(&mut self, address: SocketAddr, display: DisplayOptions) -> io::Result<HttpStep> {
        if Instant::now() >= self.deadline {
            return Ok(HttpStep::Done);
        }
        if let Exchange::Request(request) = &mut self.exchange {
            let mut buffer = [0; MAX_HEADER];
            let remaining = MAX_HEADER - request.len();
            match self.stream.read(&mut buffer[..remaining]) {
                Ok(0) => return Ok(HttpStep::Done),
                Ok(n) => request.extend_from_slice(&buffer[..n]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    return Ok(HttpStep::Keep);
                }
                Err(error) => return Err(error),
            }
            let Some(end) = header_end(request) else {
                return Ok(HttpStep::Keep);
            };
            if end != request.len() {
                return Ok(HttpStep::Done);
            }
            match route(request, address, display) {
                Route::Upgrade(target, header) => return Ok(HttpStep::Upgrade(target, header)),
                Route::Reply(response) => self.exchange = Exchange::Reply(response),
            }
        }
        if let Exchange::Reply(response) = &mut self.exchange
            && response.try_write(&mut self.stream)?
        {
            return Ok(HttpStep::Done);
        }
        Ok(HttpStep::Keep)
    }
}

struct Viewer {
    tag: Option<ViewerTag>,
    playback: Option<audio::Playback>,
    stream: TcpStream,
    encoder: RecordEncoder,
    decoder: ClientDecoder,
    to_browser: BrowserOutput,
    written: usize,
    responded: bool,
    closed: bool,
    deadline: Instant,
}

impl Viewer {
    fn new(stream: TcpStream, response: Vec<u8>, tag: Option<ViewerTag>) -> Self {
        Self {
            tag,
            playback: None,
            stream,
            encoder: RecordEncoder::default(),
            decoder: ClientDecoder::default(),
            to_browser: BrowserOutput::from_upgrade(response),
            written: 0,
            responded: false,
            closed: false,
            deadline: Instant::now() + DISPLAY_TIMEOUT,
        }
    }

    fn has_pending_client(&self) -> bool {
        self.responded && !self.to_browser.is_empty()
    }

    fn can_read_client(&self, display: &DisplaySession) -> bool {
        // A read may produce both input records and control replies (pong,
        // close). Never build up either queue while its consumer is blocked.
        !self.closed && !display.input_pending() && !self.has_pending_client()
    }

    fn close(&mut self, code: u16) {
        if !self.closed {
            self.playback = None;
            websocket::close(&mut self.to_browser, code);
            self.responded = true;
            self.closed = true;
            self.deadline = Instant::now() + REQUEST_TIMEOUT;
        }
    }

    fn read_client(&mut self, display: &mut DisplaySession) -> io::Result<()> {
        if !self.can_read_client(display) {
            return Ok(());
        }
        let mut buffer = [0; MAX_PAYLOAD];
        match self.stream.read(&mut buffer) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) if !self.responded => return Err(io::ErrorKind::InvalidData.into()),
            Ok(n) => match self.decoder.decode(
                &mut buffer[..n],
                display.input_buffer(),
                &mut self.to_browser,
            ) {
                Ok(ClientAction::Continue) => {}
                Ok(ClientAction::Close) => {
                    self.playback = None;
                    self.closed = true;
                    self.deadline = Instant::now() + REQUEST_TIMEOUT;
                }
                Err(error) => self.close(error.close_code()),
            },
            Err(error) if retry(&error) => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn flush_client(&mut self) -> io::Result<()> {
        if !self.responded {
            return Ok(());
        }
        self.to_browser
            .write_pending(&mut self.stream, &mut self.written)
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn write_pending(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
    written: &mut usize,
) -> io::Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    match stream.write(&pending[*written..]) {
        Ok(0) => Err(io::ErrorKind::WriteZero.into()),
        Ok(n) => {
            *written += n;
            if *written == pending.len() {
                pending.clear();
                *written = 0;
            }
            Ok(())
        }
        Err(error) if retry(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::bridge::Packet;
    use super::*;

    #[test]
    fn listener_serves_ui_and_relays_the_same_origin_viewer() -> anyhow::Result<()> {
        let (listener, worker) = GuiListener::bind(prepare(
            GuiListenerHostPolicy::Http("127.0.0.1:0".parse()?),
            DisplayOptions::default(),
        )?)?;
        let mut guest = worker.display;
        let address = listener.tcp.local_addr()?;
        assert!(address.ip().is_loopback());
        let _server = listener.serve()?;

        let connect = || -> io::Result<TcpStream> {
            let stream = TcpStream::connect(address)?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            Ok(stream)
        };
        let mut http = connect()?;
        write!(http, "GET /desktop.mjs HTTP/1.1\r\nHost: {address}\r\n\r\n")?;
        let mut reply = Vec::new();
        http.read_to_end(&mut reply)?;
        assert!(
            reply.starts_with(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/javascript; charset=utf-8\r\n"
            )
        );
        assert_eq!(
            &reply[header_end(&reply).unwrap()..],
            include_bytes!("../../../assets/gui/desktop.mjs")
        );

        let mut page = connect()?;
        write!(page, "HEAD / HTTP/1.1\r\nHost: {address}\r\n\r\n")?;
        let mut headers = String::new();
        page.read_to_string(&mut headers)?;
        assert!(headers.contains("Content-Security-Policy: default-src 'none';"));
        assert!(headers.contains(&format!("connect-src 'self' ws://{address};")));
        assert!(headers.contains("Referrer-Policy: no-referrer\r\n"));
        assert!(headers.lines().any(|line| {
            line.starts_with("Permissions-Policy: ") && line.contains("clipboard-read=()")
        }));

        let upgrade = |stream: &mut TcpStream, origin: &str| -> io::Result<()> {
            write!(
                stream,
                "GET /ws HTTP/1.1\r\nHost: {address}\r\nOrigin: {origin}\r\n\
                 Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
        };
        let mut cross_origin = connect()?;
        upgrade(&mut cross_origin, "http://other.test")?;
        reply.clear();
        cross_origin.read_to_end(&mut reply)?;
        assert!(reply.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));

        let mut browser = connect()?;
        upgrade(&mut browser, &format!("http://{address}"))?;
        let timeout = Timespec {
            tv_sec: 2,
            tv_nsec: 0,
        };
        let mut packet = [0; PACKET_CAPACITY];
        let ready = |guest: &GuiChannel| -> io::Result<()> {
            assert_ne!(
                poll(&mut [PollFd::new(guest, PollFlags::IN)], Some(&timeout))?,
                0
            );
            Ok(())
        };
        ready(&guest)?;
        assert_eq!(guest.try_receive(&mut packet)?, Some(Packet::Open(1)));
        // No HTTP request or any other input is needed to start the session.
        assert!(guest.try_send(Packet::Bytes(1, b"\x02\0"))?);
        assert!(guest.try_send(Packet::Bytes(1, b"\0\0hi"))?);
        let upgrade_reply = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
            Upgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        reply.resize(upgrade_reply.len() + 4, 0);
        browser.read_exact(&mut reply)?;
        assert_eq!(&reply[..upgrade_reply.len()], upgrade_reply);
        assert_eq!(&reply[upgrade_reply.len()..], b"\x82\x02hi");

        browser.write_all(b"\x82\x85\x01\x01\x01\x01hoqtu")?;
        let mut input = Vec::new();
        while input.len() < 9 {
            ready(&guest)?;
            let Some(Packet::Bytes(1, bytes)) = guest.try_receive(&mut packet)? else {
                panic!("Expected guest input");
            };
            input.extend_from_slice(bytes);
        }
        assert_eq!(input, b"\x05\0\0\0input");

        let mut second = connect()?;
        upgrade(&mut second, &format!("http://{address}"))?;
        reply.clear();
        browser.read_to_end(&mut reply)?;
        assert_eq!(reply, b"\x88\x02\x0f\xa0"); // taken over, code 4000
        ready(&guest)?;
        assert_eq!(guest.try_receive(&mut packet)?, Some(Packet::Close(1)));
        ready(&guest)?;
        assert_eq!(guest.try_receive(&mut packet)?, Some(Packet::Open(2)));
        // Late bytes from an old viewer, even malformed ones, are irrelevant.
        assert!(guest.try_send(Packet::Bytes(1, &[0xff; 4]))?);
        assert!(guest.try_send(Packet::Bytes(2, b"\x03\0\0\0new"))?);
        assert!(guest.try_send(Packet::End(2))?);
        reply.clear();
        second.read_to_end(&mut reply)?;
        assert_eq!(&reply[..upgrade_reply.len()], upgrade_reply);
        assert_eq!(
            &reply[upgrade_reply.len()..],
            b"\x82\x03new\x88\x02\x03\xe8"
        );

        let mut third = connect()?;
        upgrade(&mut third, &format!("http://{address}"))?;
        loop {
            ready(&guest)?;
            match guest.try_receive(&mut packet)? {
                Some(Packet::End(2) | Packet::Close(2)) => {}
                Some(Packet::Open(3)) => break,
                other => panic!("Expected a new viewer, got {other:?}"),
            }
        }
        assert!(guest.try_send(Packet::Bytes(3, b"\x01\0"))?);
        assert!(guest.try_send(Packet::Close(3))?);
        reply.clear();
        third.read_to_end(&mut reply)?;
        assert!(reply.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"));
        Ok(())
    }

    #[test]
    fn simultaneous_upgrades_leave_the_last_accepted_viewer_in_control() -> anyhow::Result<()> {
        let (listener, _worker) = GuiListener::bind(prepare(
            GuiListenerHostPolicy::Http("127.0.0.1:0".parse()?),
            DisplayOptions::default(),
        )?)?;
        let channel = listener.channel;
        let address = listener.tcp.local_addr()?;
        let mut server = Server {
            listener: listener.tcp,
            address,
            channel,
            audio: None,
            pending: Vec::new(),
            viewer: None,
            display_options: listener.display,
            display: DisplaySession::default(),
        };
        // Finish three requests in the same pass, independent of TCP segmentation.
        let request = format!(
            "GET /ws HTTP/1.1\r\nHost: {address}\r\nOrigin: http://{address}\r\n\
             Connection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r"
        );
        let mut tabs = Vec::new();
        for _ in 0..3 {
            let mut tab = TcpStream::connect(address)?;
            let (stream, _) = server.listener.accept()?;
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            server.pending.push(HttpClient {
                stream,
                exchange: Exchange::Request(request.as_bytes().to_vec()),
                deadline: Instant::now() + REQUEST_TIMEOUT,
            });
            tab.write_all(b"\n")?;
            tabs.push(tab);
        }
        server.handle_http();
        assert!(server.pending.is_empty());
        assert_eq!(
            server.viewer.unwrap().stream.peer_addr()?,
            tabs[2].local_addr()?
        );
        Ok(())
    }

    #[test]
    fn slow_viewer_stops_guest_reads_until_output_drains() -> anyhow::Result<()> {
        let (listener, worker) = GuiListener::bind(prepare(
            GuiListenerHostPolicy::Http("127.0.0.1:0".parse()?),
            DisplayOptions::default(),
        )?)?;
        let mut guest = worker.display;
        let mut channel = listener.channel;
        let address = listener.tcp.local_addr()?;
        let _browser = TcpStream::connect(address)?;
        let stream = crate::host::tcp::accept(&listener.tcp)?.unwrap();
        let mut display = DisplaySession::default();
        display.attach();
        display.flush(&mut channel, false)?;
        let mut viewer = Viewer::new(stream, vec![0; MAX_PAYLOAD], None);
        viewer.responded = true;
        viewer.written = MAX_PAYLOAD - 1;
        assert!(!viewer.can_read_client(&display));
        let mut server = Server {
            listener: listener.tcp,
            address,
            channel,
            audio: None,
            pending: Vec::new(),
            viewer: Some(viewer),
            display_options: listener.display,
            display,
        };
        assert!(guest.try_send(Packet::Bytes(1, b"\x01\0\0\0x"))?);
        server.receive_guest()?;
        assert_eq!(
            server.viewer.as_ref().unwrap().to_browser.len(),
            MAX_PAYLOAD
        );
        assert_eq!(
            server.channel.try_receive(&mut [0; PACKET_CAPACITY])?,
            Some(Packet::Bytes(1, b"\x01\0\0\0x"))
        );
        Ok(())
    }
}
