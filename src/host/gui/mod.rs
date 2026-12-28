use crate::host::{HostError, HostResult};
pub(crate) mod bridge;
mod http;

use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::str::FromStr;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

use self::bridge::{GuiChannel, MAX_PAYLOAD, PACKET_CAPACITY, Packet};
use self::http::{MAX_HEADER, Response, Route, header_end, route};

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

pub(super) struct GuiListener(TcpListener);

impl GuiListener {
    pub(super) fn bind(address: GuiAddress) -> HostResult<(Self, GuiChannel, GuiChannel)> {
        let listener = TcpListener::bind(address.0).map_err(|e| {
            HostError::Io(e).context(format!("Opening GUI listener on {}", address.0))
        })?;
        listener.set_nonblocking(true)?;
        let (launcher, worker) = crate::framed::FramedChannel::pair()
            .map_err(|e| HostError::Io(e).context("Creating the GUI bridge"))?;
        Ok((Self(listener), GuiChannel(launcher), GuiChannel(worker)))
    }

    pub(super) fn serve(self, channel: GuiChannel) -> HostResult<GuiServer> {
        let address = self.0.local_addr()?;
        let mut url_address = address;
        if address.ip().is_unspecified() {
            url_address.set_ip(if address.is_ipv4() {
                Ipv4Addr::LOCALHOST.into()
            } else {
                Ipv6Addr::LOCALHOST.into()
            });
        }
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = stopped.clone();
        let thread = thread::Builder::new()
            .name("kakuji-gui".into())
            .spawn(move || {
                let mut server = Server {
                    listener: self.0,
                    address,
                    channel,
                    pending: Vec::new(),
                    viewer: None,
                    closing: None,
                    generation: 0,
                };
                if let Err(error) = server.run(&stop)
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
        eprintln!("GUI at http://{url_address}/");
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
    pending: Vec<HttpClient>,
    viewer: Option<Viewer>,
    closing: Option<u32>,
    generation: u32,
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
        let mut index = 0;
        while index < self.pending.len() {
            match self.pending[index].drive(self.address) {
                Ok(HttpStep::Keep) => index += 1,
                Ok(HttpStep::Upgrade(request)) => {
                    let client = self.pending.swap_remove(index);
                    self.remove_viewer();
                    self.generation = self.generation.wrapping_add(1).max(1);
                    self.viewer = Some(Viewer::new(self.generation, client.stream, request));
                }
                _ => {
                    self.pending.swap_remove(index);
                }
            }
        }
    }

    fn remove_viewer(&mut self) {
        if let Some(viewer) = self.viewer.take()
            && viewer.opened
        {
            self.closing = Some(viewer.id);
        }
    }

    fn handle_viewer(&mut self) -> io::Result<()> {
        if let Some(id) = self.closing {
            if !self.channel.try_send(Packet::Close(id))? {
                return Ok(());
            }
            self.closing = None;
        }
        let Some(viewer) = &mut self.viewer else {
            return Ok(());
        };
        if !viewer.responded && Instant::now() >= viewer.deadline {
            self.guest_disconnected();
            return Ok(());
        }
        if viewer.flush_client().is_err()
            || viewer.read_client().is_err()
            || viewer.browser_eof && viewer.guest_eof && viewer.to_browser.is_empty()
        {
            self.remove_viewer();
        } else {
            viewer.flush_guest(&mut self.channel)?;
        }
        Ok(())
    }

    fn receive_guest(&mut self) -> io::Result<()> {
        let mut buffer = [0; PACKET_CAPACITY];
        for _ in 0..32 {
            if self
                .viewer
                .as_ref()
                .is_some_and(|viewer| !viewer.to_browser.is_empty())
            {
                break;
            }
            let Some(packet) = self.channel.try_receive(&mut buffer)? else {
                break;
            };
            let Some(viewer) = &mut self.viewer else {
                continue;
            };
            match packet {
                Packet::Bytes(id, data) if id == viewer.id => {
                    viewer.responded = true;
                    viewer.to_browser.extend_from_slice(data);
                    if viewer.flush_client().is_err() {
                        self.remove_viewer();
                    }
                }
                Packet::End(id) if id == viewer.id => {
                    if viewer.responded {
                        viewer.guest_eof = true;
                        if viewer.stream.shutdown(Shutdown::Write).is_err() {
                            self.remove_viewer();
                        }
                    } else {
                        self.guest_disconnected();
                    }
                }
                Packet::Close(id) if id == viewer.id => self.guest_disconnected(),
                _ => {}
            }
        }
        Ok(())
    }

    fn guest_disconnected(&mut self) {
        if let Some(viewer) = self.viewer.take() {
            if viewer.opened {
                self.closing = Some(viewer.id);
            }
            if !viewer.responded && self.pending.len() < MAX_HTTP_CONNECTIONS {
                self.pending.push(HttpClient {
                    stream: viewer.stream,
                    exchange: Exchange::Reply(Response::unavailable()),
                    deadline: Instant::now() + REQUEST_TIMEOUT,
                });
            }
        }
    }

    fn wait(&self) -> io::Result<()> {
        let mut descriptors = Vec::with_capacity(self.pending.len() + 3);
        if self.pending.len() < MAX_HTTP_CONNECTIONS {
            descriptors.push(PollFd::new(&self.listener, PollFlags::IN));
        }
        let mut bridge_events = PollFlags::empty();
        if self.closing.is_some() || self.channel.has_pending() {
            bridge_events |= PollFlags::OUT;
        }
        if let Some(viewer) = &self.viewer {
            if viewer.to_browser.is_empty() {
                bridge_events |= PollFlags::IN;
            }
            if viewer.has_pending_guest() {
                bridge_events |= PollFlags::OUT;
            }
            let mut events = PollFlags::empty();
            if viewer.request.is_empty() && !viewer.browser_eof {
                events |= PollFlags::IN;
            }
            if !viewer.to_browser.is_empty() {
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
        // The launcher checks for shutdown while no socket is active.
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: 50_000_000,
        };
        match poll(&mut descriptors, Some(&timeout)) {
            Ok(_) | Err(Errno::INTR) => Ok(()),
            Err(error) => Err(error.into()),
        }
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
    Upgrade(Vec<u8>),
}

impl HttpClient {
    fn drive(&mut self, address: SocketAddr) -> io::Result<HttpStep> {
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
            match route(request, address) {
                Route::Upgrade(header) => return Ok(HttpStep::Upgrade(header)),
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
    id: u32,
    stream: TcpStream,
    request: Vec<u8>,
    to_browser: Vec<u8>,
    written: usize,
    opened: bool,
    responded: bool,
    browser_eof: bool,
    end_forwarded: bool,
    guest_eof: bool,
    deadline: Instant,
}

impl Viewer {
    fn new(id: u32, stream: TcpStream, request: Vec<u8>) -> Self {
        Self {
            id,
            stream,
            request,
            to_browser: Vec::new(),
            written: 0,
            opened: false,
            responded: false,
            browser_eof: false,
            end_forwarded: false,
            guest_eof: false,
            deadline: Instant::now() + DISPLAY_TIMEOUT,
        }
    }

    fn has_pending_guest(&self) -> bool {
        !self.opened || !self.request.is_empty() || self.browser_eof && !self.end_forwarded
    }

    fn read_client(&mut self) -> io::Result<()> {
        if self.browser_eof || !self.request.is_empty() {
            return Ok(());
        }
        let mut buffer = [0; MAX_PAYLOAD];
        match self.stream.read(&mut buffer) {
            Ok(0) => self.browser_eof = true,
            Ok(n) => self.request.extend_from_slice(&buffer[..n]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn flush_guest(&mut self, channel: &mut GuiChannel) -> io::Result<()> {
        if !self.opened {
            if !channel.try_send(Packet::Open(self.id))? {
                return Ok(());
            }
            self.opened = true;
        }
        if !self.request.is_empty() {
            let end = self.request.len().min(MAX_PAYLOAD);
            if channel.try_send(Packet::Bytes(self.id, &self.request[..end]))? {
                self.request.drain(..end);
            }
        }
        if self.browser_eof && !self.end_forwarded && self.request.is_empty() {
            self.end_forwarded = channel.try_send(Packet::End(self.id))?;
        }
        Ok(())
    }

    fn flush_client(&mut self) -> io::Result<()> {
        if self.to_browser.is_empty() {
            return Ok(());
        }
        match self.stream.write(&self.to_browser[self.written..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                self.written += n;
                if self.written == self.to_browser.len() {
                    self.to_browser.clear();
                    self.written = 0;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_serves_ui_and_relays_the_same_origin_viewer() -> anyhow::Result<()> {
        let (listener, launcher, mut guest) = GuiListener::bind("0".parse().unwrap())?;
        let address = listener.0.local_addr()?;
        assert!(address.ip().is_loopback());
        let _server = listener.serve(launcher)?;

        let connect = || -> io::Result<TcpStream> {
            let stream = TcpStream::connect(address)?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            Ok(stream)
        };
        let mut http = connect()?;
        write!(http, "GET /wland.wasm HTTP/1.1\r\nHost: {address}\r\n\r\n")?;
        let mut reply = Vec::new();
        http.read_to_end(&mut reply)?;
        assert!(reply.starts_with(b"HTTP/1.1 200 OK\r\nContent-Type: application/wasm\r\n"));
        assert_eq!(&reply[header_end(&reply).unwrap()..][..4], b"\0asm");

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
        let mut wait = |buffer: &mut [u8; PACKET_CAPACITY]| -> io::Result<()> {
            let ready = poll(&mut [PollFd::new(&guest, PollFlags::IN)], Some(&timeout))?;
            assert_ne!(ready, 0, "Timed out waiting for the GUI bridge");
            match guest.try_receive(buffer)? {
                Some(Packet::Open(1)) => Ok(()),
                other => panic!("Expected a new viewer, got {other:?}"),
            }
        };
        let mut packet = [0; PACKET_CAPACITY];
        wait(&mut packet)?;
        let ready = |guest: &GuiChannel| -> io::Result<()> {
            assert_ne!(
                poll(&mut [PollFd::new(guest, PollFlags::IN)], Some(&timeout))?,
                0
            );
            Ok(())
        };
        ready(&guest)?;
        let Some(Packet::Bytes(1, bytes)) = guest.try_receive(&mut packet)? else {
            panic!("Expected the WebSocket upgrade");
        };
        assert!(bytes.starts_with(b"GET /ws HTTP/1.1\r\n"));
        assert!(!bytes.windows(10).any(|window| window == b"keep-alive"));

        let upgrade_reply = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";
        assert!(guest.try_send(Packet::Bytes(1, upgrade_reply))?);
        reply.resize(upgrade_reply.len(), 0);
        browser.read_exact(&mut reply)?;
        assert_eq!(reply, upgrade_reply);

        browser.write_all(b"input")?;
        ready(&guest)?;
        assert_eq!(
            guest.try_receive(&mut packet)?,
            Some(Packet::Bytes(1, b"input"))
        );
        assert!(guest.try_send(Packet::Bytes(1, b"pixels"))?);
        assert!(guest.try_send(Packet::End(1))?);
        reply.clear();
        browser.read_to_end(&mut reply)?;
        assert_eq!(reply, b"pixels");
        Ok(())
    }
}
