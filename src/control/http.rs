// HTTP/1.1 uses one request per connection. The socket on the inside of
// each adapter speaks the same bounded protocol as a direct client. The
// isolated worker never parses HTTP or owns a listening socket.
use crate::control::{ControlError, ControlResult};
use crate::diagnostic::ensure;
mod request;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::session::Client;
use super::wire::{self, ClientStreamId, Fd, Format, Message};
use crate::host::http::Connection;
use rustix::net::sockopt;

#[derive(Debug, thiserror::Error)]
pub(super) enum SetupError {
    #[error("Preparing an HTTP control connection")]
    Connection(#[from] io::Error),
    #[error("Generating an HTTP control stream number")]
    StreamNumber(#[source] getrandom::Error),
}

#[derive(Debug, thiserror::Error)]
enum ExchangeError {
    #[error("HTTP control stream table unavailable")]
    Unavailable,
    #[error("HTTP client I/O failed")]
    Client(#[from] io::Error),
    #[error("Control stream failed")]
    Control(#[source] ControlError),
    #[error("Unexpected HTTP control stream")]
    Stream,
}

// Keep room for one event subscription alongside a full set of commands.
// Each command may have a separate upload. Allow cancellation and inspection
// even while those uploads are live.
const MAX_STREAMS: usize = super::bridge::MAX_CHILDREN + 1;
pub(super) const MAX_CLIENTS: usize = 2 * MAX_STREAMS + 2;

pub(super) struct Service {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

struct Shared {
    address: Option<SocketAddr>,
    stop: Arc<AtomicBool>,
    streams: Mutex<BTreeMap<ClientStreamId, Control>>,
}

impl Shared {
    fn streams(&self) -> Result<MutexGuard<'_, BTreeMap<ClientStreamId, Control>>, ExchangeError> {
        self.streams.lock().map_err(|_| ExchangeError::Unavailable)
    }
}

struct Control {
    input: Option<UnixStream>,
    cancel: Arc<AtomicBool>,
}

impl Service {
    pub(super) fn new(address: Option<SocketAddr>) -> Self {
        Self {
            shared: Arc::new(Shared {
                address,
                stop: Arc::default(),
                streams: Mutex::default(),
            }),
            threads: vec![],
        }
    }

    pub(super) fn accept(&mut self, file: File) -> Result<Client, SetupError> {
        self.threads.retain(|t| !t.is_finished());
        if self.shared.address.is_some() {
            // A TCP FIN alone cannot distinguish a vanished reader from a
            // half-closed client. Keepalive detects abandoned idle streams
            // after the peer's TCP state expires, without timing out a quiet
            // command or inserting bytes into its response.
            let interval = Duration::from_secs(5);
            let _ = sockopt::set_tcp_keepidle(&file, interval);
            let _ = sockopt::set_tcp_keepintvl(&file, interval);
            let _ = sockopt::set_socket_keepalive(&file, true);
        }
        let (server, peer) = UnixStream::pair()?;
        server.set_nonblocking(true)?;
        peer.set_read_timeout(Some(Duration::from_millis(100)))?;
        peer.set_write_timeout(Some(Duration::from_secs(2)))?;
        // HTTP follow-up requests use the stream number across connections.
        // Avoid sequential numbers and never expose a guest PID as a handle.
        let number = ClientStreamId::from_raw(
            (getrandom::u64().map_err(SetupError::StreamNumber)? % wire::MAX_ID) + 1,
        );
        let cancel = Arc::new(AtomicBool::new(false));
        let client = Client::http(File::from(OwnedFd::from(server)), number, cancel.clone())?;
        let shared = self.shared.clone();
        let mut conn = Connection::new(file, shared.stop.clone())?;
        let thread = thread::Builder::new()
            .name("kakuji-http".into())
            .spawn(move || {
                let mut adapter = Adapter {
                    shared,
                    peer,
                    number,
                    cancel,
                    decoder: wire::Decoder::default(),
                    buffer: vec![],
                    registered: false,
                };
                // Only this connection is affected. Once a response starts,
                // Connection refuses to write a second set of headers.
                match adapter.serve(&mut conn) {
                    Ok(()) | Err(ExchangeError::Client(_)) => {}
                    Err(ExchangeError::Unavailable) => {
                        let _ = request::reject(&mut conn, 503, "HTTP service unavailable");
                    }
                    Err(ExchangeError::Control(_) | ExchangeError::Stream) => {
                        let _ = request::reject(&mut conn, 502, "Control stream failed");
                    }
                }
            })?;
        self.threads.push(thread);
        Ok(client)
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

struct Adapter {
    shared: Arc<Shared>,
    peer: UnixStream,
    number: ClientStreamId,
    cancel: Arc<AtomicBool>,
    decoder: wire::Decoder,
    buffer: Vec<u8>,
    registered: bool,
}

impl Drop for Adapter {
    fn drop(&mut self) {
        self.unregister();
        // Also close any duplicate held by an unfinished stdin upload.
        let _ = self.peer.shutdown(Shutdown::Both);
    }
}

fn send(mut socket: &UnixStream, msg: Message) -> ControlResult<()> {
    socket.write_all(&wire::encode(Format::Cbor, msg)?)?;
    Ok(())
}

impl Adapter {
    fn next(&mut self, disconnected: impl Fn() -> io::Result<bool>) -> ControlResult<Message> {
        loop {
            if let Some((msg, n)) = self.decoder.decode(Format::Cbor, &self.buffer)? {
                self.buffer.drain(..n);
                return Ok(msg);
            }
            let mut bytes = [0; super::bridge::CHUNK];
            let space = bytes.len().min(wire::MAX_FRAME - self.buffer.len());
            match self.peer.read(&mut bytes[..space]) {
                Ok(0) => crate::diagnostic::bail!("Guest control closed"),
                Ok(n) => self.buffer.extend_from_slice(&bytes[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    ensure!(!disconnected()?, "HTTP peer disconnected");
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn register(&mut self) -> Result<bool, ExchangeError> {
        let mut streams = self.shared.streams()?;
        if streams.len() >= MAX_STREAMS || streams.contains_key(&self.number) {
            return Ok(false);
        }
        streams.insert(
            self.number,
            Control {
                input: None,
                cancel: self.cancel.clone(),
            },
        );
        self.registered = true;
        Ok(true)
    }

    // A caller can submit another command as soon as it sees rejection or
    // completion. Return the slot before writing that response, not on drop.
    fn unregister(&mut self) {
        if std::mem::take(&mut self.registered)
            && let Ok(mut streams) = self.shared.streams.lock()
        {
            streams.remove(&self.number);
        }
    }

    fn forward(
        &mut self,
        conn: &mut Connection,
        msg: Message,
        upload: bool,
        output: Format,
    ) -> Result<(), ExchangeError> {
        let single = matches!(
            msg,
            Message::Inspect { .. } | Message::Shutdown { .. } | Message::Resource { .. }
        );
        if !single && !self.register()? {
            return request::reject(conn, 429, "Too many control streams");
        }
        send(&self.peer, msg).map_err(ExchangeError::Control)?;
        let first = self
            .next(|| conn.disconnected())
            .map_err(ExchangeError::Control)?;
        if single || matches!(first, Message::Error { .. }) {
            self.unregister();
            let status = if matches!(first, Message::Error { .. }) {
                422
            } else {
                200
            };
            let mime = request::mime(output, false);
            conn.respond(
                status,
                mime,
                &wire::encode(output, first).map_err(ExchangeError::Control)?,
            )?;
            return Ok(());
        }
        if let Message::Started { stream, .. } = first {
            if stream != self.number {
                return Err(ExchangeError::Stream);
            }
            if upload {
                let input = self
                    .peer
                    .try_clone()
                    .map_err(|error| ExchangeError::Control(ControlError::Io(error)))?;
                self.shared
                    .streams()?
                    .get_mut(&stream)
                    .ok_or(ExchangeError::Stream)?
                    .input = Some(input);
            } else {
                send(
                    &self.peer,
                    Message::Eof {
                        stream,
                        fd: Fd::Stdin,
                    },
                )
                .map_err(ExchangeError::Control)?;
            }
        }
        let mut body = conn.stream(200, request::mime(output, true))?;
        body.write_all(&wire::encode(output, first).map_err(ExchangeError::Control)?)?;
        loop {
            let item = self
                .next(|| body.disconnected())
                .map_err(ExchangeError::Control)?;
            let finished = matches!(
                item,
                Message::Exit { .. } | Message::FileDone { .. } | Message::Failed { .. }
            );
            if finished {
                self.unregister();
            }
            body.write_all(&wire::encode(output, item).map_err(ExchangeError::Control)?)?;
            if finished {
                body.finish()?;
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod test;
