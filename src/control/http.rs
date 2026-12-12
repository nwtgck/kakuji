// HTTP/1.1 uses one request per connection. The socket on the inside of
// each adapter speaks the same bounded protocol as a direct client. The
// isolated worker never parses HTTP or owns a listening socket.
mod request;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::session::Client;
use super::wire::{self, Fd, Format, Message};
use crate::host::http::Connection;
use anyhow::{Context as _, ensure};

pub(super) struct Service {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

struct Shared {
    address: Option<SocketAddr>,
    stop: Arc<AtomicBool>,
    streams: Mutex<BTreeMap<u64, Control>>,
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

    pub(super) fn accept(&mut self, file: File) -> anyhow::Result<Client> {
        self.threads.retain(|t| !t.is_finished());
        let (server, peer) = UnixStream::pair()?;
        server.set_nonblocking(true)?;
        peer.set_read_timeout(Some(Duration::from_millis(100)))?;
        peer.set_write_timeout(Some(Duration::from_secs(2)))?;
        // HTTP follow-up requests use the stream number across connections.
        // Avoid sequential numbers and never expose a guest PID as a handle.
        let number = (getrandom::u64()? % wire::MAX_ID) + 1;
        let cancel = Arc::new(AtomicBool::new(false));
        let client = Client::http(File::from(OwnedFd::from(server)), number, cancel.clone())?;
        let shared = self.shared.clone();
        let thread = thread::Builder::new()
            .name("kakuji-http".into())
            .spawn(move || {
                let mut adapter = Adapter {
                    shared,
                    peer,
                    number,
                    cancel,
                    buffer: vec![],
                    registered: false,
                };
                // A malformed request or a broken peer affects only this connection.
                if let Ok(mut conn) = Connection::new(file, adapter.shared.stop.clone()) {
                    let _ = adapter.serve(&mut conn);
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
    number: u64,
    cancel: Arc<AtomicBool>,
    buffer: Vec<u8>,
    registered: bool,
}

impl Drop for Adapter {
    fn drop(&mut self) {
        if self.registered
            && let Ok(mut streams) = self.shared.streams.lock()
        {
            streams.remove(&self.number);
        }
        // Also close any duplicate held by an unfinished stdin upload.
        let _ = self.peer.shutdown(Shutdown::Both);
    }
}

fn send(mut socket: &UnixStream, msg: Message) -> anyhow::Result<()> {
    socket.write_all(&wire::encode(Format::Cbor, msg)?)?;
    Ok(())
}

impl Adapter {
    fn next(&mut self, disconnected: impl Fn() -> io::Result<bool>) -> anyhow::Result<Message> {
        loop {
            if let Some((msg, n)) = wire::decode(Format::Cbor, &self.buffer)? {
                self.buffer.drain(..n);
                return Ok(msg);
            }
            let mut bytes = [0; super::bridge::CHUNK];
            let space = bytes.len().min(wire::MAX_FRAME - self.buffer.len());
            match self.peer.read(&mut bytes[..space]) {
                Ok(0) => anyhow::bail!("Guest control closed"),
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

    fn register(&mut self) -> anyhow::Result<bool> {
        let mut streams = self
            .shared
            .streams
            .lock()
            .ok()
            .context("HTTP service unavailable")?;
        // Leave room for a concurrent upload per execution and for cancellation.
        if streams.len() >= 6 || streams.contains_key(&self.number) {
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

    fn forward(
        &mut self,
        conn: &mut Connection,
        msg: Message,
        upload: bool,
        output: Format,
    ) -> anyhow::Result<()> {
        let single = matches!(msg, Message::Inspect { .. });
        if !single && !self.register()? {
            return request::reject(conn, 429, "Too many control streams");
        }
        send(&self.peer, msg)?;
        let first = self.next(|| conn.disconnected())?;
        if single || matches!(first, Message::Error { .. }) {
            let status = if matches!(first, Message::Error { .. }) {
                422
            } else {
                200
            };
            let mime = request::mime(output, false);
            conn.respond(status, mime, &wire::encode(output, first)?)?;
            return Ok(());
        }
        if let Message::Started { stream, .. } = first {
            ensure!(stream == self.number, "Unexpected control stream");
            if upload {
                self.shared
                    .streams
                    .lock()
                    .ok()
                    .context("HTTP service unavailable")?
                    .get_mut(&stream)
                    .context("Unknown stream")?
                    .input = Some(self.peer.try_clone()?);
            } else {
                send(
                    &self.peer,
                    Message::Eof {
                        stream,
                        fd: Fd::Stdin,
                    },
                )?;
            }
        }
        let mut body = conn.stream(200, request::mime(output, true))?;
        body.write_all(&wire::encode(output, first)?)?;
        loop {
            let item = self.next(|| body.disconnected())?;
            let finished = matches!(item, Message::Exit { .. } | Message::Failed { .. });
            body.write_all(&wire::encode(output, item)?)?;
            if finished {
                body.finish()?;
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod test;
