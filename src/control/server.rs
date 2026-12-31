mod lifecycle;
use crate::control::{ControlError, ControlResult};
use lifecycle::Lifecycle;
use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

use super::Endpoint;
use super::bridge::{self, Command, Event, Launcher, Notice, Worker, WorkerToken};
use super::endpoint::{AcceptError, Listener};
use super::http;
use super::observe::SubscriptionGeneration;
use super::session::Client;

// One CLI client per command, plus room to inspect the guest and reject
// an excess command without stalling its connection in the accept queue.
const MAX_CLIENTS: usize = bridge::MAX_CHILDREN + 2;

pub(crate) enum Config {
    Stdio {
        input: File,
        output: File,
    },
    Socket(Endpoint),
    Container {
        socket: std::path::PathBuf,
        stop: std::os::unix::net::UnixDatagram,
        ready: lifecycle::Ready,
    },
}

pub(crate) struct Setup {
    pub(crate) worker: Worker,
    pub(crate) events: Worker,
    server: Server,
}

impl Config {
    pub(crate) fn bind(self, idle: bool) -> ControlResult<Setup> {
        let http = match &self {
            Self::Socket(Endpoint::HttpTcp(addr)) => Some(http::Service::new(Some(*addr))),
            Self::Socket(Endpoint::HttpUnix(_)) => Some(http::Service::new(None)),
            _ => None,
        };
        let mut lifecycle = None;
        let (listener, clients) = match self {
            Self::Container {
                socket,
                stop,
                ready,
            } => {
                let listener = Listener::bind(Endpoint::Unix(
                    crate::host::unix::UnixSocketAddress::Path(socket),
                ))?;
                let Listener::Unix(bound) = &listener else {
                    unreachable!("Container control uses Unix sockets");
                };
                lifecycle = Some(Lifecycle::new(stop, ready, bound.identity()));
                (Some(listener), Vec::new())
            }
            Self::Stdio { input, output } => {
                (None, vec![Client::new(input, output, true).with_idle(idle)])
            }
            Self::Socket(endpoint) => (Some(Listener::bind(endpoint)?), Vec::new()),
        };
        let (link, worker) = bridge::pair()?;
        let (observations, events) = bridge::pair()?;
        Ok(Setup {
            worker,
            events,
            server: Server {
                idle,
                link,
                observations: Some(observations),
                listener,
                lifecycle,
                http,
                clients,
                next_token: WorkerToken::from_raw(1),
                generation: SubscriptionGeneration::INACTIVE,
                filter: None,
                network: None,
                cancel: VecDeque::new(),
            },
        })
    }
}

impl Setup {
    pub(crate) fn network_subscription(&mut self) -> Weak<AtomicU64> {
        Arc::downgrade(self.server.network.get_or_insert_with(Arc::default))
    }
    pub(crate) fn stdio(&self) -> bool {
        self.server.listener.is_none()
    }

    pub(crate) fn start(self) -> ControlResult<Running> {
        let Self {
            worker,
            events,
            server,
        } = self;
        // The isolated worker already owns its descriptor. Leaving this
        // duplicate open would prevent the launcher from observing shutdown.
        drop((worker, events));
        let (tx, rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("kakuji-control".into())
            .spawn(move || server.run(rx))
            .map_err(ControlError::StartService)?;
        Ok(Running { tx, thread })
    }
}

pub(crate) struct Running {
    tx: mpsc::Sender<u8>,
    thread: thread::JoinHandle<ControlResult<()>>,
}
impl Running {
    pub(crate) fn finish(self, status: u8) -> ControlResult<()> {
        let _ = self.tx.send(status);
        self.thread.join().map_err(|_| {
            crate::diagnostic::DiagnosticError::new("Control service stopped unexpectedly".into())
        })?
    }
}

struct Server {
    idle: bool,
    link: Launcher,
    observations: Option<Launcher>,
    listener: Option<Listener>,
    lifecycle: Option<Lifecycle>,
    http: Option<http::Service>,
    clients: Vec<Client>,
    next_token: WorkerToken,
    generation: SubscriptionGeneration,
    filter: Option<u8>,
    network: Option<Arc<AtomicU64>>,
    cancel: VecDeque<WorkerToken>,
}

impl Client {
    // A failed reply may already be partially written. Retire this connection
    // and let prune cancel its streams before sending further worker commands.
    fn deliver(&mut self, update: impl FnOnce(&mut Self) -> ControlResult<()>) {
        if !self.disconnected && update(self).is_err() {
            self.disconnected = true;
        }
    }
}

impl Server {
    fn run(mut self, exit: mpsc::Receiver<u8>) -> ControlResult<()> {
        let mut immediate = false;
        loop {
            let primary = self.listener.is_none();
            if primary && self.clients.is_empty() {
                return Ok(());
            }
            // A stdio client must have the chance to select its encoding
            // before output from the primary process is made visible.
            let awaiting = primary && self.clients[0].first;
            if awaiting {
                // Before the handshake we don't poll the worker. A lost
                // launcher must also wake a client waiting for the first frame.
                match exit.try_recv() {
                    Ok(code) => return self.finish(code),
                    Err(mpsc::TryRecvError::Empty) => {}
                    Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
                }
            }
            let mut fds = Vec::with_capacity(self.clients.len() * 2 + 3);
            let capacity = if self.http.is_some() {
                http::MAX_CLIENTS
            } else {
                MAX_CLIENTS
            };
            let accepting = self.clients.len() < capacity && self.cancel.len() < 128;
            if let Some(listener) = &self.listener
                && accepting
            {
                fds.push(PollFd::new(listener, PollFlags::IN));
            }
            let stop_index = self.lifecycle.as_ref().map(|lifecycle| {
                fds.push(PollFd::new(&lifecycle.stop, PollFlags::IN));
                fds.len() - 1
            });
            if !awaiting {
                fds.push(self.link.poll_fd());
                if let Some(observations) = &self.observations {
                    fds.push(observations.poll_fd());
                }
            }
            let base = fds.len();
            for client in &self.clients {
                let interest = if client.readable() {
                    PollFlags::IN
                } else {
                    PollFlags::empty()
                };
                #[cfg(target_os = "linux")]
                let interest = if client.primary {
                    interest
                } else {
                    interest | PollFlags::RDHUP
                };
                fds.push(PollFd::new(
                    if client.read_done {
                        &client.writer
                    } else {
                        &client.reader
                    },
                    interest,
                ));
                fds.push(PollFd::new(
                    &client.writer,
                    if client.writable() {
                        PollFlags::OUT
                    } else {
                        PollFlags::empty()
                    },
                ));
            }
            let mut wait = if immediate {
                Some(Duration::ZERO)
            } else if awaiting || self.clients.iter().any(Client::awaiting_observation) {
                Some(Duration::from_millis(100))
            } else {
                None
            };
            if let Some(stop) = self.lifecycle.as_ref().and_then(Lifecycle::timeout) {
                wait = Some(wait.map_or(stop, |current| current.min(stop)));
            }
            let timeout = wait.map(|duration| Timespec {
                tv_sec: duration.as_secs() as i64,
                tv_nsec: duration.subsec_nanos().into(),
            });
            match poll(&mut fds, timeout.as_ref()) {
                Err(Errno::INTR) => continue,
                result => {
                    result?;
                }
            }
            immediate = false;
            let accept =
                self.listener.is_some() && accepting && fds[0].revents().contains(PollFlags::IN);
            let stopping = stop_index.is_some_and(|i| !fds[i].revents().is_empty());
            let ready: Vec<_> = fds[base..]
                .chunks_exact(2)
                .map(|pair| (pair[0].revents(), pair[1].revents()))
                .collect();
            drop(fds);
            if stopping && let Some(lifecycle) = &mut self.lifecycle {
                lifecycle.request()?;
            }
            for (client, (input, output)) in self.clients.iter_mut().zip(ready) {
                #[cfg(target_os = "linux")]
                if !client.primary && input.contains(PollFlags::RDHUP) {
                    client.disconnected = true;
                    continue;
                }
                let failed = PollFlags::ERR | PollFlags::NVAL | PollFlags::HUP;
                if output.intersects(failed) && !input.contains(PollFlags::IN)
                    || input.intersects(PollFlags::ERR | PollFlags::NVAL)
                {
                    client.disconnected = true;
                    continue;
                }
                if output.contains(PollFlags::OUT) && client.write().is_err() {
                    client.disconnected = true;
                    continue;
                }
                if client.readable()
                    && input.intersects(PollFlags::IN | failed)
                    && client.read().is_err()
                {
                    client.disconnected = true;
                    continue;
                }
                if client.awaiting_observation() {
                    client.deliver(Client::expire_observations);
                }
                if !client.disconnected {
                    match client.process(&mut self.next_token) {
                        Ok(more) => immediate |= more,
                        Err(_) => client.disconnected = true,
                    }
                }
            }
            if self.clients.iter().any(Client::shutdown_requested) {
                return self.finish(0);
            }
            self.prune();
            if primary && self.clients.is_empty() {
                return Ok(());
            }
            if accept && let Some(listener) = &self.listener {
                match listener.accept() {
                    Ok(file) => {
                        let client = if let Some(service) = self.http.as_mut() {
                            match service.accept(file) {
                                Ok(client) => Some(client),
                                Err(
                                    http::SetupError::Connection(_)
                                    | http::SetupError::StreamNumber(_),
                                ) => None,
                            }
                        } else {
                            file.try_clone()
                                .ok()
                                .map(|reader| Client::new(reader, file, false))
                        };
                        // Allocation and setup failures belong to the accepted socket.
                        if let Some(client) = client {
                            self.clients.push(client.with_idle(self.idle));
                        }
                    }
                    Err(AcceptError::NonLocal | AcceptError::Peer(_)) => {}
                    Err(AcceptError::Listener(e))
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionReset
                        ) => {}
                    Err(AcceptError::Listener(error)) => return Err(error.into()),
                }
            }
            if primary && self.clients[0].first {
                continue;
            }
            if self.pump_observations().is_err() {
                // The worker may be shutting down. Still drain execution data.
                self.observations = None;
                self.network = None;
            }
            // Drain even if a final write found the worker gone: data and
            // stream ends can still be in the opposite socket buffer.
            let done = match self.from_worker() {
                Ok(more) => {
                    immediate |= more;
                    false
                }
                Err(error) if disconnected(&error) => true,
                Err(error) => return Err(error.into()),
            };
            if done {
                let status = exit.recv().unwrap_or(125);
                return self.finish(status);
            }
            match self.to_worker() {
                Ok(more) => immediate |= more,
                Err(error) if disconnected(&error) => immediate = true,
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn prune(&mut self) {
        let mut changed = false;
        self.clients.retain_mut(|client| {
            if client.disconnected || client.closing && !client.writable() {
                self.cancel.extend(client.tokens());
                changed |= client.filter != 0;
                return false;
            }
            if std::mem::take(&mut client.changed) {
                client.generation = self.generation.next();
                changed = true;
            }
            true
        });
        if changed {
            self.generation = self.generation.next();
            self.filter = Some(
                self.clients
                    .iter()
                    .fold(0, |mask, client| mask | client.filter),
            );
        }
    }

    fn pump_observations(&mut self) -> io::Result<()> {
        let Some(link) = &mut self.observations else {
            return Ok(());
        };
        if link.flush()?
            && let Some(mask) = self.filter
            && link.filter(self.generation, mask)?
        {
            // Publish the generation before a subscription can be confirmed.
            // A delayed datagram keeps the generation in which it was denied.
            if let Some(network) = &self.network {
                let active =
                    super::observe::bit("network.denied").is_some_and(|bit| mask & bit != 0);
                let generation = if active {
                    self.generation
                } else {
                    SubscriptionGeneration::INACTIVE
                };
                network.store(generation.as_raw(), Ordering::Release);
            }
            self.filter = None;
        }
        for _ in 0..64 {
            let Some(notice) = link.try_observation()? else {
                break;
            };
            match notice {
                Notice::FilterApplied(generation) => {
                    for client in &mut self.clients {
                        client.deliver(|c| c.filter_applied(generation));
                    }
                }
                Notice::Record { generation, record } => {
                    if let Some(bit) = record
                        .get("event")
                        .and_then(|value| value.as_str())
                        .and_then(super::observe::bit)
                    {
                        for client in &mut self.clients {
                            client.deliver(|c| c.observe(generation, bit, &record));
                        }
                    }
                }
                Notice::Dropped { generation, count } => {
                    for client in &mut self.clients {
                        client.deliver(|c| c.missed(generation, count));
                    }
                }
            }
        }
        Ok(())
    }

    fn from_worker(&mut self) -> io::Result<bool> {
        let mut received = false;
        for _ in 0..64 {
            let Some(event) = self.link.try_recv()? else {
                break;
            };
            received = true;
            if matches!(
                event,
                Event::Started {
                    stream: WorkerToken::PRIMARY
                }
            ) && self.listener.is_some()
            {
                if let Some(lifecycle) = &mut self.lifecycle {
                    lifecycle.started()?;
                }
                continue;
            }
            let token = match &event {
                Event::Started { stream }
                | Event::Rejected { stream, .. }
                | Event::Data { stream, .. }
                | Event::Eof { stream, .. }
                | Event::Exit { stream, .. }
                | Event::Consumed { stream, .. }
                | Event::Network { stream, .. }
                | Event::Snapshot { stream, .. } => *stream,
            };
            if let Some(client) = self.clients.iter_mut().find(|client| client.owns(token)) {
                client.deliver(|c| c.event(token, event));
            }
        }
        if received {
            self.prune();
        }
        Ok(received)
    }

    fn to_worker(&mut self) -> io::Result<bool> {
        if !self.link.flush()? {
            return Ok(false);
        }
        if let Some(lifecycle) = &mut self.lifecycle {
            lifecycle.flush(&mut self.link)?;
        }
        while let Some(&stream) = self.cancel.front() {
            if !self.link.try_send(&Command::Cancel { stream })? {
                return Ok(false);
            }
            self.cancel.pop_front();
        }
        // Rotate the starting client even if the socket fills on the first send.
        if !self.clients.is_empty() {
            self.clients.rotate_left(1)
        }
        let mut more = false;
        for client in &mut self.clients {
            client.pump_input();
            for _ in 0..8 {
                let Some(command) = client.pending.front() else {
                    break;
                };
                if !self.link.try_send(command)? {
                    return Ok(false);
                }
                client.pending.pop_front();
            }
            more |= !client.pending.is_empty();
        }
        Ok(more)
    }

    fn finish(mut self, code: u8) -> ControlResult<()> {
        for client in &mut self.clients {
            client.deliver(|c| c.finish(code));
        }
        // A socket peer that has stopped reading cannot extend the guest's
        // lifetime indefinitely. The primary stream was drained with credits.
        let end = Instant::now() + Duration::from_secs(2);
        while !self.clients.is_empty() && Instant::now() < end {
            self.clients.retain(|c| !c.disconnected && c.writable());
            if self.clients.is_empty() {
                break;
            }
            let mut fds: Vec<_> = self
                .clients
                .iter()
                .map(|client| PollFd::new(&client.writer, PollFlags::OUT))
                .collect();
            match poll(
                &mut fds,
                Some(&Timespec {
                    tv_sec: 0,
                    tv_nsec: 100_000_000,
                }),
            ) {
                Err(Errno::INTR) => continue,
                result => {
                    result?;
                }
            }
            let ready: Vec<_> = fds.iter().map(|fd| !fd.revents().is_empty()).collect();
            drop(fds);
            for (client, ready) in self.clients.iter_mut().zip(ready) {
                if ready && client.write().is_err() {
                    client.disconnected = true;
                }
            }
            self.clients.retain(|client| !client.disconnected);
        }
        Ok(())
    }
}

fn disconnected(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
    )
}

#[cfg(test)]
mod test;
