mod files;
mod socket;
// Public stream numbers are local to a connection. The worker only sees
// launcher-assigned tokens and never interprets a client request ID.
use crate::control::ControlResult;
use crate::diagnostic::ensure;
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use super::bridge::network::NetworkKind;
use super::bridge::{self, Command, Event, WINDOW, WorkerToken};
use super::observe::{self, SubscriptionGeneration};
use super::wire::{self, ClientStreamId, ControlRequestId, Fd, Format, Message, Outcome};
use crate::diagnostic::Required as _;

use super::wire::MAX_ACTIVE;
const MAX_QUEUED: usize = 256 * 1024;
const MAX_RECORD_BYTES: usize = 32 * 1024;
const MAX_RECORDS: usize = 64;

// Bound read-ahead per connection, independently of the worker window.
// A blocked stdin must leave room for control messages and other streams.
const MAX_BUFFERED_INPUT: usize = 512 * 1024;

struct Execution {
    number: ClientStreamId,
    file: bool,
    sockets: Option<Box<socket::Sockets>>,
    request: Option<ControlRequestId>,
    input: usize,
    buffered: VecDeque<u8>,
    eof: bool,
    end_sent: bool,
    terminal: bool,
    output_closed: [bool; 2],
}

impl Execution {
    fn new(number: ClientStreamId, request: Option<ControlRequestId>) -> Self {
        Self {
            number,
            request,
            file: false,
            sockets: None,
            input: 0,
            buffered: VecDeque::new(),
            eof: false,
            end_sent: false,
            terminal: false,
            output_closed: [false; 2],
        }
    }
}

impl WorkerToken {
    fn checked_next(self) -> Option<Self> {
        self.as_raw().checked_add(1).map(Self::from_raw)
    }

    // File helpers can publish a token as a handle. Keep that sequence within
    // the wire limit without narrowing the private exec and inspect tokens.
    fn issue_resource_token(&mut self) -> Option<Self> {
        let token = *self;
        if token.as_raw() > wire::MAX_ID {
            return None;
        }
        *self = Self::from_raw(token.as_raw() + 1);
        Some(token)
    }
}

#[derive(Clone, Copy)]
enum Inspection {
    Snapshot,
    Processes,
    Network(NetworkKind),
}

struct Frame {
    bytes: Vec<u8>,
    offset: usize,
    credit: Option<(WorkerToken, u32)>,
    observation: bool,
}

pub(super) struct Client {
    pub reader: File,
    pub writer: File,
    pub primary: bool,
    idle: bool,
    shutdown: bool,
    pub first: bool,
    pub read_done: bool,
    pub closing: bool,
    pub disconnected: bool,
    pub pending: VecDeque<Command>,
    pub filter: u8,
    pub generation: SubscriptionGeneration,
    pub changed: bool,
    subscription_request: Option<(ControlRequestId, Instant)>,
    http_cancel: Option<Arc<AtomicBool>>,
    format: Format,
    next_stream: ClientStreamId,
    decoder: wire::Decoder,
    input: Vec<u8>,
    output: VecDeque<Frame>,
    queued: usize,
    records: usize,
    lost: u64,
    requests: BTreeMap<WorkerToken, (ControlRequestId, Instant, Inspection)>,
    sessions: BTreeMap<WorkerToken, Execution>,
    helpers: BTreeMap<WorkerToken, files::Helper>,
}

impl Client {
    pub fn new(reader: File, writer: File, primary: bool) -> Self {
        let mut sessions = BTreeMap::new();
        if primary {
            sessions.insert(
                WorkerToken::PRIMARY,
                Execution::new(ClientStreamId::PRIMARY, None),
            );
        }
        Self {
            reader,
            writer,
            primary,
            idle: false,
            shutdown: false,
            first: true,
            read_done: false,
            closing: false,
            disconnected: false,
            pending: VecDeque::new(),
            filter: 0,
            generation: SubscriptionGeneration::INACTIVE,
            changed: false,
            subscription_request: None,
            http_cancel: None,
            format: Format::Json,
            next_stream: ClientStreamId::FIRST,
            decoder: wire::Decoder::default(),
            input: Vec::new(),
            output: VecDeque::new(),
            queued: 0,
            records: 0,
            lost: 0,
            requests: BTreeMap::new(),
            sessions,
            helpers: BTreeMap::new(),
        }
    }

    pub fn with_idle(mut self, idle: bool) -> Self {
        self.idle = idle;
        if idle {
            self.sessions.remove(&WorkerToken::PRIMARY);
        }
        self
    }

    pub fn shutdown_requested(&self) -> bool {
        // Wait for accepted single replies. Ongoing streams have no future
        // controller after EOF and must not keep an idle guest alive.
        self.shutdown
            || (self.idle
                && self.primary
                && self.read_done
                && self.input.is_empty()
                && !self.awaiting_observation()
                && !self.helpers.values().any(files::Helper::awaiting_query)
                && self
                    .sessions
                    .values()
                    .all(|session| session.request.is_none() || session.sockets.is_some()))
    }

    // Private HTTP adapters issue a single request on each connection. A
    // cancellation wakes the poll loop independently of a blocked upload.
    pub fn http(socket: File, stream: ClientStreamId, cancel: Arc<AtomicBool>) -> io::Result<Self> {
        let mut client = Self::new(socket.try_clone()?, socket, false);
        client.next_stream = stream;
        client.format = Format::Cbor;
        client.http_cancel = Some(cancel);
        Ok(client)
    }

    pub fn tokens(&self) -> impl Iterator<Item = WorkerToken> + '_ {
        self.sessions
            .keys()
            .copied()
            .filter(|&key| key != WorkerToken::PRIMARY)
            .chain(self.helpers.keys().copied())
    }

    pub fn owns(&self, token: WorkerToken) -> bool {
        self.sessions.contains_key(&token)
            || self.requests.contains_key(&token)
            || self.helpers.contains_key(&token)
    }

    fn can_process(&self) -> bool {
        !self.closing
            && self.subscription_request.is_none()
            && self.pending.len() < 32
            && self.queued < MAX_QUEUED
            && self.output.len() < 512
            && self
                .sessions
                .values()
                .map(|s| s.buffered.len())
                .sum::<usize>()
                < MAX_BUFFERED_INPUT
    }

    pub fn readable(&self) -> bool {
        !self.read_done && self.input.len() < wire::MAX_FRAME && self.can_process()
    }

    pub fn pump_input(&mut self) {
        for (&stream, session) in &mut self.sessions {
            while session.input < WINDOW && !session.buffered.is_empty() {
                let n = (WINDOW - session.input)
                    .min(bridge::CHUNK)
                    .min(session.buffered.len());
                let bytes = session.buffered.drain(..n).collect();
                session.input += n;
                self.pending.push_back(Command::Data { stream, bytes });
            }
            if session.buffered.is_empty() {
                if session.buffered.capacity() > bridge::CHUNK * 2 {
                    session.buffered = VecDeque::new();
                }
                if session.eof && !session.end_sent {
                    session.end_sent = true;
                    self.pending.push_back(Command::Eof { stream });
                }
            }
        }
    }

    pub fn writable(&self) -> bool {
        !self.output.is_empty()
    }

    fn queue(&mut self, message: Message) -> ControlResult<()> {
        let observation = matches!(message, Message::Event { .. } | Message::Dropped { .. });
        let bytes = wire::encode(self.format, message)?;
        self.queued += bytes.len();
        self.records += usize::from(observation);
        self.output.push_back(Frame {
            bytes,
            offset: 0,
            credit: None,
            observation,
        });
        Ok(())
    }

    fn error(
        &mut self,
        id: Option<ControlRequestId>,
        code: i32,
        message: &str,
    ) -> ControlResult<()> {
        self.queue(Message::Error {
            id,
            code,
            message: message.into(),
        })
    }

    pub fn read(&mut self) -> io::Result<()> {
        let mut buf = [0; bridge::CHUNK];
        let limit = buf.len().min(wire::MAX_FRAME - self.input.len());
        match self.reader.read(&mut buf[..limit]) {
            Ok(0) if self.primary && !self.first => {
                // A finite request pipe can close before the command emits
                // any output. The opposite direction stays open for results.
                self.read_done = true;
            }
            Ok(0) => {
                self.disconnected = true;
            }
            Ok(n) => self.input.extend_from_slice(&buf[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }

    pub fn write(&mut self) -> ControlResult<()> {
        if let Some(front) = self.output.front_mut() {
            // stdio may be a blocking pipe owned by the caller. Only write
            // after poll and keep the write within the POSIX atomic minimum.
            let data = &front.bytes[front.offset..];
            let len = if self.primary {
                data.len().min(512)
            } else {
                data.len()
            };
            match self.writer.write(&data[..len]) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                Ok(n) => {
                    front.offset += n;
                    self.queued -= n;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            }
            if front.offset == front.bytes.len() {
                if let Some((stream, bytes)) = front.credit
                    && self.sessions.contains_key(&stream)
                {
                    self.pending.push_back(Command::Credit { stream, bytes });
                }
                self.records -= usize::from(front.observation);
                self.output.pop_front();
            }
        }
        self.report_loss()
    }

    // A bounded number of requests per pass keeps other clients responsive.
    pub fn process(&mut self, next_token: &mut WorkerToken) -> ControlResult<bool> {
        if self
            .http_cancel
            .as_ref()
            .is_some_and(|c| c.swap(false, Ordering::AcqRel))
            && let Some(session) = self.sessions.values().next()
        {
            self.request(
                Message::Cancel {
                    stream: session.number,
                },
                next_token,
            )?;
        }
        for _ in 0..16 {
            if self.input.is_empty() {
                if self.read_done {
                    for session in self.sessions.values_mut() {
                        session.eof = true;
                    }
                }
                return Ok(false);
            }
            if !self.can_process() {
                return Ok(false);
            }
            let (message, n) = match self.decoder.decode_frame(self.format, &self.input) {
                Ok(Some(value)) => value,
                Ok(None) if !self.read_done && self.input.len() < wire::MAX_FRAME => {
                    return Ok(false);
                }
                Err(err) => {
                    // Never interpret the body of an HTTP request sent
                    // to a direct control socket as a new first request.
                    let first = std::mem::take(&mut self.first);
                    if err.reply {
                        self.error(err.id, err.code, &err.message)?;
                    }
                    if !(first && err.code == -32700)
                        && let Some(n) = err.consumed
                    {
                        self.input.drain(..n);
                        continue;
                    }
                    self.closing = true;
                    return Ok(false);
                }
                Ok(None) => {
                    self.error(None, -32700, "Invalid or oversized control message")?;
                    self.closing = true;
                    return Ok(false);
                }
            };
            self.input.drain(..n);
            self.request(message, next_token)?;
            if self.shutdown {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn request(&mut self, message: Message, next_token: &mut WorkerToken) -> ControlResult<()> {
        let first = std::mem::take(&mut self.first);
        let Some(message) = self.socket_input(message)? else {
            return Ok(());
        };
        let mut sockets = None;
        let message = match message {
            Message::SocketOpen {
                id,
                action,
                kind,
                address,
            } => {
                let (state, argv) = socket::Sockets::start(action, kind, address);
                sockets = Some(state);
                Message::Exec {
                    id,
                    argv,
                    tty: None,
                    options: Default::default(),
                }
            }
            other => other,
        };
        // Dispatch through the regular guest child supervisor. Only Linux
        // inside the guest opens the path, under the same credentials as exec.
        let (message, file) = match message {
            Message::File { id, path, action } => {
                let (argv, write) = files::path_command(action, path);
                (
                    Message::Exec {
                        id,
                        argv,
                        tty: None,
                        options: Default::default(),
                    },
                    Some(write),
                )
            }
            other => (other, None),
        };
        if let Message::Exec { id, .. }
        | Message::Inspect { id }
        | Message::Resource { id, .. }
        | Message::Shutdown { id }
        | Message::Subscribe { id, .. }
        | Message::Unsubscribe { id }
        | Message::Hello { id, .. } = &message
            && (self.sessions.values().any(|s| s.request == Some(*id))
                || self.requests.values().any(|(i, _, _)| i == id)
                || self.helpers.values().any(|h| h.id() == Some(*id)))
        {
            return self.error(Some(*id), -32600, "Request ID still in use");
        }
        match message {
            Message::Hello { id, accept } => {
                if !first {
                    return self.error(Some(id), -32600, "hello must be the first request");
                }
                let format = accept.iter().find_map(|s| match s.as_str() {
                    "ndjson" => Some(Format::Json),
                    "cbor-seq" => Some(Format::Cbor),
                    _ => None,
                });
                if let Some(format) = format {
                    self.queue(Message::Selected { id, format })?;
                    self.format = format;
                } else {
                    self.error(Some(id), -32602, "No supported control format")?;
                    self.closing = true;
                }
            }
            Message::Resource { id, op } => return self.resource(id, op, next_token),
            Message::Shutdown { id } => {
                if !self.idle {
                    return self.error(Some(id), -32001, "Shutdown requires an idle guest");
                }
                self.shutdown = true;
                self.queue(Message::ShuttingDown { id })?;
            }
            Message::Exec { id, .. } | Message::Inspect { id } => {
                if self.sessions.len() + self.requests.len() + self.helpers.len() >= MAX_ACTIVE {
                    return self.error(Some(id), -32000, "Too many active requests");
                }
                let stream = *next_token;
                let Some(next) = stream.checked_next() else {
                    return self.error(Some(id), -32000, "Control token space exhausted");
                };
                if let Message::Exec {
                    argv, tty, options, ..
                } = message
                {
                    if !options.valid(&argv) {
                        return self.error(Some(id), -32602, "Invalid command arguments");
                    }
                    let Some(number) = self.next_stream.issue() else {
                        return self.error(Some(id), -32000, "Control stream space exhausted");
                    };
                    let mut session = Execution::new(number, Some(id));
                    session.sockets = sockets;
                    session.file = file.is_some();
                    session.eof = file == Some(false);
                    session.terminal = tty.is_some();
                    self.sessions.insert(stream, session);
                    self.pending.push_back(Command::Exec {
                        stream,
                        argv,
                        tty,
                        options,
                    });
                } else {
                    self.requests
                        .insert(stream, (id, Instant::now(), Inspection::Snapshot));
                    self.pending.push_back(Command::Inspect { stream });
                }
                *next_token = next;
            }
            Message::Subscribe { id, events } => {
                let mut filter = if events.is_empty() { u8::MAX } else { 0 };
                for name in events {
                    let Some(bit) = observe::bit(&name) else {
                        return self.error(Some(id), -32602, "Unknown event name");
                    };
                    filter |= bit;
                }
                self.filter = filter;
                self.changed = true;
                self.subscription_request = Some((id, Instant::now()));
            }
            Message::Unsubscribe { id } => {
                self.filter = 0;
                self.changed = true;
                self.subscription_request = Some((id, Instant::now()));
            }
            Message::Data {
                stream,
                fd: Fd::Stdin,
                ..
            }
            | Message::Eof {
                stream,
                fd: Fd::Stdin,
            }
            | Message::Cancel { stream }
            | Message::Resize { stream, .. } => {
                let Some((&key, exec)) = self
                    .sessions
                    .iter_mut()
                    .find(|(_, s)| s.number == stream && s.request.is_none())
                else {
                    // Input or EOF can arrive after a command exits.
                    return Ok(());
                };
                let command = match message {
                    Message::Data { bytes, .. } if !exec.eof && !bytes.is_empty() => {
                        exec.buffered.extend(bytes);
                        return Ok(());
                    }
                    Message::Eof { .. } if !exec.eof => {
                        exec.eof = true;
                        return Ok(());
                    }
                    Message::Cancel { .. } if key != WorkerToken::PRIMARY => {
                        exec.buffered.clear();
                        exec.eof = true;
                        exec.end_sent = true;
                        Command::Cancel { stream: key }
                    }
                    Message::Resize { size, .. } if exec.terminal => {
                        Command::Resize { stream: key, size }
                    }
                    _ => return Ok(()),
                };
                self.pending.push_back(command);
            }
            _ => {
                self.error(None, -32600, "Expected a client request or notification")?;
                self.closing = true;
            }
        }
        Ok(())
    }

    pub fn awaiting_observation(&self) -> bool {
        !self.requests.is_empty() || self.subscription_request.is_some()
    }

    pub fn expire_observations(&mut self) -> ControlResult<()> {
        let timeout = Duration::from_secs(2);
        if let Some((id, started)) = self.subscription_request
            && started.elapsed() >= timeout
        {
            self.subscription_request = None;
            self.filter = 0;
            self.changed = true;
            self.error(Some(id), -32002, "Guest subscription timed out")?;
        }
        // Stream tokens are monotonic. Remove the oldest first, and ignore
        // late replies through the same ownership check as disconnected clients.
        while let Some((&token, &(id, started, _))) = self.requests.first_key_value() {
            if started.elapsed() < timeout {
                break;
            }
            self.requests.remove(&token);
            self.pending.retain(
                |command| !matches!(command, Command::Inspect { stream } | Command::Network { stream, .. } if *stream == token),
            );
            self.error(Some(id), -32002, "Guest inspection timed out")?;
        }
        Ok(())
    }

    pub fn event(&mut self, token: WorkerToken, event: Event) -> ControlResult<()> {
        if self.helpers.contains_key(&token) {
            return self.helper_event(token, event);
        }
        if let Some((id, _, inspection)) = self.requests.remove(&token) {
            return match (inspection, event) {
                (Inspection::Processes, Event::Snapshot { snapshot, .. }) => {
                    self.queue(Message::Outcome {
                        id,
                        value: Outcome::Processes(snapshot.processes),
                    })
                }
                (Inspection::Snapshot, Event::Snapshot { snapshot, .. }) => {
                    self.queue(Message::Snapshot { id, snapshot })
                }
                (Inspection::Network(kind), Event::Network { report, .. }) => {
                    let value = match report {
                        Ok(report) if report.kind() == kind => Outcome::Network(report),
                        Ok(_) => return self.error(Some(id), -32001, "Unexpected network reply"),
                        Err(errno) => Outcome::Status(errno),
                    };
                    self.queue(Message::Outcome { id, value })
                }
                (_, Event::Rejected { message, .. }) => self.error(Some(id), -32001, &message),
                _ => self.error(Some(id), -32001, "Unexpected guest inspection reply"),
            };
        }
        if self
            .sessions
            .get(&token)
            .is_some_and(|s| s.sockets.is_some())
        {
            return self.socket_event(token, event);
        }
        let session = self
            .sessions
            .get_mut(&token)
            .or_invariant("Unknown control token")?;
        let stream = session.number;
        let fd = |stderr| if stderr { Fd::Stderr } else { Fd::Stdout };
        match event {
            Event::Started { .. } => {
                let id = session.request.take().or_invariant("Unexpected start")?;
                self.queue(Message::Started { id, stream })
            }
            Event::Rejected { message, .. } => {
                let id = session
                    .request
                    .take()
                    .or_invariant("Unexpected rejection")?;
                self.sessions.remove(&token);
                self.error(Some(id), -32001, &message)
            }
            Event::Data { stderr, bytes, .. } => {
                let len = bytes.len() as u32;
                self.queue(Message::Data {
                    stream,
                    fd: fd(stderr),
                    bytes,
                })?;
                self.output
                    .back_mut()
                    .or_invariant("Missing output frame")?
                    .credit = Some((token, len));
                Ok(())
            }
            Event::Eof { stderr, .. } => {
                session.output_closed[usize::from(stderr)] = true;
                self.queue(Message::Eof {
                    stream,
                    fd: fd(stderr),
                })?;
                if token == WorkerToken::PRIMARY {
                    // Zero-byte credit acknowledges a primary EOF once the
                    // controller's pipe has accepted it and all preceding data.
                    self.output
                        .back_mut()
                        .or_invariant("Missing EOF frame")?
                        .credit = Some((WorkerToken::PRIMARY, 0));
                }
                Ok(())
            }
            Event::Exit { code, signal, .. } => {
                let file = session.file;
                self.sessions.remove(&token);
                if !file {
                    self.queue(Message::Exit {
                        stream,
                        code,
                        signal,
                    })
                } else if signal.is_some() || code == 255 {
                    self.queue(Message::Failed {
                        stream,
                        message: "Guest file operation interrupted".into(),
                    })
                } else {
                    self.queue(Message::FileDone {
                        stream,
                        errno: code,
                    })
                }
            }
            Event::Consumed { bytes, .. } => {
                ensure!(session.input >= bytes as usize, "Unexpected input credit");
                session.input -= bytes as usize;
                Ok(())
            }
            Event::Snapshot { .. } | Event::Network { .. } => {
                self.error(None, -32001, "Unexpected guest inspection reply")
            }
        }
    }

    pub fn filter_applied(&mut self, generation: SubscriptionGeneration) -> ControlResult<()> {
        // The launcher can combine several clients' changes into one filter.
        if generation >= self.generation
            && let Some((id, _)) = self.subscription_request.take()
        {
            self.queue(Message::Subscription {
                id,
                subscribed: self.filter != 0,
            })?;
        }
        Ok(())
    }

    pub fn observe(
        &mut self,
        generation: SubscriptionGeneration,
        bit: u8,
        record: &serde_json::Value,
    ) -> ControlResult<()> {
        if self.filter & bit == 0 || generation < self.generation {
            return Ok(());
        }
        if self.queued >= MAX_RECORD_BYTES || self.records >= MAX_RECORDS {
            self.lost = self.lost.saturating_add(1);
            return Ok(());
        }
        self.report_loss()?;
        self.queue(Message::Event {
            record: record.clone(),
        })
    }

    pub fn missed(&mut self, generation: SubscriptionGeneration, count: u64) -> ControlResult<()> {
        if self.filter != 0 && generation >= self.generation {
            self.lost = self.lost.saturating_add(count);
        }
        self.report_loss()
    }
    fn report_loss(&mut self) -> ControlResult<()> {
        if self.lost > 0 && self.queued < MAX_RECORD_BYTES && self.records < MAX_RECORDS {
            let count = std::mem::take(&mut self.lost);
            self.queue(Message::Dropped { count })?;
        }
        Ok(())
    }

    pub fn finish(&mut self, code: u8) -> ControlResult<()> {
        if let Some((id, _)) = self.subscription_request.take() {
            self.error(Some(id), -32002, "Guest exited before subscription change")?;
        }
        for (key, session) in std::mem::take(&mut self.sessions) {
            if let Some(id) = session.request {
                self.error(Some(id), -32002, "Guest exited before execution started")?;
            } else if let Some(mut sockets) = session.sockets {
                sockets.failed(self, session.number)?;
            } else if key == WorkerToken::PRIMARY && !self.first && !self.closing {
                // Boot or exec can fail before the guest attaches its pipes.
                for (closed, fd) in session
                    .output_closed
                    .into_iter()
                    .zip([Fd::Stdout, Fd::Stderr])
                {
                    if !closed {
                        self.queue(Message::Eof {
                            stream: ClientStreamId::PRIMARY,
                            fd,
                        })?;
                    }
                }
            } else if key != WorkerToken::PRIMARY {
                self.queue(Message::Failed {
                    stream: session.number,
                    message: "Guest exited".into(),
                })?;
            }
        }
        for helper in std::mem::take(&mut self.helpers).into_values() {
            if let Some(id) = helper.id() {
                self.error(Some(id), -32002, "Guest exited")?;
            }
        }
        for (id, _, _) in std::mem::take(&mut self.requests).into_values() {
            self.error(Some(id), -32002, "Guest exited")?;
        }
        if self.primary && !self.idle && !self.first && !self.closing {
            self.queue(Message::Exit {
                stream: ClientStreamId::PRIMARY,
                code,
                signal: None,
            })?;
        }
        self.closing = true;
        Ok(())
    }
}

#[cfg(test)]
mod test;
