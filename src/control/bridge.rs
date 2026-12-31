// Private launcher/worker messages. Only the launcher speaks the public protocol.
use super::observe::{Observer, SubscriptionGeneration};
use rustix::event::PollFd;
use std::io;
use std::rc::Rc;

#[cfg(test)]
mod decode;
pub(crate) mod network;
mod protocol;
mod snapshot;
pub(super) mod socket;
use protocol::{CAPACITY, HEADER, event, fixed, invalid};
pub(crate) use protocol::{
    CHUNK, Command, ExecOptions, FILE_HELPER, MAX_ARG_BYTES, MAX_ARGS, MAX_CHILDREN, NetworkQuery,
    Size, WINDOW, WorkerToken,
};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Network {
        stream: WorkerToken,
        report: Result<network::NetworkReport, u8>,
    },
    Snapshot {
        stream: WorkerToken,
        snapshot: Snapshot,
    },
    Started {
        stream: WorkerToken,
    },
    Rejected {
        stream: WorkerToken,
        message: String,
    },
    Data {
        stream: WorkerToken,
        stderr: bool,
        bytes: Vec<u8>,
    },
    Eof {
        stream: WorkerToken,
        stderr: bool,
    },
    Exit {
        stream: WorkerToken,
        code: u8,
        signal: Option<u8>,
    },
    // Return input credit when bytes leave the worker's input queue.
    Consumed {
        stream: WorkerToken,
        bytes: u32,
    },
}

use crate::host::channel::FramedChannel;
use rustix::event::PollFlags;
use std::os::fd::{AsFd, BorrowedFd};

// The endpoints are created together and never exposed to clients. Both sides
// are nonblocking. A short write transfers ownership of just that one frame.
struct Link {
    channel: FramedChannel<CAPACITY>,
    buffer: Box<[u8; CAPACITY]>,
    blocked: bool,
}
// The machine relays the descriptor as a raw serial stream. Only the
// protocol tests emulate a worker on this side of the link.
pub(crate) struct Worker(Link);
pub(super) struct Launcher(Link);

impl AsFd for Worker {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.channel.as_fd()
    }
}

pub(super) fn pair() -> io::Result<(Launcher, Worker)> {
    let (a, b) = FramedChannel::pair()?;
    Ok((Launcher(Link::new(a)), Worker(Link::new(b))))
}

impl Link {
    fn new(channel: FramedChannel<CAPACITY>) -> Self {
        Self {
            channel,
            buffer: Box::new([0; CAPACITY]),
            blocked: false,
        }
    }
    fn poll_fd(&self) -> PollFd<'_> {
        let mut events = PollFlags::IN;
        if self.blocked || self.channel.has_pending() {
            events |= PollFlags::OUT;
        }
        PollFd::new(&self.channel, events)
    }
    fn send(&mut self, tag: u8, token: WorkerToken, payload: &[u8]) -> io::Result<bool> {
        self.send_frame(tag, token.as_raw(), payload)
    }
    fn send_frame(&mut self, tag: u8, identifier: u64, payload: &[u8]) -> io::Result<bool> {
        let accepted = self
            .channel
            .try_send([&[tag], &identifier.to_le_bytes(), payload])?;
        self.blocked = !accepted;
        Ok(accepted)
    }
    fn receive(&mut self) -> io::Result<Option<(u8, u64, &[u8])>> {
        let Some(frame) = self.channel.try_receive(&mut self.buffer)? else {
            return Ok(None);
        };
        if frame.len() < HEADER {
            return Err(invalid());
        }
        Ok(Some((
            frame[0],
            u64::from_le_bytes(fixed(&frame[1..HEADER])?),
            &frame[HEADER..],
        )))
    }
}

impl Size {
    fn bytes(self) -> [u8; 4] {
        let [a, b] = self.rows.to_le_bytes();
        let [c, d] = self.cols.to_le_bytes();
        [a, b, c, d]
    }
}

pub(super) enum Notice {
    FilterApplied(SubscriptionGeneration),
    Record {
        generation: SubscriptionGeneration,
        record: serde_json::Value,
    },
    Dropped {
        generation: SubscriptionGeneration,
        count: u64,
    },
}
impl Launcher {
    pub(super) fn filter(
        &mut self,
        generation: SubscriptionGeneration,
        mask: u8,
    ) -> io::Result<bool> {
        let Self(link) = self;
        link.send_frame(9, generation.as_raw(), &[mask])
    }

    pub(super) fn poll_fd(&self) -> PollFd<'_> {
        self.0.poll_fd()
    }
    pub(super) fn flush(&mut self) -> io::Result<bool> {
        self.0.channel.flush_pending()
    }
    pub(super) fn try_send(&mut self, message: &Command) -> io::Result<bool> {
        let Self(link) = self;
        match message {
            Command::StopPrimary { force } => {
                link.send(9, WorkerToken::PRIMARY, &[u8::from(*force)])
            }
            Command::Inspect { stream } => link.send(8, *stream, &[]),
            Command::Network { stream, query } => link.send(10, *stream, &query.encode()),
            Command::Exec {
                stream,
                argv,
                tty,
                options,
            } => {
                if !options.valid(argv) {
                    return Err(invalid());
                }
                let mut payload = Vec::new();
                if let Some(size) = tty {
                    payload.extend(size.bytes())
                }
                if let Some(dir) = &options.cwd {
                    payload.extend_from_slice(dir.as_bytes());
                }
                payload.push(0);
                for (key, value) in &options.env {
                    payload.extend_from_slice(key.as_bytes());
                    payload.push(b'=');
                    payload.extend_from_slice(value.as_bytes());
                    payload.push(0);
                }
                payload.push(0);
                for arg in argv {
                    payload.extend(arg);
                    payload.push(0);
                }
                link.send(if tty.is_some() { 2 } else { 1 }, *stream, &payload)
            }
            Command::Data { stream, bytes } => link.send(3, *stream, bytes),
            Command::Eof { stream } => link.send(4, *stream, &[]),
            Command::Cancel { stream } => link.send(5, *stream, &[]),
            Command::Resize { stream, size } => link.send(6, *stream, &size.bytes()),
            Command::Credit { stream, bytes } => link.send(7, *stream, &bytes.to_le_bytes()),
        }
    }
    pub(super) fn try_observation(&mut self) -> io::Result<Option<Notice>> {
        let Some((tag, raw_generation, payload)) = self.0.receive()? else {
            return Ok(None);
        };
        let generation = SubscriptionGeneration::from_raw(raw_generation);
        match tag {
            10 => {
                return Ok(Some(Notice::Record {
                    generation,
                    record: serde_json::from_slice(payload)?,
                }));
            }
            11 => {
                return Ok(Some(Notice::Dropped {
                    generation,
                    count: u64::from_le_bytes(fixed(payload)?),
                }));
            }
            12 if payload.is_empty() => return Ok(Some(Notice::FilterApplied(generation))),
            _ => Err(invalid()),
        }
    }
    pub(super) fn try_recv(&mut self) -> io::Result<Option<Event>> {
        let Self(link) = self;
        let Some((tag, raw_token, payload)) = link.receive()? else {
            return Ok(None);
        };
        let stream = WorkerToken::from_raw(raw_token);
        Ok(Some(match tag {
            event::NETWORK => match network::decode(payload) {
                Some(report) => Event::Network { stream, report },
                None => Event::Rejected {
                    stream,
                    message: "Invalid guest network reply".into(),
                },
            },
            event::SNAPSHOT => match snapshot::decode(payload) {
                Some(snapshot) => Event::Snapshot { stream, snapshot },
                None => Event::Rejected {
                    stream,
                    message: "Invalid guest snapshot".into(),
                },
            },
            event::STARTED if payload.is_empty() => Event::Started { stream },
            event::REJECTED => Event::Rejected {
                stream,
                message: String::from_utf8(payload.to_vec()).map_err(|_| invalid())?,
            },
            event::STDOUT | event::STDERR if payload.len() <= CHUNK => Event::Data {
                stream,
                stderr: tag == event::STDERR,
                bytes: payload.to_vec(),
            },
            event::OUT_END | event::ERR_END if payload.is_empty() => Event::Eof {
                stream,
                stderr: tag == event::ERR_END,
            },
            event::EXIT => {
                let [code, sig] = fixed(payload)?;
                Event::Exit {
                    stream,
                    code,
                    signal: (sig != 0).then_some(sig),
                }
            }
            event::CONSUMED => Event::Consumed {
                stream,
                bytes: u32::from_le_bytes(fixed(payload)?),
            },
            _ => return Err(invalid()),
        }))
    }
}

// The private observation channel ends in the virtual CPU, not in the
// guest. Guest-originated frames cannot acknowledge or fabricate a filter.
pub(crate) struct EventChannel {
    link: Link,
    pub(crate) observer: Rc<Observer>,
}

impl EventChannel {
    pub(crate) fn new(file: std::fs::File) -> Self {
        Self {
            link: Link::new(file.into()),
            observer: Rc::default(),
        }
    }

    pub(crate) fn poll_fd(&self) -> PollFd<'_> {
        self.link.poll_fd()
    }

    pub(crate) fn service(&mut self) -> io::Result<()> {
        if !self.link.channel.flush_pending()? {
            return Ok(());
        }
        if !self.observer.confirming()
            && let Some((tag, generation, payload)) = self.link.receive()?
        {
            let (9, [mask]) = (tag, payload) else {
                return Err(invalid());
            };
            self.observer
                .subscribe(SubscriptionGeneration::from_raw(generation), *mask);
        }
        self.observer
            .flush(|tag, generation, data| self.link.send_frame(tag, generation.as_raw(), data))
    }
}

#[cfg(test)]
impl Worker {
    pub(crate) fn flush(&mut self) -> io::Result<bool> {
        self.0.channel.flush_pending()
    }
    pub(crate) fn try_recv(&mut self) -> io::Result<Option<Command>> {
        let Self(link) = self;
        let Some((tag, raw_token, payload)) = link.receive()? else {
            return Ok(None);
        };
        decode::decode(tag, WorkerToken::from_raw(raw_token), payload).map(Some)
    }
    pub(crate) fn try_send(&mut self, message: &Event) -> io::Result<bool> {
        let Self(link) = self;
        match message {
            Event::Snapshot { .. } | Event::Network { .. } => Err(invalid()),
            Event::Started { stream } => link.send(event::STARTED, *stream, &[]),
            Event::Rejected { stream, message } => {
                link.send(event::REJECTED, *stream, message.as_bytes())
            }
            Event::Data {
                stream,
                stderr,
                bytes,
            } => link.send(
                if *stderr {
                    event::STDERR
                } else {
                    event::STDOUT
                },
                *stream,
                bytes,
            ),
            Event::Eof { stream, stderr } => link.send(
                if *stderr {
                    event::ERR_END
                } else {
                    event::OUT_END
                },
                *stream,
                &[],
            ),
            Event::Exit {
                stream,
                code,
                signal,
            } => link.send(event::EXIT, *stream, &[*code, signal.unwrap_or(0)]),
            Event::Consumed { stream, bytes } => {
                link.send(event::CONSUMED, *stream, &bytes.to_le_bytes())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    pub(crate) memory_limit: Option<u64>,
    pub(crate) memory_used: Option<u64>,
    pub(crate) processes: Vec<ProcessInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessInfo {
    pub(crate) pid: u64,
    pub(crate) name: String,
    pub(crate) state: String,
}
