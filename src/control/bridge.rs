// Private launcher/worker messages. Only the launcher speaks the public protocol.
use super::observe::Observer;
use rustix::event::PollFd;
use std::io;
use std::rc::Rc;

pub(crate) const CHUNK: usize = 16 * 1024;
pub(crate) const WINDOW: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Size {
    pub rows: u16,
    pub cols: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Inspect {
        stream: u64,
    },
    Exec {
        stream: u64,
        argv: Vec<Vec<u8>>,
        tty: Option<Size>,
    },
    Data {
        stream: u64,
        bytes: Vec<u8>,
    },
    Eof {
        stream: u64,
    },
    Cancel {
        stream: u64,
    },
    Resize {
        stream: u64,
        size: Size,
    },
    // Return output credit after the launcher has drained bytes to the client.
    Credit {
        stream: u64,
        bytes: u32,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Snapshot {
        stream: u64,
        snapshot: Snapshot,
    },
    Started {
        stream: u64,
    },
    Rejected {
        stream: u64,
        message: String,
    },
    Data {
        stream: u64,
        stderr: bool,
        bytes: Vec<u8>,
    },
    Eof {
        stream: u64,
        stderr: bool,
    },
    Exit {
        stream: u64,
        code: u8,
        signal: Option<u8>,
    },
    // Return input credit when bytes leave the worker's input queue.
    Consumed {
        stream: u64,
        bytes: u32,
    },
}

use crate::host::channel::FramedChannel;
use rustix::event::PollFlags;
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};

const CAPACITY: usize = 50 * 1024;
const HEADER: usize = 9;
pub(crate) const MAX_ARGS: usize = 256;
pub(crate) const MAX_ARG_BYTES: usize = 48 * 1024;

// The endpoints are created together and never exposed to clients. Both sides
// are nonblocking. A short write transfers ownership of just that one frame.
struct Link {
    channel: FramedChannel<CAPACITY>,
    buffer: Box<[u8; CAPACITY]>,
    blocked: bool,
}
pub(crate) struct Worker(Link, bool, Rc<Observer>);
pub(super) struct Launcher(Link);

impl Worker {
    pub(crate) fn stdio(&self) -> bool {
        self.1
    }
    pub(crate) fn from_file(socket: File, stdio: bool) -> Self {
        Self(Link::new(socket.into()), stdio, Rc::default())
    }
}

impl AsFd for Worker {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.channel.as_fd()
    }
}

pub(super) fn pair() -> io::Result<(Launcher, Worker)> {
    let (a, b) = FramedChannel::pair()?;
    Ok((
        Launcher(Link::new(a)),
        Worker(Link::new(b), false, Rc::default()),
    ))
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
    fn send(&mut self, tag: u8, stream: u64, payload: &[u8]) -> io::Result<bool> {
        let accepted = self
            .channel
            .try_send([&[tag], &stream.to_le_bytes(), payload])?;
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

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid internal execution message",
    )
}
fn fixed<const N: usize>(bytes: &[u8]) -> io::Result<[u8; N]> {
    bytes.try_into().map_err(|_| invalid())
}
impl Size {
    fn bytes(self) -> [u8; 4] {
        let [a, b] = self.rows.to_le_bytes();
        let [c, d] = self.cols.to_le_bytes();
        [a, b, c, d]
    }
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let [a, b, c, d] = fixed(bytes)?;
        let size = Self {
            rows: u16::from_le_bytes([a, b]),
            cols: u16::from_le_bytes([c, d]),
        };
        if size.rows == 0 || size.cols == 0 {
            return Err(invalid());
        }
        Ok(size)
    }
}

pub(crate) fn valid_args(argv: &[Vec<u8>]) -> bool {
    !argv.is_empty()
        && !argv[0].is_empty()
        && argv.len() <= MAX_ARGS
        && argv.iter().all(|arg| !arg.contains(&0))
        && argv.iter().map(|arg| arg.len() + 4).sum::<usize>() <= MAX_ARG_BYTES
}

pub(super) enum Notice {
    Execution(Event),
    FilterApplied(u64),
    Record {
        generation: u64,
        record: serde_json::Value,
    },
    Dropped {
        generation: u64,
        count: u64,
    },
}
impl Launcher {
    pub(super) fn filter(&mut self, generation: u64, mask: u8) -> io::Result<bool> {
        self.0.send(9, generation, &[mask])
    }

    pub(super) fn poll_fd(&self) -> PollFd<'_> {
        self.0.poll_fd()
    }
    pub(super) fn flush(&mut self) -> io::Result<bool> {
        self.0.channel.flush_pending()
    }
    pub(super) fn try_send(&mut self, message: &Command) -> io::Result<bool> {
        match message {
            Command::Inspect { stream } => self.0.send(8, *stream, &[]),
            Command::Exec { stream, argv, tty } => {
                if !valid_args(argv) {
                    return Err(invalid());
                }
                let mut payload = Vec::new();
                if let Some(size) = tty {
                    payload.extend(size.bytes())
                }
                for arg in argv {
                    payload.extend(arg);
                    payload.push(0);
                }
                self.0
                    .send(if tty.is_some() { 2 } else { 1 }, *stream, &payload)
            }
            Command::Data { stream, bytes } => self.0.send(3, *stream, bytes),
            Command::Eof { stream } => self.0.send(4, *stream, &[]),
            Command::Cancel { stream } => self.0.send(5, *stream, &[]),
            Command::Resize { stream, size } => self.0.send(6, *stream, &size.bytes()),
            Command::Credit { stream, bytes } => self.0.send(7, *stream, &bytes.to_le_bytes()),
        }
    }
    pub(super) fn try_recv(&mut self) -> io::Result<Option<Notice>> {
        let Some((tag, stream, payload)) = self.0.receive()? else {
            return Ok(None);
        };
        match tag {
            10 => {
                return Ok(Some(Notice::Record {
                    generation: stream,
                    record: serde_json::from_slice(payload)?,
                }));
            }
            11 => {
                return Ok(Some(Notice::Dropped {
                    generation: stream,
                    count: u64::from_le_bytes(fixed(payload)?),
                }));
            }
            12 if payload.is_empty() => return Ok(Some(Notice::FilterApplied(stream))),
            _ => {}
        }
        Ok(Some(Notice::Execution(match tag {
            9 => Event::Snapshot {
                stream,
                snapshot: serde_json::from_slice(payload)?,
            },
            1 if payload.is_empty() => Event::Started { stream },
            2 => Event::Rejected {
                stream,
                message: String::from_utf8(payload.to_vec()).map_err(|_| invalid())?,
            },
            3 | 4 if payload.len() <= CHUNK => Event::Data {
                stream,
                stderr: tag == 4,
                bytes: payload.to_vec(),
            },
            5 | 6 if payload.is_empty() => Event::Eof {
                stream,
                stderr: tag == 6,
            },
            7 => {
                let [code, sig] = fixed(payload)?;
                Event::Exit {
                    stream,
                    code,
                    signal: (sig != 0).then_some(sig),
                }
            }
            8 => Event::Consumed {
                stream,
                bytes: u32::from_le_bytes(fixed(payload)?),
            },
            _ => return Err(invalid()),
        })))
    }
}

impl Worker {
    pub(crate) fn poll_fd(&self) -> PollFd<'_> {
        self.0.poll_fd()
    }
    pub(crate) fn observer(&self) -> Rc<Observer> {
        self.2.clone()
    }
    pub(crate) fn flush(&mut self) -> io::Result<bool> {
        if !self.0.channel.flush_pending()? {
            return Ok(false);
        }
        self.2
            .flush(|tag, generation, data| self.0.send(tag, generation, data))?;
        Ok(!self.2.confirming() && self.0.channel.flush_pending()?)
    }
    pub(crate) fn try_recv(&mut self) -> io::Result<Option<Command>> {
        if self.2.confirming() {
            return Ok(None);
        }
        let Some((tag, stream, payload)) = self.0.receive()? else {
            return Ok(None);
        };
        Ok(Some(match tag {
            9 if payload.len() == 1 => {
                self.2.subscribe(stream, payload[0]);
                // An idle guest may sleep until the next command. Send the
                // confirmation now or arrange for a writable wakeup.
                self.flush()?;
                return Ok(None);
            }
            8 if payload.is_empty() => Command::Inspect { stream },
            1 | 2 => {
                let (tty, args) = if tag == 2 {
                    let (size, args) = payload.split_at_checked(4).ok_or_else(invalid)?;
                    (Some(Size::parse(size)?), args)
                } else {
                    (None, payload)
                };
                let args = args.strip_suffix(&[0]).ok_or_else(invalid)?;
                let argv: Vec<_> = args
                    .split(|b| *b == 0)
                    .take(MAX_ARGS + 1)
                    .map(<[u8]>::to_vec)
                    .collect();
                if !valid_args(&argv) {
                    return Err(invalid());
                }
                Command::Exec { stream, argv, tty }
            }
            3 if payload.len() <= CHUNK => Command::Data {
                stream,
                bytes: payload.to_vec(),
            },
            4 if payload.is_empty() => Command::Eof { stream },
            5 if payload.is_empty() => Command::Cancel { stream },
            6 => Command::Resize {
                stream,
                size: Size::parse(payload)?,
            },
            7 => Command::Credit {
                stream,
                bytes: u32::from_le_bytes(fixed(payload)?),
            },
            _ => return Err(invalid()),
        }))
    }
    pub(crate) fn try_send(&mut self, message: &Event) -> io::Result<bool> {
        if self.2.confirming() {
            return Ok(false);
        }
        match message {
            Event::Snapshot { stream, snapshot } => {
                self.0.send(9, *stream, &serde_json::to_vec(snapshot)?)
            }
            Event::Started { stream } => self.0.send(1, *stream, &[]),
            Event::Rejected { stream, message } => self.0.send(2, *stream, message.as_bytes()),
            Event::Data {
                stream,
                stderr,
                bytes,
            } => self.0.send(if *stderr { 4 } else { 3 }, *stream, bytes),
            Event::Eof { stream, stderr } => self.0.send(if *stderr { 6 } else { 5 }, *stream, &[]),
            Event::Exit {
                stream,
                code,
                signal,
            } => self.0.send(7, *stream, &[*code, signal.unwrap_or(0)]),
            Event::Consumed { stream, bytes } => self.0.send(8, *stream, &bytes.to_le_bytes()),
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
