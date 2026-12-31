//! Host client for direct and container control connections.
pub(crate) mod copy;

use crate::ExecutionPermit;
use crate::diagnostic::{bail, ensure};
use crate::guest::GuestExitCode;
use crate::host::policy::StdioHostPolicy;
use crate::host::policy::session::{DirectTerminalHostPolicy, SessionTerminalHostPolicy};
use crate::host::{HostError, HostResult, sessions, terminal};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStringExt as _;

use anyhow::Context as _;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{Errno, read, write};

use crate::control::bridge::{CHUNK, Size};
use crate::control::wire::{self, ClientStreamId, ControlRequestId, Fd, Format, Message};
use crate::host::terminal::{RawInput, window_size};

const HELLO_REQUEST: ControlRequestId = ControlRequestId::from_raw(1);
const EXEC_REQUEST: ControlRequestId = ControlRequestId::from_raw(2);

fn terminal_size() -> Option<Size> {
    window_size().map(|size| Size {
        rows: size.ws_row,
        cols: size.ws_col,
    })
}

pub(crate) fn exec_direct(
    _execution: &ExecutionPermit,
    host_policy: DirectTerminalHostPolicy,
    command: Vec<OsString>,
) -> HostResult<GuestExitCode> {
    exec(host_policy.streams, command, || {
        host_policy
            .endpoint
            .connect()
            .map_err(|error| HostError::Control(error).context("Connecting to the guest"))
    })
}

pub(crate) fn exec_session(
    execution: &ExecutionPermit,
    host_policy: SessionTerminalHostPolicy,
    command: Vec<OsString>,
) -> HostResult<GuestExitCode> {
    exec(host_policy.streams, command, || {
        sessions::connect(host_policy.session, execution)
    })
}

fn exec(
    streams_host_policy: StdioHostPolicy,
    command: Vec<OsString>,
    connect: impl FnOnce() -> HostResult<File>,
) -> HostResult<GuestExitCode> {
    // Reject an invalid terminal request before opening a connection.
    let tty = terminal::use_tty(&streams_host_policy)?;
    let socket = connect()?;
    let interactive = streams_host_policy.stdin;
    let size = tty.then(|| terminal_size().unwrap_or(Size { rows: 24, cols: 80 }));
    let argv = command.into_iter().map(OsString::into_vec).collect();
    let mut incoming = Incoming::default();
    let (format, stream) = start(&socket, &mut incoming, argv, size)?;
    let _raw = (tty && interactive).then(RawInput::start).transpose()?;
    let stdin = io::stdin();
    // A noninteractive container exec must never consume its caller's input.
    let closed = (!interactive)
        .then(|| File::open("/dev/null"))
        .transpose()?;
    let input = closed.as_ref().map_or(stdin.as_fd(), AsFd::as_fd);
    relay(
        &socket,
        &mut incoming,
        format,
        stream,
        size,
        [input, io::stdout().as_fd(), io::stderr().as_fd()],
    )
}

fn negotiate(mut socket: &File, incoming: &mut Incoming) -> HostResult<Format> {
    let hello = Message::Hello {
        id: HELLO_REQUEST,
        accept: vec!["cbor-seq".into(), "ndjson".into()],
    };
    socket.write_all(&wire::encode(Format::Json, hello).map_err(HostError::Control)?)?;
    let format = match incoming.response(socket, Format::Json)? {
        Message::Selected {
            id: HELLO_REQUEST,
            format,
        } => format,
        _ => bail!("Expected a control format selection"),
    };

    Ok(format)
}

fn start(
    mut socket: &File,
    incoming: &mut Incoming,
    argv: Vec<Vec<u8>>,
    tty: Option<Size>,
) -> HostResult<(Format, ClientStreamId)> {
    let format = negotiate(socket, incoming)?;
    let request = Message::Exec {
        id: EXEC_REQUEST,
        argv,
        tty,
        options: Default::default(),
    };
    socket.write_all(&wire::encode(format, request).map_err(HostError::Control)?)?;
    match incoming.response(socket, format)? {
        Message::Started {
            id: EXEC_REQUEST,
            stream,
        } if stream != ClientStreamId::PRIMARY => Ok((format, stream)),
        _ => bail!("Expected a stream for the additional command"),
    }
}

// A read may contain the reply and the first output frames. Retain the
// unconsumed suffix across negotiation and the switch to nonblocking I/O.
#[derive(Default)]
struct Incoming {
    decoder: wire::Decoder,
    buffer: Vec<u8>,
    offset: usize,
}

impl Incoming {
    fn next(&mut self, format: Format) -> HostResult<Option<Message>> {
        if self.offset == self.buffer.len() {
            return Ok(None);
        }
        let Some((message, used)) = self
            .decoder
            .decode(format, &self.buffer[self.offset..])
            .map_err(HostError::Control)?
        else {
            return Ok(None);
        };
        self.offset += used;
        if let Message::Error { message, .. } = message {
            bail!("Guest control error: {message}");
        }
        Ok(Some(message))
    }

    fn receive(&mut self, socket: &File) -> HostResult<()> {
        self.buffer.drain(..self.offset);
        self.offset = 0;
        let room = (wire::MAX_FRAME - self.buffer.len()).min(CHUNK * 2);
        ensure!(room != 0, "Control frame exceeds the size limit");
        let mut bytes = [0; CHUNK * 2];
        match read(socket, &mut bytes[..room]) {
            Ok(0) => bail!("Control connection closed before the command completed"),
            Ok(n) => self.buffer.extend_from_slice(&bytes[..n]),
            Err(Errno::INTR | Errno::AGAIN) => {}
            Err(error) => {
                return Err(error)
                    .context("Reading the control connection")
                    .map_err(HostError::Anyhow);
            }
        }
        Ok(())
    }

    fn response(&mut self, socket: &File, format: Format) -> HostResult<Message> {
        loop {
            if let Some(message) = self.next(format)? {
                return Ok(message);
            }
            self.receive(socket)?;
        }
    }
}

#[derive(Default)]
struct Pending {
    bytes: Vec<u8>,
    sent: usize,
}

impl Pending {
    fn empty(&self) -> bool {
        self.sent == self.bytes.len()
    }

    fn replace(&mut self, bytes: Vec<u8>) {
        self.bytes = bytes;
        self.sent = 0;
    }

    fn write_to(&mut self, fd: BorrowedFd<'_>, limit: usize) -> io::Result<()> {
        let end = (self.sent + limit).min(self.bytes.len());
        match write(fd, &self.bytes[self.sent..end]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => self.sent += n,
            Err(Errno::INTR | Errno::AGAIN) => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
}

fn relay(
    socket: &File,
    incoming: &mut Incoming,
    format: Format,
    stream: ClientStreamId,
    mut size: Option<Size>,
    [stdin, stdout, stderr]: [BorrowedFd<'_>; 3],
) -> HostResult<GuestExitCode> {
    fcntl_setfl(socket, fcntl_getfl(socket)? | OFlags::NONBLOCK)?;
    let mut input_open = true;
    let mut stdout_open = true;
    let mut stderr_open = true;
    let mut destination = stdout;
    let mut output = Pending::default();
    let mut outgoing = Pending::default();
    let resize_tick = Timespec {
        tv_sec: 0,
        tv_nsec: 100_000_000,
    };

    loop {
        while output.empty()
            && let Some(message) = incoming.next(format)?
        {
            match message {
                Message::Data {
                    stream: id,
                    fd,
                    bytes,
                } if id == stream => {
                    destination = match fd {
                        Fd::Stdout if stdout_open => stdout,
                        Fd::Stderr if stderr_open => stderr,
                        _ => bail!("Unexpected data on a closed or invalid output"),
                    };
                    output.replace(bytes);
                }
                Message::Eof { stream: id, fd } if id == stream => match fd {
                    Fd::Stdout if stdout_open => stdout_open = false,
                    Fd::Stderr if stderr_open => stderr_open = false,
                    _ => bail!("Unexpected end of a guest output"),
                },
                Message::Exit {
                    stream: id, code, ..
                } if id == stream => {
                    ensure!(
                        !stdout_open && !stderr_open,
                        "Missing end of a guest output"
                    );
                    return Ok(GuestExitCode(code));
                }
                Message::Failed {
                    stream: id,
                    message,
                } if id == stream => {
                    bail!("Guest command failed: {message}");
                }
                _ => bail!("Unexpected response for the guest command"),
            }
        }
        if outgoing.empty()
            && let Some(previous) = size
            && let Some(current) = terminal_size().filter(|now| *now != previous)
        {
            size = Some(current);
            outgoing.replace(
                wire::encode(
                    format,
                    Message::Resize {
                        stream,
                        size: current,
                    },
                )
                .map_err(HostError::Control)?,
            );
        }

        // Each direction can hold one pending frame. In particular, a
        // blocked stdin writer must not prevent a reply or exit from arriving.
        let mut fds = [
            if output.empty() {
                PollFd::new(socket, PollFlags::IN)
            } else {
                PollFd::from_borrowed_fd(destination, PollFlags::OUT)
            },
            if outgoing.empty() {
                PollFd::from_borrowed_fd(stdin, PollFlags::IN)
            } else {
                PollFd::new(socket, PollFlags::OUT)
            },
        ];
        let len = if input_open || !outgoing.empty() {
            2
        } else {
            1
        };
        match poll(&mut fds[..len], size.as_ref().map(|_| &resize_tick)) {
            Err(Errno::INTR) => continue,
            result => {
                result?;
            }
        }
        if !fds[0].revents().is_empty() {
            if output.empty() {
                incoming.receive(socket)?;
            } else {
                // Inherited descriptors can be shared with the caller. Keep
                // their flags intact and use small writes after poll.
                if let Err(error) = output.write_to(destination, 4096) {
                    if error.kind() == io::ErrorKind::BrokenPipe {
                        // Closing this exec connection cancels only its command.
                        return Ok(GuestExitCode::BROKEN_PIPE);
                    }
                    return Err(error)
                        .context("Writing guest output")
                        .map_err(HostError::Anyhow);
                }
            }
        }
        if fds[1].revents().is_empty() {
            continue;
        }
        if outgoing.empty() {
            let mut bytes = [0; CHUNK];
            let message = match read(stdin, &mut bytes[..]) {
                Ok(0) => {
                    input_open = false;
                    Message::Eof {
                        stream,
                        fd: Fd::Stdin,
                    }
                }
                Ok(n) => Message::Data {
                    stream,
                    fd: Fd::Stdin,
                    bytes: bytes[..n].to_vec(),
                },
                Err(Errno::INTR | Errno::AGAIN) => continue,
                Err(error) => {
                    return Err(error)
                        .context("Reading command input")
                        .map_err(HostError::Anyhow);
                }
            };
            outgoing.replace(wire::encode(format, message).map_err(HostError::Control)?);
        }
        if let Err(error) = outgoing.write_to(socket.as_fd(), wire::MAX_FRAME) {
            // Closing a TCP connection with unread stdin can reset the
            // writer even when the final output and exit are already queued.
            if !matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::NotConnected
            ) {
                return Err(error)
                    .context("Sending command input")
                    .map_err(HostError::Anyhow);
            }
            input_open = false;
            outgoing = Pending::default();
        }
    }
}

#[cfg(test)]
mod test;
