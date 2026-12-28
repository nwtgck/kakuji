//! Bridge one viewer at a time to the session compositor. Pass the record
//! stream through without assuming any alignment with serial packets. Keep
//! at most one pending packet per direction in addition to serial framing.
use crate::bridge::{GuiChannel, MAX_PAYLOAD, PACKET_CAPACITY, Packet};
use rustix::event::{PollFd, PollFlags, poll};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;

#[cfg(test)]
mod test;

struct Viewer {
    id: u32,
    stream: UnixStream,
    input: Vec<u8>,
    eof: bool,
}

impl Viewer {
    fn new(id: u32, stream: UnixStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        Ok(Self {
            id,
            stream,
            input: Vec::new(),
            eof: false,
        })
    }

    fn write_input(&mut self) -> io::Result<bool> {
        if self.input.is_empty() {
            return Ok(false);
        }
        match self.stream.write(&self.input) {
            Ok(0) => Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                self.input.drain(..n);
                Ok(true)
            }
            Err(e) if retry(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

enum Reply {
    Data(u32, usize),
    End(u32),
    Close(u32),
}

pub(super) fn serve(
    mut channel: GuiChannel,
    mut connect: impl FnMut() -> io::Result<UnixStream>,
) -> io::Result<()> {
    let mut viewer: Option<Viewer> = None;
    let mut request = [0; PACKET_CAPACITY];
    let mut response = [0; MAX_PAYLOAD];
    let mut reply = None;
    loop {
        let mut progress = channel.has_pending() && channel.flush_pending()?;
        if viewer.as_ref().is_none_or(|v| v.input.is_empty())
            && let Some(packet) = channel.try_receive(&mut request)?
        {
            progress = true;
            match packet {
                Packet::Open(id) => {
                    // The compositor reconnects only after the previous link
                    // closes. A replacement viewer gets a fresh record stream.
                    drop(viewer.take());
                    viewer = connect().and_then(|link| Viewer::new(id, link)).ok();
                    reply = viewer.is_none().then_some(Reply::Close(id));
                }
                Packet::Bytes(id, bytes) => {
                    if let Some(v) = &mut viewer
                        && v.id == id
                    {
                        v.input.extend_from_slice(bytes);
                    }
                }
                Packet::End(id) => {
                    if let Some(v) = &viewer
                        && v.id == id
                    {
                        let _ = v.stream.shutdown(Shutdown::Write);
                    }
                }
                Packet::Close(id) => {
                    if viewer.as_ref().is_some_and(|v| v.id == id) {
                        viewer = None;
                        reply = None;
                    }
                }
            }
        }
        if let Some(v) = &mut viewer {
            match v.write_input() {
                Ok(wrote) => progress |= wrote,
                Err(_) => {
                    reply = Some(Reply::Close(v.id));
                    viewer = None;
                }
            }
        }
        if let Some(v) = &mut viewer
            && !v.eof
            && reply.is_none()
        {
            match v.stream.read(&mut response) {
                Ok(0) => {
                    v.eof = true;
                    reply = Some(Reply::End(v.id));
                }
                Ok(n) => reply = Some(Reply::Data(v.id, n)),
                Err(e) if retry(&e) => {}
                Err(_) => {
                    reply = Some(Reply::Close(v.id));
                    viewer = None;
                }
            }
        }
        if let Some(out) = &reply {
            let packet = match *out {
                Reply::Data(id, n) => Packet::Bytes(id, &response[..n]),
                Reply::End(id) => Packet::End(id),
                Reply::Close(id) => Packet::Close(id),
            };
            if channel.try_send(packet)? {
                progress = true;
                reply = None;
            }
        }
        if progress {
            continue;
        }
        let mut serial = PollFlags::empty();
        let mut link = PollFlags::empty();
        if channel.has_pending() || reply.is_some() {
            serial |= PollFlags::OUT;
        }
        if viewer.as_ref().is_none_or(|v| v.input.is_empty()) {
            serial |= PollFlags::IN;
        } else {
            link |= PollFlags::OUT;
        }
        if viewer.as_ref().is_some_and(|v| !v.eof) && reply.is_none() {
            link |= PollFlags::IN;
        }
        let mut fds = [
            PollFd::new(&channel, serial),
            PollFd::new(&channel, PollFlags::empty()),
        ];
        let n = if let Some(v) = &viewer
            && !link.is_empty()
        {
            fds[1] = PollFd::new(&v.stream, link);
            2
        } else {
            1
        };
        match poll(&mut fds[..n], None) {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}
