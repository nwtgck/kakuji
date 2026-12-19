//! Bridge one viewer at a time to a TCP service on this guest's loopback.
//! The host cannot supply a destination or a port. Each direction buffers
//! at most one application packet in addition to the serial framing.
use crate::bridge::{GuiChannel, MAX_PAYLOAD, PACKET_CAPACITY, Packet};
use rustix::event::{PollFd, PollFlags, poll};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

struct Viewer {
    id: u32,
    stream: TcpStream,
    input: Vec<u8>,
    eof: bool,
}

impl Viewer {
    fn connect(id: u32) -> io::Result<Self> {
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
        let deadline = Instant::now() + Duration::from_secs(10);
        // The browser can arrive before the guest has started its compositor.
        let stream = loop {
            match TcpStream::connect_timeout(&target, Duration::from_secs(1)) {
                Ok(stream) => break stream,
                Err(e)
                    if e.kind() == io::ErrorKind::ConnectionRefused
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(30));
                }
                Err(e) => return Err(e),
            }
        };
        stream.set_nonblocking(true)?;
        stream.set_nodelay(true)?;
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

pub(super) fn serve(mut channel: GuiChannel) -> io::Result<()> {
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
                    viewer = Viewer::connect(id).ok();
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
        let mut tcp = PollFlags::empty();
        if channel.has_pending() || reply.is_some() {
            serial |= PollFlags::OUT;
        }
        if viewer.as_ref().is_none_or(|v| v.input.is_empty()) {
            serial |= PollFlags::IN;
        } else {
            tcp |= PollFlags::OUT;
        }
        if viewer.as_ref().is_some_and(|v| !v.eof) && reply.is_none() {
            tcp |= PollFlags::IN;
        }
        let mut fds = [
            PollFd::new(&channel, serial),
            PollFd::new(&channel, PollFlags::empty()),
        ];
        let n = if let Some(v) = &viewer
            && !tcp.is_empty()
        {
            fds[1] = PollFd::new(&v.stream, tcp);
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
