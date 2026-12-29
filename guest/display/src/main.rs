#![forbid(unsafe_code)]
//! The guest Wayland compositor outlives individual viewers. PID 1 starts it
//! as the application user and owns the private connection to the viewer.
mod bridge;
mod commit;
mod frames;
mod input;
mod output;
mod presentation;
mod protocol;
mod shell;
mod shm;

use bridge::{Events, Viewer};
use input::Seat;
use output::Output;
use rustix::event::{PollFd, PollFlags, poll};
use shell::{Positioner, Window};
use shm::{Buffer, Pool, check};
use std::collections::HashMap;
use std::io::{self, Result};
use std::os::{fd::RawFd, unix::net::UnixListener};
use std::path::PathBuf;
use std::sync::Arc;
use wayland_backend::protocol::{Argument, Message};
use wayland_backend::server::{Backend, ClientData, Handle, ObjectId as Id};

type Arg = Argument<Id, RawFd>;

fn missing(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

fn emit(h: &Handle, id: &Id, name: &str, args: Vec<Arg>) -> Result<()> {
    // A request from a different client can change focus or the selection
    // before the backend has delivered all the old client's destructors.
    let Ok(info) = h.object_info(id.clone()) else {
        return Ok(());
    };
    let (opcode, desc) = id
        .interface()
        .events
        .iter()
        .enumerate()
        .find(|(_, e)| e.name == name)
        .ok_or_else(|| missing("unknown event"))?;
    if desc.since <= info.version {
        h.send_event(Message {
            sender_id: id.clone(),
            opcode: opcode as u16,
            args: args.into(),
        })
        .map_err(|_| missing("invalid event target"))?;
    }
    Ok(())
}

// A client may reuse a Wayland object ID. The viewer instead gets our own
// monotonically assigned connection and surface IDs, even after reconnecting.
struct Connection(u32);
impl ClientData for Connection {}

fn connection(h: &Handle, id: &Id) -> Result<u32> {
    let client = h
        .get_client(id.clone())
        .and_then(|client| h.get_client_data(client))
        .map_err(|_| missing("client disconnected"))?;
    client
        .downcast_ref::<Connection>()
        .map(|connection| connection.0)
        .ok_or_else(|| missing("unknown connection"))
}

struct Session {
    windows: HashMap<Id, Window>,
    regions: HashMap<Id, shell::InputRegion>,
    links: HashMap<Id, Id>,
    positions: HashMap<Id, Positioner>,
    buffers: HashMap<Id, Buffer>,
    pools: HashMap<Id, Pool>,
    output: Output,
    seat: Seat,
    events: Events,
    frames: frames::FrameClock,
    feedback_due: bool,
    number: u32,
    scratch: Vec<u8>,
}

impl Session {
    fn new() -> Result<Self> {
        Ok(Self {
            windows: HashMap::new(),
            regions: HashMap::new(),
            links: HashMap::new(),
            positions: HashMap::new(),
            buffers: HashMap::new(),
            pools: HashMap::new(),
            output: Output::default(),
            seat: Seat::new()?,
            events: Events::default(),
            frames: frames::FrameClock::default(),
            feedback_due: false,
            number: 0,
            scratch: Vec::new(),
        })
    }

    fn dispatch(&mut self, listener: UnixListener, path: &str) -> Result<()> {
        let mut backend = Backend::<Session>::new().map_err(io::Error::other)?;
        let mut handle = backend.handle();
        protocol::advertise(&handle);
        let mut client_number = 0u32;
        let mut viewer = Viewer::connect(path)?;
        loop {
            let (client, apps, link, clipboard) = {
                let fd = backend.poll_fd();
                let mut fds = vec![
                    PollFd::new(&listener, PollFlags::IN),
                    PollFd::new(&fd, PollFlags::IN),
                    PollFd::new(&viewer.socket, viewer.interests()),
                ];
                self.seat.poll_fds(&mut fds);
                let timeout = self
                    .seat
                    .timeout()
                    .into_iter()
                    .chain(self.frames.timeout())
                    .min();
                match poll(&mut fds, timeout.as_ref()) {
                    Ok(n) => (
                        fds[0].revents().contains(PollFlags::IN),
                        !fds[1].revents().is_empty(),
                        fds[2].revents(),
                        n == 0 || fds[3..].iter().any(|fd| !fd.revents().is_empty()),
                    ),
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                }
            };
            if client {
                client_number = client_number.wrapping_add(1).max(1);
                let stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::WouldBlock
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                handle.insert_client(stream, Arc::new(Connection(client_number)))?;
            }
            if apps {
                backend.dispatch_all_clients(self)?;
            }
            if clipboard {
                self.seat.pump();
            }
            // Service client commits even while the viewer is back-pressured.
            let received = link.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR);
            let live = !received || viewer.read(self, &handle);
            self.finish_frames(&handle)?;
            if live && viewer.write(self)? {
                self.finish_feedback(&handle, Some(&viewer))?;
                backend.flush(None)?;
                continue;
            }
            self.seat.release(&handle)?;
            self.seat.pointer_leave(&handle)?;
            self.events = Events::default();
            self.viewer_gone(&handle)?;
            self.finish_feedback(&handle, None)?;
            backend.flush(None)?;
            drop(viewer);
            viewer = Viewer::connect(path)?;
        }
    }
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(display), Some(name), Some(link), Some(address), None) = (
        args.next(),
        args.next(),
        args.next(),
        args.next(),
        args.next(),
    ) else {
        return Err(missing("expected --display NAME --link unix:PATH"));
    };
    check(
        display == "--display" && !name.contains('/') && link == "--link",
        "invalid display arguments",
    )?;
    let path = address
        .strip_prefix("unix:")
        .ok_or_else(|| missing("expected viewer socket"))?;
    let runtime =
        PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").ok_or_else(|| missing("runtime"))?);
    let listener = UnixListener::bind(runtime.join(name))?;
    listener.set_nonblocking(true)?;
    Session::new()?.dispatch(listener, path)
}

#[cfg(test)]
mod test;
