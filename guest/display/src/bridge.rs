//! Private guest display link. A viewer receives the current Wayland scene
//! on attachment, then changes. The application and its retained pixels do
//! not belong to the viewer, so disconnecting never loses the scene.
//!
//! STREAM session/copy protocol, shared by the web viewer and host compositor.
//! <https://github.com/pithings/wland/blob/100fbf298049ca24a1acb9b50d66ca0cda153851/protocol/STREAM.md>

#[path = "../../../src/guest/display_call.rs"]
mod display_call;
mod events;
mod ids;
mod region;
mod requests;
mod surface;

use crate::{Handle, Result, Session};
pub(crate) use display_call::{Call, DisplayConnectionId};
pub(crate) use events::Events;
use events::{Event, event};
pub(crate) use ids::ClipboardReadId;
pub(crate) use region::ConstraintArea;
use rustix::event::PollFlags;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::OnceLock;
use surface::{Placement, Sent};

const FEATURE: u8 = 12;
const SESSION: u32 = 4;
const CONNECT: u8 = 3;
const DISCONNECT: u8 = 4;
const DESTROYED: u32 = u32::MAX;
const MAX_RECORD: usize = 64 * 1024 * 1024;
const RETAINED_BYTES: usize = 256 * 1024;

pub(crate) struct Viewer {
    pub(crate) socket: UnixStream,
    commands: Vec<u8>,
    wire: Vec<u8>,
    offset: usize,
    replay: bool,
    events_due: bool,
    sending: Option<u32>,
    connections: BTreeSet<DisplayConnectionId>,
    last: BTreeMap<u32, Sent>,
    previous: u32,
    hover: Option<(DisplayConnectionId, u32)>,
}

fn words(out: &mut Vec<u8>, fields: &[u32]) {
    for word in fields {
        out.extend_from_slice(&word.to_le_bytes());
    }
}

fn word(data: &[u8]) -> u32 {
    u32::from_le_bytes(data[..4].try_into().expect("checked field size"))
}

fn retry(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

impl Viewer {
    pub(crate) fn connect(path: &str) -> Result<Self> {
        Self::new(UnixStream::connect(path)?)
    }

    pub(crate) fn new(socket: UnixStream) -> Result<Self> {
        socket.set_nonblocking(true)?;
        // The browser uses the session ID as a key for saved window positions.
        // Keep it across reconnects, but do not reuse it for another guest.
        static SESSION_ID: OnceLock<u64> = OnceLock::new();
        let id = SESSION_ID.get_or_init(|| RandomState::new().hash_one(()));
        let mut wire = Vec::with_capacity(21);
        words(&mut wire, &[17]);
        wire.push(FEATURE);
        words(&mut wire, &[SESSION, 8]);
        wire.extend_from_slice(&id.to_le_bytes());
        Ok(Self {
            socket,
            commands: Vec::new(),
            wire,
            offset: 0,
            replay: false,
            events_due: false,
            sending: None,
            connections: BTreeSet::new(),
            last: BTreeMap::new(),
            previous: 0,
            hover: None,
        })
    }

    pub(crate) fn interests(&self) -> PollFlags {
        if self.offset == self.wire.len() {
            PollFlags::IN
        } else {
            PollFlags::IN | PollFlags::OUT
        }
    }

    // The virtual output can only present a frame once its pixels have
    // been written to the guest viewer link. The remote scanout is unknown.
    // None means this frame cannot be shown, e.g. its parent was unmapped.
    pub(crate) fn frame_sent(&self, s: &Session, w: &crate::Window) -> Option<bool> {
        let place = Placement::mapped(s, w)?;
        Some(
            self.sending != Some(w.number)
                && self
                    .last
                    .get(&w.number)
                    .is_some_and(|sent| sent.current(w, place)),
        )
    }

    pub(crate) fn read(&mut self, s: &mut Session, h: &Handle) -> bool {
        let mut data = [0; 16384];
        let n = match self.socket.read(&mut data) {
            Ok(0) => return false,
            Ok(n) => n,
            Err(e) => return retry(&e),
        };
        let mut commands = std::mem::take(&mut self.commands);
        commands.extend_from_slice(&data[..n]);
        // Isolate invalid or incomplete viewer traffic from the Wayland clients.
        let used = match self.receive(&commands, s, h) {
            Ok(n) => n,
            Err(_) => return false,
        };
        commands.drain(..used);
        if !commands.is_empty() || commands.capacity() <= RETAINED_BYTES {
            self.commands = commands;
        }
        true
    }

    fn retire(&mut self, s: &Session) {
        let out = &mut self.wire;
        self.last.retain(|&number, sent| {
            if let Some(w) = s.windows.get(&sent.id)
                && Placement::mapped(s, w).is_some()
            {
                return true;
            }
            event(
                out,
                Event::Surface,
                &[sent.conn.as_raw(), number, DESTROYED],
                None,
            );
            false
        });
        self.connections.retain(|&conn| {
            if s.windows.values().any(|w| w.conn == conn) {
                return true;
            }
            out.push(DISCONNECT);
            words(out, &[conn.as_raw()]);
            false
        });
    }

    fn pack(&mut self, s: &mut Session) -> Result<bool> {
        if !s.events.attached {
            return Ok(false);
        }
        self.wire.clear();
        self.sending = None;
        self.offset = 0;
        words(&mut self.wire, &[0]);
        if self.events_due {
            // Service events before the next screen, even during continuous
            // redraws. Delaying them until a frame is small can starve input.
            self.events_due = false;
            s.events.take_into(&mut self.wire);
            return Ok(self.finish_record());
        }
        self.retire(s);
        let next = s
            .windows
            .iter()
            .filter_map(|(id, w)| {
                let place = Placement::mapped(s, w)?;
                if place.parent != 0 && !self.last.contains_key(&place.parent) {
                    return None;
                }
                if let Some(sent) = self.last.get(&w.number)
                    && (self.replay || sent.current(w, place))
                {
                    return None;
                }
                Some((w.number, id, place))
            })
            .min_by_key(|(n, _, _)| (*n <= self.previous, *n));

        let replaying = self.replay && next.is_some();
        if let Some((number, id, place)) = next {
            let id = id.clone();
            let w = s.window(&id)?;
            if self.connections.insert(w.conn) {
                self.wire.push(CONNECT);
                words(&mut self.wire, &[w.conn.as_raw()]);
            }
            let first = !self.last.contains_key(&number);
            let sent = self
                .last
                .entry(number)
                .or_insert_with(|| Sent::new(id, w, place));
            sent.encode(&mut self.wire, w, place, first)?;
            self.sending = Some(number);
            self.previous = number;
        }
        if !replaying {
            // Even a single event can double a many-megabyte pixel buffer
            // when appended just past its reserved end. Keep that event in
            // its own record. Small updates can share the existing packet.
            let combined = self.wire.len() + s.events.bytes.len();
            if self.wire.len() > RETAINED_BYTES && combined > self.wire.capacity() {
                self.events_due = true;
            } else {
                s.events.take_into(&mut self.wire);
                if self.replay {
                    event(&mut self.wire, Event::Synced, &[], None);
                    self.replay = false;
                }
            }
        }
        Ok(self.finish_record())
    }

    fn finish_record(&mut self) -> bool {
        if self.wire.len() == 4 {
            self.wire.clear();
            return false;
        }
        let len = (self.wire.len() - 4) as u32;
        self.wire[..4].copy_from_slice(&len.to_le_bytes());
        true
    }

    pub(crate) fn write(&mut self, s: &mut Session) -> Result<bool> {
        if s.events.attached {
            s.seat.flush_events(&mut s.events);
        }
        if s.events.overflow {
            return Ok(false);
        }
        // Keep at most one immutable pixel record in flight. While blocked,
        // later commits accumulate damage in each window's latest frame.
        if self.offset == self.wire.len() && !self.pack(s)? {
            return Ok(true);
        }
        match self.socket.write(&self.wire[self.offset..]) {
            Ok(0) => return Ok(false),
            Ok(n) => self.offset += n,
            Err(e) => return Ok(retry(&e)),
        }
        // Prepare the following update before poll, even when no application
        // will ever touch a window again.
        if self.offset == self.wire.len() && !self.pack(s)? && self.wire.capacity() > RETAINED_BYTES
        {
            self.wire = Vec::new();
            self.offset = 0;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod test;
