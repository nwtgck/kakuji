//! A single seat routes viewer input to the focused Wayland client.
//! Keep all calls in stream order, including focus changes and releases.

mod clipboard;
mod keyboard;
mod pointer;
mod text;
mod touch;

#[cfg(test)]
mod test;

use crate::bridge::{Call, ClipboardReadId, Events};
use crate::{DisplayConnectionId, Handle, Id, Result};
pub(crate) use clipboard::DragRequest;
use clipboard::{Clipboard, PrimarySelection};
use keyboard::Keyboard;
use pointer::Pointer;
use rustix::event::PollFd;
use std::{os::fd::OwnedFd, time::Instant};
use text::TextInputs;
use wayland_backend::protocol::Argument;

type RequestArg = Argument<Id, OwnedFd>;

pub(crate) struct PointerMotion {
    pub time_ms: u32,
    pub deltas: [i32; 4],
    pub time_us: u64,
}

struct Focus {
    surface: Id,
    conn: DisplayConnectionId,
}

pub struct Seat {
    start: Instant,
    serial: u32,
    clock_offset: Option<u32>,
    last_time: u32,
    keyboard: Keyboard,
    pointer: Pointer,
    touch: touch::Touch,
    text: TextInputs,
    clipboard: Clipboard,
    primary: PrimarySelection,
}

impl Seat {
    pub fn new() -> Result<Self> {
        Ok(Self {
            start: Instant::now(),
            serial: 0,
            clock_offset: None,
            last_time: 0,
            keyboard: Keyboard::new()?,
            pointer: Pointer::default(),
            touch: touch::Touch::default(),
            text: TextInputs::default(),
            clipboard: Clipboard::default(),
            primary: PrimarySelection::default(),
        })
    }

    pub fn tick(&self) -> u32 {
        self.start.elapsed().as_millis() as u32
    }

    pub fn active_surface(&self) -> Option<&Id> {
        self.keyboard.focus.as_ref().map(|focus| &focus.surface)
    }

    // A click and the next key can arrive in the same socket read. Retain
    // the viewer's timing across calls, including the u32 millisecond wrap.
    fn time(&mut self, ms: u32) -> u32 {
        let offset = match self.clock_offset {
            Some(offset) => offset,
            None => {
                let offset = self.release_time().wrapping_sub(ms);
                self.clock_offset = Some(offset);
                offset
            }
        };
        self.last_time = self.ordered(ms.wrapping_add(offset));
        self.last_time
    }

    // When events arrive in a batch the guest clock may still lag the
    // last press. A synthetic release must never predate that press.
    fn release_time(&self) -> u32 {
        self.ordered(self.tick())
    }

    fn ordered(&self, ms: u32) -> u32 {
        if ms.wrapping_sub(self.last_time) as i32 >= 0 {
            ms
        } else {
            self.last_time
        }
    }

    pub fn serial(&mut self) -> u32 {
        self.serial = self.serial.wrapping_add(1);
        self.serial
    }

    pub fn unmap(&mut self, h: &Handle, surface: &Id) {
        // A NULL commit hides a live surface. Persistent constraints can
        // activate again when input returns after a remap.
        self.leave_surface(h, surface);
        self.remove_bindings(h, surface);
    }

    pub fn remove(&mut self, h: &Handle, id: &Id) {
        self.pointer.remove(h, id);
        self.remove_bindings(h, id);
    }

    fn remove_bindings(&mut self, h: &Handle, id: &Id) {
        self.keyboard.remove(id);
        self.touch.remove(h, id);
        self.text.remove(id);
        self.clipboard.remove(h, id);
        self.primary.remove(id);
    }

    pub fn remove_source(&mut self, h: &Handle, id: &Id) {
        if id.interface().name == "zwp_primary_selection_source_v1" {
            self.primary
                .remove_source(h, self.keyboard.focus.as_ref(), id);
        } else {
            self.clipboard
                .remove_source(h, self.keyboard.focus.as_ref(), id);
        }
    }

    pub fn request(
        &mut self,
        h: &Handle,
        id: &Id,
        name: &str,
        mut args: impl Iterator<Item = RequestArg>,
    ) -> Result<()> {
        match (id.interface().name, name) {
            ("wl_seat", "get_keyboard") => {
                if let Some(Argument::NewId(keyboard)) = args.next() {
                    self.add_keyboard(h, keyboard)?;
                }
            }
            ("wl_seat", "get_pointer") => {
                if let Some(Argument::NewId(pointer)) = args.next() {
                    self.add_pointer(h, pointer)?;
                }
            }
            ("wl_seat", "get_touch") => {
                if let Some(Argument::NewId(device)) = args.next() {
                    self.touch.bind(crate::connection_id(h, id)?, device);
                }
            }
            ("zwp_relative_pointer_manager_v1", "get_relative_pointer") => {
                if let (Some(Argument::NewId(relative)), Some(Argument::Object(pointer))) =
                    (args.next(), args.next())
                {
                    self.pointer.relative_device(relative, &pointer)?;
                }
            }
            ("wp_cursor_shape_manager_v1" | "wp_cursor_shape_device_v1", _) => {
                self.pointer.shape_request(id, name, args)
            }
            ("zwp_text_input_manager_v3" | "zwp_text_input_v3", _) => {
                self.text
                    .request(h, self.keyboard.focus.as_ref(), id, name, args)?
            }
            (
                "zwp_primary_selection_device_manager_v1"
                | "zwp_primary_selection_device_v1"
                | "zwp_primary_selection_offer_v1"
                | "zwp_primary_selection_source_v1",
                _,
            ) => self
                .primary
                .request(h, self.keyboard.focus.as_ref(), id, name, args)?,
            (
                "wl_data_device_manager" | "wl_data_device" | "wl_data_offer" | "wl_data_source",
                _,
            ) => self
                .clipboard
                .request(h, self.keyboard.focus.as_ref(), id, name, args)?,
            _ => {}
        }
        Ok(())
    }

    pub fn release(&mut self, h: &Handle) -> Result<()> {
        self.drag_cancel(h)?;
        self.keyboard_leave(h)?;
        self.release_buttons(h)?;
        self.pointer.forget_viewer();
        self.touch.disconnect(h)?;
        self.clipboard.disconnect();
        self.clock_offset = None;
        Ok(())
    }

    pub fn poll_fds<'a>(&'a self, fds: &mut Vec<PollFd<'a>>) {
        self.clipboard.poll_fds(fds);
    }

    pub fn pump(&mut self) {
        self.clipboard.pump();
    }

    pub fn timeout(&self) -> Option<rustix::event::Timespec> {
        self.clipboard.timeout()
    }

    pub fn replay(&mut self, events: &mut Events) {
        self.keyboard.replay(events);
        self.text.replay();
        self.clipboard.replay();
    }

    pub fn flush_events(&mut self, events: &mut Events) {
        self.keyboard.flush(events);
        self.pointer.flush(events);
        self.touch.flush(events);
        self.text.flush(events);
        self.clipboard.flush(events);
    }

    pub fn call(
        &mut self,
        h: &Handle,
        op: u16,
        mut data: &[u8],
        events: &mut Events,
    ) -> Result<()> {
        // Viewer CALL payloads use little-endian 32-bit words. A byte
        // string has a length and no terminator or alignment padding.
        const POINTER_BUTTON: u16 = Call::PointerButton as u16;
        const POINTER_AXIS: u16 = Call::PointerAxis as u16;
        const KEY: u16 = Call::Key as u16;
        const KEYBOARD_LOCKS: u16 = Call::KeyboardLocks as u16;
        const PREEDIT: u16 = 17;
        const COMMIT_STRING: u16 = Call::CommitString as u16;
        const SET_SELECTION: u16 = 27;
        const READ_SELECTION: u16 = 28;

        let Some(first) = word(&mut data) else {
            return Ok(());
        };
        match op {
            POINTER_BUTTON | POINTER_AXIS
                if self.pointer.targets(DisplayConnectionId::from_raw(first)) =>
            {
                if let (Some(ms), Some(code), Some(value)) =
                    (word(&mut data), word(&mut data), word(&mut data))
                {
                    let time = self.time(ms);
                    if op == POINTER_BUTTON {
                        self.button(h, time, code, value)?;
                    } else if let Some(steps) = word(&mut data) {
                        self.pointer
                            .axis(h, time, code, value as i32, steps as i32)?;
                    }
                }
            }
            KEY if self.keyboard.targets(DisplayConnectionId::from_raw(first)) => {
                if let (Some(ms), Some(code), Some(state)) =
                    (word(&mut data), word(&mut data), word(&mut data))
                {
                    let time = self.time(ms);
                    self.key(h, time, code, state)?;
                }
            }
            KEYBOARD_LOCKS => self.set_locks(h, first)?,
            PREEDIT | COMMIT_STRING
                if self.keyboard.targets(DisplayConnectionId::from_raw(first)) =>
            {
                if let Some(bytes) = blob(&mut data) {
                    if op == COMMIT_STRING {
                        self.text.commit(h, bytes)?;
                    } else if let (Some(begin), Some(end)) = (word(&mut data), word(&mut data)) {
                        self.text.preedit(h, bytes, begin as i32, end as i32)?;
                    }
                }
            }
            SET_SELECTION if first as usize == data.len() => {
                self.clipboard.set(h, self.keyboard.focus.as_ref(), data)?;
            }
            READ_SELECTION => {
                if let Some((mime, rest)) = data.split_at_checked(first as usize) {
                    let mut rest = rest;
                    if let (Some(id), Some(max)) = (
                        word(&mut rest).map(ClipboardReadId::from_raw),
                        word(&mut rest),
                    ) {
                        self.clipboard.read(h, mime, id, max, events);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn word(data: &mut &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(data.split_off(..4)?.try_into().ok()?))
}

fn blob<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = word(data)? as usize;
    data.split_off(..len)
}
