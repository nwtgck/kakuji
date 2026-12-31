//! Non-pixel STREAM events. Persistent state (placement, input region, pixels)
//! is replayed separately, so a slow viewer never queues a history of frames.

use super::{ClipboardReadId, words};
use crate::DisplayConnectionId;

#[repr(u16)]
pub(super) enum Event {
    Title = 2,
    Surface = 3,
    Interactive = 4,
    CursorShape = 5,
    CursorSurface = 6,
    TextInput = 7,
    InputRegion = 8,
    PointerLock = 9,
    Selection = 10,
    SelectionData = 11,
    KeyboardLocks = 12,
    Synced = 13,
    AppId = 14,
    Configure = 17,
    Acked = 18,
    TouchBound = 19,
}

const EVENT: u8 = 16;
const HEADER: usize = 7;

pub(super) fn begin(out: &mut Vec<u8>, op: Event, size: usize) {
    out.push(EVENT);
    out.extend_from_slice(&(op as u16).to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
}

pub(super) fn event(out: &mut Vec<u8>, op: Event, args: &[u32], bytes: Option<&[u8]>) {
    let size = 4 * args.len() + bytes.map_or(0, |b| 4 + b.len());
    begin(out, op, size);
    words(out, args);
    if let Some(data) = bytes {
        words(out, &[data.len() as u32]);
        out.extend_from_slice(data);
    }
}

// Enough for one clipboard reply and a burst of window/seat events. An
// overrun ends the viewer, never the apps or their committed surfaces.
const EVENT_BUDGET: usize = 5 * 1024 * 1024;
const MAX_EVENTS: usize = 4096;

#[derive(Default)]
pub(crate) struct Events {
    pub(super) attached: bool,
    pub(super) overflow: bool,
    pub(super) bytes: Vec<u8>,
    count: usize,
}

impl Events {
    fn push(&mut self, op: Event, args: &[u32], bytes: Option<&[u8]>) {
        if !self.attached || self.overflow {
            return;
        }
        let len = HEADER + 4 * args.len() + bytes.map_or(0, |b| 4 + b.len());
        if self.count == MAX_EVENTS || self.bytes.len() + len > EVENT_BUDGET {
            self.overflow = true;
            return;
        }
        event(&mut self.bytes, op, args, bytes);
        self.count += 1;
    }

    pub(super) fn take_into(&mut self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.bytes);
        self.count = 0;
        self.bytes.clear();
        if self.bytes.capacity() > super::RETAINED_BYTES {
            self.bytes = Vec::new();
        }
    }

    pub(crate) fn interactive(
        &mut self,
        conn: DisplayConnectionId,
        number: u32,
        kind: u32,
        value: u32,
    ) {
        self.push(
            Event::Interactive,
            &[conn.as_raw(), number, kind, value],
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn configure(
        &mut self,
        conn: DisplayConnectionId,
        number: u32,
        serial: u32,
        w: i32,
        h: i32,
        states: u32,
        cause: u32,
    ) {
        self.push(
            Event::Configure,
            &[
                conn.as_raw(),
                number,
                serial,
                w as u32,
                h as u32,
                states,
                cause,
            ],
            None,
        );
    }

    pub(crate) fn acked(
        &mut self,
        conn: DisplayConnectionId,
        number: u32,
        serial: u32,
        w: i32,
        h: i32,
    ) {
        self.push(
            Event::Acked,
            &[conn.as_raw(), number, serial, w as u32, h as u32],
            None,
        );
    }

    pub(crate) fn text_input(
        &mut self,
        conn: DisplayConnectionId,
        active: bool,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
    ) {
        self.push(
            Event::TextInput,
            &[
                conn.as_raw(),
                u32::from(active),
                x as u32,
                y as u32,
                w as u32,
                h as u32,
            ],
            None,
        );
    }

    pub(crate) fn keyboard_locks(&mut self, locks: u32) {
        self.push(Event::KeyboardLocks, &[locks], None);
    }

    pub(crate) fn touch_bound(&mut self, conn: DisplayConnectionId, bound: bool) {
        self.push(Event::TouchBound, &[conn.as_raw(), u32::from(bound)], None);
    }

    pub(crate) fn pointer_lock(&mut self, conn: DisplayConnectionId, surface: u32) {
        self.push(Event::PointerLock, &[conn.as_raw(), surface], None);
    }

    pub(crate) fn selection(&mut self, conn: Option<DisplayConnectionId>, mimes: &[u8]) {
        self.push(
            Event::Selection,
            &[conn.map_or(0, DisplayConnectionId::as_raw)],
            Some(mimes),
        );
    }

    pub(crate) fn selection_data(&mut self, id: ClipboardReadId, status: u32, data: &[u8]) {
        self.push(Event::SelectionData, &[id.as_raw(), status], Some(data));
    }

    pub(crate) fn cursor_shape(&mut self, conn: DisplayConnectionId, shape: u32) {
        self.push(Event::CursorShape, &[conn.as_raw(), shape], None);
    }

    pub(crate) fn cursor_surface(
        &mut self,
        conn: DisplayConnectionId,
        surface: u32,
        hx: i32,
        hy: i32,
    ) {
        self.push(
            Event::CursorSurface,
            &[conn.as_raw(), surface, hx as u32, hy as u32],
            None,
        );
    }
}
