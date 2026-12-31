//! Placement and pixels describe the same committed surface. The retained
//! frame lives with the window, not the viewer.
use super::display_call::POPUP_GRABBED;
use super::events::{Event, event};
use super::{MAX_RECORD, region, words};
use crate::shell::{CURSOR, DND_ICON, InputRegion, POPUP, SUB, TOP};
use crate::shm::Frame;
use crate::{DisplayConnectionId, Id, Result, Session, Window, check, missing};
use std::io;

const SURFACE: u8 = 17;
const BUFFER: u8 = 2;
const MAX_NAME: usize = 4096;
const MAX_COORDINATE: i32 = 32768;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum Role {
    Toplevel = 1,
    Subsurface = 2,
    Cursor = 3,
    Popup = 4,
    DragIcon = 5,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Placement {
    role: Role,
    scale: u32,
    view: (i32, i32),
    state: u32,
    root: u32,
    pub(super) parent: u32,
    offset: (i32, i32),
    z: i32,
    geometry: (i32, i32),
    extent: (i32, i32),
}

impl Placement {
    pub(super) fn mapped(s: &Session, window: &Window) -> Option<Self> {
        let role = match window.kind? {
            TOP => Role::Toplevel,
            SUB => Role::Subsurface,
            CURSOR => Role::Cursor,
            POPUP => Role::Popup,
            DND_ICON if s.seat.drag_icon(window.conn, window.number) => Role::DragIcon,
            _ => return None,
        };
        let mut child = window;
        let mut parent = 0;
        let (mut x, mut y) = (0i64, 0i64);
        // A cycle or a missing parent leaves the branch unmapped. Popup
        // positions refer to the window geometry on both sides, excluding
        // shadows. Subsurface positions use surface coordinates directly.
        for _ in 0..s.windows.len() {
            child.frame.layout?;
            if child.pending_parent {
                // A subsurface's placement takes effect on its parent's commit.
                return None;
            }
            if matches!(child.kind, Some(TOP | CURSOR | DND_ICON)) {
                break;
            }
            let p = s.windows.get(child.parent.as_ref()?)?;
            if p.conn != window.conn {
                return None;
            }
            if parent == 0 {
                parent = p.number;
            }
            x += i64::from(child.position.0);
            y += i64::from(child.position.1);
            if child.kind == Some(POPUP) {
                x += i64::from(p.geometry.0) - i64::from(child.geometry.0);
                y += i64::from(p.geometry.1) - i64::from(child.geometry.1);
            }
            child = p;
        }
        if !matches!(child.kind, Some(TOP | CURSOR | DND_ICON)) {
            return None;
        }
        let bounded = |(x, y): (i32, i32)| {
            (
                x.clamp(-MAX_COORDINATE, MAX_COORDINATE),
                y.clamp(-MAX_COORDINATE, MAX_COORDINATE),
            )
        };
        let limit = i64::from(MAX_COORDINATE);
        Some(Self {
            role,
            scale: window.scale.max(1),
            view: bounded(window.view),
            state: match role {
                Role::Popup if window.popup_grabbed => POPUP_GRABBED,
                Role::Toplevel => window.state,
                _ => 0,
            },
            root: child.number,
            parent,
            offset: (x.clamp(-limit, limit) as i32, y.clamp(-limit, limit) as i32),
            z: window.z,
            geometry: bounded(window.geometry),
            extent: bounded(window.extent),
        })
    }

    fn encode(self, out: &mut Vec<u8>, w: &Window) {
        out.push(SURFACE);
        words(
            out,
            &[
                w.conn.as_raw(),
                w.number,
                self.role as u32,
                self.scale,
                self.view.0 as u32,
                self.view.1 as u32,
                self.state,
                self.root,
                self.parent,
                self.offset.0 as u32,
                self.offset.1 as u32,
                self.z as u32,
                self.geometry.0 as u32,
                self.geometry.1 as u32,
                self.extent.0 as u32,
                self.extent.1 as u32,
            ],
        );
    }
}

pub(super) struct Sent {
    pub(super) id: Id,
    pub(super) conn: DisplayConnectionId,
    place: Placement,
    title: Vec<u8>,
    app_id: Vec<u8>,
    input: Option<InputRegion>,
}

fn name(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.len().min(MAX_NAME)]
}

impl Sent {
    pub(super) fn new(id: Id, w: &Window, place: Placement) -> Self {
        Self {
            id,
            conn: w.conn,
            place,
            title: Vec::new(),
            app_id: Vec::new(),
            input: None,
        }
    }

    pub(super) fn current(&self, w: &Window, place: Placement) -> bool {
        self.place == place
            && self.input == w.input
            && self.title == name(&w.title)
            && self.app_id == name(&w.app_id)
            && w.frame.pending.empty()
    }

    pub(super) fn encode(
        &mut self,
        out: &mut Vec<u8>,
        w: &mut Window,
        place: Placement,
        first: bool,
    ) -> Result<()> {
        if first || self.place != place {
            place.encode(out, w);
            if first || self.place.role != place.role {
                event(
                    out,
                    Event::Surface,
                    &[w.conn.as_raw(), w.number, place.role as u32],
                    None,
                );
            }
            // Position changes are handled directly by the viewer. A change
            // to the buffer mapping needs a presentation even for equal bytes.
            if first
                || self.place.scale != place.scale
                || self.place.view != place.view
                || self.place.geometry != place.geometry
                || self.place.extent != place.extent
            {
                let layout = w
                    .frame
                    .layout
                    .ok_or_else(|| missing("unmapped display surface"))?;
                w.frame.pending.full(layout.full());
            }
            self.place = place;
        }
        if self.input != w.input {
            region::encode(out, w.conn, w.number, w.input.as_ref());
            self.input.clone_from(&w.input);
        }
        for (op, last, value) in [
            (Event::Title, &mut self.title, name(&w.title)),
            (Event::AppId, &mut self.app_id, name(&w.app_id)),
        ] {
            if last.as_slice() != value {
                event(out, op, &[w.conn.as_raw(), w.number], Some(value));
                last.clear();
                last.extend_from_slice(value);
            }
        }
        if !w.frame.pending.empty() {
            pixels(out, w.conn, w.number, &mut w.frame)?;
        }
        Ok(())
    }
}

fn pixels(
    out: &mut Vec<u8>,
    conn: DisplayConnectionId,
    number: u32,
    frame: &mut Frame,
) -> Result<()> {
    let mapped = frame.mapped_layout();
    let layout = mapped
        .or(frame.layout)
        .ok_or_else(|| missing("unmapped display surface"))?;
    let full = [layout.full()];
    let patches = frame.pending.areas();
    let complete = 16 + full[0].bytes();
    // Cropping and rotation touch a different pixel grid. The common
    // untransformed case sends only the pending rectangles, unless they
    // overlap enough for a complete rectangle to cost less.
    let dirty = patches.iter().map(|r| 16 + r.bytes()).sum::<usize>();
    let (rects, len) = if mapped.is_some() || dirty > complete {
        (full.as_slice(), complete)
    } else {
        (patches, dirty)
    };
    let required = 21 + len;
    check(
        out.len() + required <= MAX_RECORD,
        "display frame too large",
    )?;
    out.try_reserve_exact(required).map_err(io::Error::other)?;
    out.push(BUFFER);
    words(
        out,
        &[
            conn.as_raw(),
            number,
            layout.w as u32,
            layout.h as u32,
            rects.len() as u32,
        ],
    );
    for r in rects {
        words(
            out,
            &[
                r.left as u32,
                r.top as u32,
                (r.right - r.left) as u32,
                (r.bottom - r.top) as u32,
            ],
        );
    }
    let first = out.len();
    if mapped.is_some() {
        frame.append_mapped_pixels(out);
    } else {
        for r in rects {
            let width = (r.right - r.left) as usize;
            for y in r.top as usize..r.bottom as usize {
                let start = (y * layout.w + r.left as usize) * 4;
                out.extend_from_slice(&frame.pixels[start..start + width * 4]);
            }
        }
    }
    debug_assert_eq!(out.len() - first, len - 16 * rects.len());
    // wl_shm ARGB/XRGB -> STREAM RGBA, preserving premultiplied alpha.
    for rgba in out[first..].chunks_exact_mut(4) {
        rgba.swap(0, 2);
    }
    frame.pending.clear();
    Ok(())
}
