//! xdg-shell geometry is in surface-local logical coordinates. The host
//! places windows, but Linux clients own their frame and content geometry.
use crate::commit::Changes;
use crate::shm::Frame;
use crate::{DisplayConnectionId, Handle, Id, Result, Session, check, emit, missing};
use std::collections::VecDeque;
use wayland_backend::protocol::Argument::{Array, Int, Uint};

pub const MAXIMIZED: u32 = 1;
pub const FULLSCREEN: u32 = 2;
pub const MINIMIZED: u32 = 4;

pub const TOP: &str = "top";
pub const POPUP: &str = "popup";
pub const SUB: &str = "sub";
pub const CURSOR: &str = "cursor";
pub const DND_ICON: &str = "drag";

// Ordered add/subtract requests. None is the initial infinite region.
pub type InputRegion = Vec<(bool, i32, i32, i32, i32)>;

pub struct Window {
    pub conn: DisplayConnectionId,
    pub number: u32,
    pub kind: Option<&'static str>,
    pub extent: (i32, i32),
    pub geometry: (i32, i32),
    pub position: (i32, i32),
    pub parent: Option<Id>,
    pub title: Vec<u8>,
    pub app_id: Vec<u8>,
    pub frame: Frame,
    pub xdg: Option<Id>,
    pub role: Option<Id>,
    pub configured: bool,
    pub popup_size: (i32, i32),
    pub popup_grabbed: bool,
    positioner: Option<Positioner>,
    pub input: Option<InputRegion>,
    pub scale: u32,
    pub view: (i32, i32),
    pub destination: (i32, i32),
    pub state: u32,
    pub z: i32,
    pub viewport: Option<Id>,
    pub fractional: Option<Id>,
    pub decoration: Option<Id>,
    pub pending: Changes,
    pub waiting: Vec<Id>,
    pub feedback: crate::presentation::Feedback,
    pub hidden: bool,
    pub activated: bool,
    pub cached: Option<Changes>,
    pub sync: bool,
    pub pending_parent: bool,
    pub minimum: (i32, i32),
    pub maximum: (i32, i32),
    pub origin: (i32, i32),
    pub transform: i32,
    pub source: Option<(i32, i32, i32, i32)>,
    floating: (i32, i32),
    pub tiled: u32,
    sent: VecDeque<(u32, i32, i32)>,
}

#[derive(Default, Clone, Copy)]
pub struct Positioner {
    pub anchor_rect: (i32, i32, i32, i32),
    pub anchor: u32,
    pub gravity: u32,
    pub size: (i32, i32),
    pub offset: (i32, i32),
    pub adjust: u32,
    pub reactive: bool,
}

fn axes(edge: u32) -> (i32, i32) {
    let x = match edge {
        3 | 5 | 6 => -1,
        4 | 7 | 8 => 1,
        _ => 0,
    };
    let y = match edge {
        1 | 5 | 7 => -1,
        2 | 6 | 8 => 1,
        _ => 0,
    };
    (x, y)
}

impl Positioner {
    fn axis(&self, vertical: bool, parent: i32, bounds: i32) -> (i32, i32) {
        let (x, y, w, h) = self.anchor_rect;
        let (ax, ay) = axes(self.anchor);
        let (gx, gy) = axes(self.gravity);
        let (start, len, anchor, gravity, size, offset) = if vertical {
            (y, h, ay, gy, self.size.1, self.offset.1)
        } else {
            (x, w, ax, gx, self.size.0, self.offset.0)
        };
        // xdg_positioner.constraint_adjustment has an X/Y pair per policy.
        let policy = self.adjust >> u32::from(vertical);
        let position =
            |dir| start + len * (1 + dir * anchor) / 2 - size * (1 - dir * gravity) / 2 + offset;
        let low = -parent;
        let high = bounds - parent;
        let mut pos = position(1);
        let fits = |p: i32| p >= low && p + size <= high;
        if !fits(pos) && policy & 4 != 0 && fits(position(-1)) {
            pos = position(-1);
        }
        if policy & 1 != 0 {
            pos = pos.clamp(low, (high - size).max(low));
        }
        if policy & 16 != 0 && pos < high && pos + size > low {
            return (pos.max(low), (pos + size).min(high) - pos.max(low));
        }
        (pos, size)
    }
}

impl Window {
    pub fn new(conn: DisplayConnectionId, number: u32) -> Self {
        Self {
            conn,
            number,
            kind: None,
            extent: (0, 0),
            geometry: (0, 0),
            position: (0, 0),
            parent: None,
            title: Vec::new(),
            app_id: Vec::new(),
            frame: Frame::default(),
            xdg: None,
            role: None,
            configured: false,
            popup_size: (0, 0),
            popup_grabbed: false,
            positioner: None,
            input: None,
            scale: 1,
            view: (0, 0),
            destination: (0, 0),
            state: 0,
            z: 0,
            viewport: None,
            fractional: None,
            decoration: None,
            pending: Changes::default(),
            waiting: Vec::new(),
            feedback: crate::presentation::Feedback::default(),
            hidden: false,
            activated: false,
            cached: None,
            sync: false,
            pending_parent: false,
            minimum: (0, 0),
            maximum: (0, 0),
            origin: (0, 0),
            transform: 0,
            source: None,
            floating: (0, 0),
            tiled: 0,
            sent: VecDeque::new(),
        }
    }

    pub(crate) fn accepts(&self, x: i32, y: i32) -> bool {
        let Some(region) = &self.input else {
            return true;
        };
        region
            .iter()
            .rev()
            .find(|&&(_, l, t, w, h)| {
                x >= l && x < l.saturating_add(w) && y >= t && y < t.saturating_add(h)
            })
            .is_some_and(|op| op.0)
    }

    fn geometry_size(&self) -> (i32, i32) {
        if self.extent.0 > 0 {
            return self.extent;
        }
        self.surface_size()
    }

    pub(crate) fn surface_size(&self) -> (i32, i32) {
        if self.view.0 > 0 {
            return self.view;
        }
        self.frame
            .mapped_layout()
            .or(self.frame.layout)
            .map_or((0, 0), |layout| {
                (
                    (layout.w as u32).div_ceil(self.scale) as i32,
                    (layout.h as u32).div_ceil(self.scale) as i32,
                )
            })
    }

    pub fn role(&mut self, kind: &'static str, role: Id) -> Result<()> {
        check(self.kind.is_none(), "surface already has a role")?;
        self.kind = Some(kind);
        self.role = Some(role);
        Ok(())
    }

    fn size(&self, desktop: (i32, i32), bounds: (i32, i32)) -> (i32, i32) {
        if self.state & FULLSCREEN != 0 {
            return desktop;
        }
        if self.state & MAXIMIZED != 0 {
            return bounds;
        }
        let clamp = |size: i32, min: i32, max: i32| {
            if size == 0 {
                return 0;
            }
            if max > 0 { size.min(max) } else { size }.max(min)
        };
        (
            clamp(self.floating.0, self.minimum.0, self.maximum.0),
            clamp(self.floating.1, self.minimum.1, self.maximum.1),
        )
    }
}

impl Session {
    fn local_origin(&self, mut id: Id) -> Result<(Id, i32, i32)> {
        let (mut x, mut y) = (0, 0);
        for _ in 0..=self.windows.len() {
            let w = self
                .windows
                .get(&id)
                .ok_or_else(|| missing("window gone"))?;
            if w.kind != Some(SUB) {
                return Ok((id, x, y));
            }
            x += w.position.0;
            y += w.position.1;
            id = w.parent.clone().ok_or_else(|| missing("missing parent"))?;
        }
        Err(missing("subsurface cycle"))
    }

    pub fn input_target(&self, mut id: Id, position: Option<(i32, i32)>) -> Result<(Id, i32, i32)> {
        let (mut x, mut y) = position.unwrap_or_default();
        if position.is_some()
            && let Some(grab) = self.seat.grab_surface()
        {
            let (root, sx, sy) = self.local_origin(id)?;
            let (other, dx, dy) = self.local_origin(grab.clone())?;
            check(root == other, "pointer grabbed by another window")?;
            return Ok((
                grab.clone(),
                x.saturating_add((sx - dx).saturating_mul(256)),
                y.saturating_add((sy - dy).saturating_mul(256)),
            ));
        }
        for _ in 0..=self.windows.len() {
            let w = self
                .windows
                .get(&id)
                .ok_or_else(|| missing("window gone"))?;
            if position.is_some() && w.accepts(x.div_euclid(256), y.div_euclid(256))
                || position.is_none() && w.kind == Some(TOP)
            {
                return Ok((id, x, y));
            }
            check(
                w.kind == Some(SUB) || position.is_none() && w.kind == Some(POPUP),
                "point outside input region",
            )?;
            id = w.parent.clone().ok_or_else(|| missing("missing parent"))?;
            x = x.saturating_add(w.position.0 * 256);
            y = y.saturating_add(w.position.1 * 256);
        }
        Err(missing("subsurface cycle"))
    }

    pub fn link(&self, id: &Id) -> Result<Id> {
        self.links
            .get(id)
            .cloned()
            .ok_or_else(|| missing("no role link"))
    }
    pub fn window(&mut self, id: &Id) -> Result<&mut Window> {
        self.windows
            .get_mut(id)
            .ok_or_else(|| missing("unknown surface"))
    }
    pub fn role(&mut self, id: &Id) -> Result<&mut Window> {
        self.window(&self.link(id)?)
    }

    pub fn place_popup(&mut self, id: &Id, pos: Positioner) -> Result<()> {
        check(
            pos.size.0 > 0 && pos.anchor_rect.2 > 0,
            "incomplete popup geometry",
        )?;
        let parent = self
            .windows
            .get(id)
            .and_then(|w| w.parent.as_ref())
            .and_then(|key| self.windows.get(key))
            .ok_or_else(|| missing("missing popup parent"))?;
        let origin = parent.origin;
        let (x, width) = pos.axis(false, origin.0, self.output.width);
        let (y, height) = pos.axis(true, origin.1, self.output.height);
        let w = self.window(id)?;
        w.position = (x, y);
        w.origin = (origin.0.saturating_add(x), origin.1.saturating_add(y));
        w.popup_size = (width, height);
        w.positioner = pos.reactive.then_some(pos);
        Ok(())
    }

    // Re-evaluate a reactive positioner relative to its current parent.
    // Nested menus also move when a non-reactive parent popup moves.
    pub fn reposition_popups(&mut self, h: &Handle, root: &Id) -> Result<()> {
        let mut parents = vec![root.clone()];
        while let Some(parent) = parents.pop() {
            let origin = self.window(&parent)?.origin;
            let children: Vec<_> = self
                .windows
                .iter()
                .filter(|(_, w)| w.kind == Some(POPUP) && w.parent.as_ref() == Some(&parent))
                .map(|(id, _)| id.clone())
                .collect();
            for id in children {
                let w = self.window(&id)?;
                if let Some(pos) = w.positioner {
                    let old = (w.position, w.popup_size);
                    self.place_popup(&id, pos)?;
                    let w = self.window(&id)?;
                    if w.configured && old != (w.position, w.popup_size) {
                        self.configure(h, &id, 0)?;
                    }
                } else {
                    w.origin = (
                        origin.0.saturating_add(w.position.0),
                        origin.1.saturating_add(w.position.1),
                    );
                }
                parents.push(id);
            }
        }
        Ok(())
    }

    pub fn configure(&mut self, h: &Handle, id: &Id, cause: u32) -> Result<()> {
        let active = self.seat.active_surface() == Some(id);
        let serial = self.seat.serial();
        let desktop = (self.output.width, self.output.height);
        let bounds = match self.output.bounds {
            (0, _) | (_, 0) => desktop,
            b => b,
        };
        let w = self
            .windows
            .get_mut(id)
            .ok_or_else(|| missing("window gone"))?;
        let Some(role) = &w.role else { return Ok(()) };
        let version = h.object_info(role.clone()).map_or(0, |info| info.version);
        let suspended =
            (self.frames.suspended || w.hidden || w.state & MINIMIZED != 0) && version >= 6;
        let (width, height) = match w.kind {
            Some(TOP) => {
                // Both built-in viewers delegate decorations to applications.
                if let Some(decoration) = &w.decoration {
                    const CLIENT_SIDE: u32 = 1;
                    emit(h, decoration, "configure", vec![Uint(CLIENT_SIDE)])?;
                }
                if !w.configured {
                    // xdg_toplevel.wm_capabilities: maximize, fullscreen, minimize.
                    let caps: Vec<_> = [2u32, 3, 4]
                        .into_iter()
                        .flat_map(u32::to_ne_bytes)
                        .collect();
                    emit(h, role, "wm_capabilities", vec![Array(Box::new(caps))])?;
                }
                emit(
                    h,
                    role,
                    "configure_bounds",
                    vec![Int(bounds.0), Int(bounds.1)],
                )?;
                let (width, height) = w.size(desktop, bounds);
                let mut states = Vec::with_capacity(24);
                for (present, code) in [
                    (w.state & MAXIMIZED != 0, 1u32),
                    (w.state & FULLSCREEN != 0, 2),
                    (active, 4),
                    (version >= 2 && w.tiled & 4 != 0, 5),
                    (version >= 2 && w.tiled & 8 != 0, 6),
                    (version >= 2 && w.tiled & 1 != 0, 7),
                    (version >= 2 && w.tiled & 2 != 0, 8),
                    (suspended, 9),
                ] {
                    if present {
                        states.extend(code.to_ne_bytes());
                    }
                }
                emit(
                    h,
                    role,
                    "configure",
                    vec![Int(width), Int(height), Array(Box::new(states))],
                )?;
                (width, height)
            }
            Some(POPUP) => {
                let (width, height) = w.popup_size;
                emit(
                    h,
                    role,
                    "configure",
                    vec![
                        Int(w.position.0),
                        Int(w.position.1),
                        Int(width),
                        Int(height),
                    ],
                )?;
                (width, height)
            }
            _ => return Ok(()),
        };
        emit(
            h,
            w.xdg
                .as_ref()
                .ok_or_else(|| missing("missing xdg_surface"))?,
            "configure",
            vec![Uint(serial)],
        )?;
        w.activated = active;
        w.configured = true;
        // Several resizes may be in flight. Only an ack's matching dimensions
        // can complete that viewer request. Bound history for a stalled client.
        if w.sent.len() == 64 {
            w.sent.pop_front();
        }
        w.sent.push_back((serial, width, height));
        let event_state = (w.state & (MAXIMIZED | FULLSCREEN))
            | if active { 4 } else { 0 }
            | if suspended { 8 } else { 0 }
            | w.tiled << 4;
        self.events
            .configure(w.conn, w.number, serial, width, height, event_state, cause);
        Ok(())
    }

    pub fn ack(&mut self, id: &Id, serial: u32) -> Result<()> {
        let surface = self.link(id)?;
        let w = self
            .windows
            .get_mut(&surface)
            .ok_or_else(|| missing("window gone"))?;
        if let Some(index) = w.sent.iter().position(|item| item.0 == serial) {
            let (_, width, height) = w.sent[index];
            w.sent.drain(..=index);
            self.events.acked(w.conn, w.number, serial, width, height);
        }
        Ok(())
    }

    pub fn reconfigure(&mut self, h: &Handle) -> Result<()> {
        let tops: Vec<_> = self
            .windows
            .iter()
            .filter(|(_, w)| w.configured && w.kind == Some(TOP))
            .map(|(id, _)| id.clone())
            .collect();
        for id in tops {
            self.configure(h, &id, 0)?;
            self.reposition_popups(h, &id)?;
        }
        Ok(())
    }

    // Only the viewer chooses the active window. Mapping another surface
    // must not redirect keystrokes or claim focus for multiple clients.
    pub fn focus(&mut self, h: &Handle, id: &Id, conn: DisplayConnectionId) -> Result<()> {
        let old = self.seat.active_surface().cloned();
        let w = self.window(id)?;
        if old.as_ref() == Some(id)
            || w.kind != Some(TOP)
            || w.conn != conn
            || w.state & MINIMIZED != 0
        {
            return Ok(());
        }
        self.seat.focus(h, id, conn)?;
        if let Some(previous) = old {
            self.configure(h, &previous, 0)?;
        }
        self.configure(h, id, 0)
    }

    pub fn keyboard_leave(&mut self, h: &Handle, conn: DisplayConnectionId) -> Result<()> {
        let Some(id) = self.seat.active_surface().cloned() else {
            return Ok(());
        };
        if self.window(&id)?.conn == conn {
            self.seat.keyboard_leave(h)?;
            self.configure(h, &id, 0)?;
        }
        Ok(())
    }

    pub fn resize(
        &mut self,
        h: &Handle,
        id: &Id,
        width: u32,
        height: u32,
        cause: u32,
    ) -> Result<()> {
        check(width <= 32768 && height <= 32768, "invalid resize")?;
        let w = self.window(id)?;
        if w.state & (FULLSCREEN | MAXIMIZED) == 0 {
            w.floating = (width as i32, height as i32);
            self.configure(h, id, cause)?;
        }
        Ok(())
    }
    pub fn tile(
        &mut self,
        h: &Handle,
        id: &Id,
        edges: u32,
        width: u32,
        height: u32,
        cause: u32,
    ) -> Result<()> {
        self.window(id)?.tiled = edges & 15;
        self.resize(h, id, width, height, cause)
    }

    pub fn set_position(&mut self, h: &Handle, id: &Id, x: i32, y: i32) -> Result<()> {
        check(
            x.unsigned_abs() <= 32768 && y.unsigned_abs() <= 32768,
            "invalid position",
        )?;
        let w = self.window(id)?;
        if w.origin == (x, y) {
            return Ok(());
        }
        w.origin = (x, y);
        self.reposition_popups(h, id)
    }
    pub fn close(&mut self, h: &Handle, id: &Id) -> Result<()> {
        if let Some(role) = &self.window(id)?.role {
            emit(h, role, "close", vec![])?;
        }
        Ok(())
    }

    pub fn maximize(&mut self, h: &Handle, id: &Id, on: bool, cause: u32) -> Result<()> {
        self.set_state(h, id, MAXIMIZED, on, cause)
    }

    pub fn fullscreen(&mut self, h: &Handle, id: &Id, on: bool, cause: u32) -> Result<()> {
        self.set_state(h, id, FULLSCREEN, on, cause)
    }

    pub fn minimize(&mut self, h: &Handle, id: &Id, on: bool) -> Result<()> {
        self.set_state(h, id, MINIMIZED, on, 0)
    }

    pub fn set_state(
        &mut self,
        h: &Handle,
        id: &Id,
        flag: u32,
        on: bool,
        cause: u32,
    ) -> Result<()> {
        if flag == MINIMIZED && on && self.seat.active_surface() == Some(id) {
            self.seat.keyboard_leave(h)?;
        }
        let w = self.window(id)?;
        if on && w.state & (FULLSCREEN | MAXIMIZED) == 0 {
            w.floating = w.geometry_size();
        }
        if on {
            w.state |= flag;
        } else {
            w.state &= !flag;
        }
        if w.configured {
            self.configure(h, id, cause)?;
        }
        if flag == MINIMIZED {
            self.cancel_hidden_touches(h)?;
            self.schedule_visible_frames();
        }
        Ok(())
    }
}
