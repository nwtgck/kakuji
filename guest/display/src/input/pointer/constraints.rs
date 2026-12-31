//! The viewer asks the browser to lock the pointer. A guest request only
//! expresses intent: absolute motion stops after the browser confirms it.
use super::{RequestArg, Seat};
use crate::bridge::{ConstraintArea, Events};
use crate::shell::InputRegion;
use crate::{DisplayConnectionId, Handle, Id, Result, Session, Window, check, emit, missing};
use std::collections::HashMap;
use wayland_backend::protocol::Argument::{Fixed, NewId, Object, Uint};

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Requested,
    Locked,
    Confined,
}

struct Constraint {
    object: Id,
    conn: DisplayConnectionId,
    number: u32,
    lock: bool,
    persistent: bool,
    state: State,
    region: Option<InputRegion>,
    pending: Option<Option<InputRegion>>,
    area: ConstraintArea,
}

#[derive(Default)]
pub(super) struct Constraints {
    surfaces: HashMap<Id, Constraint>,
    announced: Option<(DisplayConnectionId, u32)>,
}

impl Constraints {
    pub(super) fn forget_viewer(&mut self) {
        self.announced = None;
    }

    pub(super) fn remove(&mut self, id: &Id) {
        self.surfaces
            .retain(|surface, c| surface != id && &c.object != id);
    }

    pub(super) fn flush(&mut self, events: &mut Events) {
        let want = self
            .surfaces
            .values()
            .find(|c| matches!(c.state, State::Requested | State::Locked))
            .map(|c| (c.conn, c.number));
        if self.announced == want {
            return;
        }
        if let Some((conn, _)) = self.announced {
            events.pointer_lock(conn, 0);
        }
        if let Some((conn, number)) = want {
            events.pointer_lock(conn, number);
        }
        self.announced = want;
    }

    pub(super) fn active(&self, id: &Id) -> bool {
        self.surfaces
            .get(id)
            .is_some_and(|c| matches!(c.state, State::Locked | State::Confined))
    }

    pub(super) fn motion(&self, id: &Id, pos: (i32, i32)) -> Option<(i32, i32)> {
        if let Some(c) = self.surfaces.get(id) {
            match c.state {
                State::Locked => return None,
                State::Confined => return c.area.nearest(pos),
                State::Idle | State::Requested => {}
            }
        }
        Some(pos)
    }

    pub(super) fn enter(&mut self, h: &Handle, id: &Id, pos: (i32, i32)) -> Result<()> {
        let Some(c) = self.surfaces.get_mut(id) else {
            return Ok(());
        };
        if !matches!(c.state, State::Idle | State::Requested) {
            return Ok(());
        }
        if c.area.nearest(pos) != Some(pos) {
            c.state = State::Idle;
        } else if c.lock {
            c.state = State::Requested;
        } else {
            emit(h, &c.object, "confined", vec![])?;
            c.state = State::Confined;
        }
        Ok(())
    }

    pub(super) fn leave(&mut self, h: &Handle, id: &Id) -> Result<()> {
        let Some(c) = self.surfaces.get_mut(id) else {
            return Ok(());
        };
        let done = match c.state {
            State::Locked => "unlocked",
            State::Confined => "unconfined",
            State::Idle | State::Requested => {
                // A refused or withdrawn request never became active and
                // does not consume the one-shot lifetime.
                c.state = State::Idle;
                return Ok(());
            }
        };
        emit(h, &c.object, done, vec![])?;
        if c.persistent {
            c.state = State::Idle;
        } else {
            self.surfaces.remove(id);
        }
        Ok(())
    }
}

impl Session {
    pub fn constraint_request(
        &mut self,
        h: &Handle,
        object: &Id,
        name: &str,
        args: &[RequestArg],
    ) -> Result<()> {
        let region = |id: &Id| -> Result<Option<InputRegion>> {
            if id.is_null() {
                return Ok(None);
            }
            Ok(Some(
                self.regions
                    .get(id)
                    .ok_or_else(|| missing("unknown constraint region"))?
                    .clone(),
            ))
        };
        match (name, args) {
            (
                "lock_pointer" | "confine_pointer",
                [
                    NewId(key),
                    Object(surface),
                    Object(pointer),
                    Object(area),
                    Uint(lifetime),
                ],
            ) => {
                let w = self
                    .windows
                    .get(surface)
                    .ok_or_else(|| missing("missing constraint surface"))?;
                let p = &mut self.seat.pointer;
                check(p.devices.contains(pointer), "missing pointer")?;
                check(
                    !p.constraints.surfaces.contains_key(surface),
                    "surface already constrained",
                )?;
                check(matches!(lifetime, 1 | 2), "constraint lifetime")?;
                let input = region(area)?;
                let mut effective = ConstraintArea::default();
                effective.update(w, input.as_ref())?;
                p.constraints.surfaces.insert(
                    surface.clone(),
                    Constraint {
                        object: key.clone(),
                        conn: w.conn,
                        number: w.number,
                        lock: name == "lock_pointer",
                        persistent: *lifetime == 2,
                        state: State::Idle,
                        region: input,
                        pending: None,
                        area: effective,
                    },
                );
                if p.focus.as_ref().is_some_and(|f| &f.surface == surface) {
                    p.constraints.enter(h, surface, p.position)?;
                }
            }
            ("set_region", [Object(area)]) => {
                if let Some(c) = self
                    .seat
                    .pointer
                    .constraints
                    .surfaces
                    .values_mut()
                    .find(|c| &c.object == object)
                {
                    c.pending = Some(region(area)?);
                }
            }
            // Cursor warp hints are advisory. A browser cannot reposition
            // the desktop cursor when it gives up pointer lock.
            ("set_cursor_position_hint", [Fixed(_), Fixed(_)]) | ("destroy", []) => {}
            _ => return Err(missing("invalid pointer constraint")),
        }
        Ok(())
    }
}

impl Seat {
    pub fn pointer_lock_granted(
        &mut self,
        h: &Handle,
        conn: DisplayConnectionId,
        number: u32,
    ) -> Result<()> {
        let p = &mut self.pointer;
        if let Some(focus) = &p.focus
            && let Some(c) = p.constraints.surfaces.get_mut(&focus.surface)
            && (c.conn, c.number) == (conn, number)
            && c.state == State::Requested
            && p.constraints.announced == Some((conn, number))
        {
            emit(h, &c.object, "locked", vec![])?;
            c.state = State::Locked;
        }
        Ok(())
    }

    pub fn pointer_lock_lost(&mut self, h: &Handle, conn: DisplayConnectionId) -> Result<()> {
        let p = &mut self.pointer;
        if let Some(f) = &p.focus
            && f.conn == conn
            && p.constraints
                .surfaces
                .get(&f.surface)
                .is_some_and(|c| c.state == State::Locked)
        {
            p.constraints.leave(h, &f.surface)?;
            p.constraints.enter(h, &f.surface, p.position)?;
        }
        Ok(())
    }

    pub fn constraint_commit(&mut self, h: &Handle, id: &Id, w: &Window) -> Result<()> {
        let p = &mut self.pointer;
        let Some(c) = p.constraints.surfaces.get_mut(id) else {
            return Ok(());
        };
        if let Some(input) = c.pending.take() {
            c.region = input;
        }
        c.area.update(w, c.region.as_ref())?;
        if p.focus.as_ref().is_none_or(|f| &f.surface != id) {
            return Ok(());
        }
        if c.state == State::Confined {
            let Some(pos) = c.area.nearest(p.position) else {
                return p.constraints.leave(h, id);
            };
            if p.position != pos {
                p.position = pos;
                let time = self.start.elapsed().as_millis() as u32;
                p.send(h, id, "motion", &[Uint(time), Fixed(pos.0), Fixed(pos.1)])?;
            }
        }
        p.constraints.enter(h, id, p.position)
    }
}
