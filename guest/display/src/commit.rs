//! wl_surface pending state is distinct from the last displayed pixels.
//! Synchronized subsurfaces latch changes on their *own* commit and become
//! visible on their parent's commit. Retain the application's attached file
//! until then rather than allocating another copy of the surface.
use crate::shell::{InputRegion, POPUP, SUB, TOP, Window};
use crate::shm::{Buffer, Frame, Rect};
use crate::{Handle, Id, Result, Session, check, emit, missing};

use std::collections::HashMap;

const FRAME_BUDGET: usize = 128 * 1024 * 1024;
const MAX_CALLBACKS: usize = 256;

#[derive(Default)]
pub struct Changes {
    // A parent commit captures child relationships *and* the content
    // committed so far by those children. Later child commits wait for a
    // later parent commit even if a grandparent hasn't published us yet.
    pub positions: HashMap<Id, (i32, i32)>,
    pub stack: Vec<(Id, Id, bool)>,
    children: Vec<(Id, Self)>,
    pub attach: Option<Option<(Id, Buffer)>>,
    pub input: Option<Option<InputRegion>>,
    pub damage: Rect,
    pub buffer_damage: Rect,
    pub callbacks: Vec<Id>,
    pub feedback: crate::presentation::Feedback,
    pub scale: Option<u32>,
    pub view: Option<(i32, i32)>,
    pub geometry: Option<(i32, i32, i32, i32)>,
    pub offset: Option<(i32, i32)>,
    pub transform: Option<i32>,
    pub source: Option<Option<(i32, i32, i32, i32)>>,
}

impl Changes {
    fn discard(mut self, h: &Handle) {
        self.feedback.discard(h);
        if let Some(Some((buffer, _))) = self.attach {
            let _ = emit(h, &buffer, "release", vec![]);
        }
        for callback in self.callbacks {
            let _ = h.destroy_object::<Session>(&callback);
        }
        for (_, child) in self.children {
            child.discard(h);
        }
    }

    fn discard_child(&mut self, h: &Handle, role: &Id) {
        self.positions.remove(role);
        self.stack.retain(|(key, _, _)| key != role);
        if let Some(index) = self.children.iter().position(|(key, _)| key == role) {
            self.children.swap_remove(index).1.discard(h);
        } else {
            for (_, child) in &mut self.children {
                child.discard_child(h, role);
            }
        }
    }

    pub fn callback(&mut self, id: Id) -> Result<()> {
        check(
            self.callbacks.len() < MAX_CALLBACKS,
            "too many pending frame callbacks",
        )?;
        self.callbacks.push(id);
        Ok(())
    }

    fn merge(&mut self, h: &Handle, mut next: Self) -> Result<()> {
        self.feedback.discard(h);
        self.feedback = next.feedback;
        if let Some(attach) = next.attach {
            if let Some(Some((id, _))) = self.attach.replace(attach)
                && self
                    .attach
                    .as_ref()
                    .and_then(Option::as_ref)
                    .is_none_or(|(current, _)| *current != id)
            {
                emit(h, &id, "release", vec![])?;
            }
        }
        if next.input.is_some() {
            self.input = next.input;
        }
        self.damage = self.damage.union(next.damage);
        self.buffer_damage = self.buffer_damage.union(next.buffer_damage);
        self.scale = next.scale.or(self.scale);
        self.view = next.view.or(self.view);
        self.geometry = next.geometry.or(self.geometry);
        self.offset = next.offset.or(self.offset);
        self.transform = next.transform.or(self.transform);
        self.source = next.source.or(self.source);
        check(
            self.callbacks.len() + next.callbacks.len() <= MAX_CALLBACKS,
            "too many cached frame callbacks",
        )?;
        self.callbacks.append(&mut next.callbacks);
        self.positions.extend(next.positions);
        check(
            self.stack.len() + next.stack.len() <= 512,
            "too many cached stack changes",
        )?;
        self.stack.extend(next.stack);
        for (id, update) in next.children {
            if let Some((_, old)) = self.children.iter_mut().find(|(key, _)| *key == id) {
                old.merge(h, update)?;
            } else {
                self.children.push((id, update));
            }
        }
        Ok(())
    }
}

impl Window {
    pub fn discard_commits(&mut self, h: &Handle) {
        self.feedback.discard(h);
        self.pending.feedback.discard(h);
        if let Some(cached) = self.cached.take() {
            cached.discard(h);
        }
        for callback in self.waiting.drain(..) {
            let _ = h.destroy_object::<Session>(&callback);
        }
    }
}

impl Session {
    pub fn synchronized(&self, id: &Id) -> Result<bool> {
        let mut current = id;
        for _ in 0..=self.windows.len() {
            let Some(window) = self.windows.get(current) else {
                return Ok(false);
            };
            if window.kind != Some(SUB) {
                return Ok(false);
            }
            if window.sync {
                return Ok(true);
            }
            let Some(parent) = window.parent.as_ref() else {
                return Ok(false);
            };
            current = parent;
        }
        Err(missing("cyclic surface tree"))
    }

    pub fn discard_child(&mut self, h: &Handle, role: &Id) {
        for window in self.windows.values_mut() {
            window.pending.discard_child(h, role);
            if let Some(cache) = &mut window.cached {
                cache.discard_child(h, role);
            }
        }
    }

    pub fn commit(&mut self, h: &Handle, id: &Id) -> Result<()> {
        let mut next = std::mem::take(&mut self.window(id)?.pending);
        for w in self.windows.values_mut() {
            if w.kind == Some(SUB)
                && w.parent.as_ref() == Some(id)
                && let Some(role) = &w.role
                && let Some(child) = w.cached.take()
            {
                next.children.push((role.clone(), child));
            }
        }
        if !self.synchronized(id)? {
            return self.apply(h, id, next);
        }
        let window = self.window(id)?;
        if let Some(cache) = &mut window.cached {
            cache.merge(h, next)?;
        } else {
            window.cached = Some(next);
        }
        Ok(())
    }

    pub fn desync(&mut self, h: &Handle, id: &Id) -> Result<()> {
        let w = self.window(id)?;
        if !w.sync {
            return Ok(());
        }
        w.sync = false;
        if !self.synchronized(id)? {
            self.release_sync(h, id)?;
        }
        Ok(())
    }

    // A descendant with its own sync flag still waits for a parent commit.
    fn release_sync(&mut self, h: &Handle, id: &Id) -> Result<()> {
        if let Some(changes) = self.window(id)?.cached.take() {
            self.apply(h, id, changes)?;
        }
        let children: Vec<_> = self
            .windows
            .iter()
            .filter(|(_, w)| w.kind == Some(SUB) && w.parent.as_ref() == Some(id) && !w.sync)
            .map(|(key, _)| key.clone())
            .collect();
        for child in children {
            self.release_sync(h, &child)?;
        }
        Ok(())
    }

    fn apply(&mut self, h: &Handle, id: &Id, mut changes: Changes) -> Result<()> {
        for (role, position) in std::mem::take(&mut changes.positions) {
            let child = self.role(&role)?;
            child.pending_parent = false;
            child.position = position;
        }
        if !changes.stack.is_empty() {
            let children: Vec<_> = self
                .windows
                .iter()
                .filter(|(_, w)| w.kind == Some(SUB) && w.parent.as_ref() == Some(id))
                .map(|(key, _)| key.clone())
                .collect();
            for (role, relative, above) in std::mem::take(&mut changes.stack) {
                let child = self.link(&role)?;
                if !children.contains(&child) || relative != *id && !children.contains(&relative) {
                    continue;
                }
                let mut order = children.clone();
                order.push(id.clone());
                order.sort_unstable_by_key(|key| {
                    if key == id {
                        (0, 0)
                    } else {
                        (self.windows[key].z, self.windows[key].number)
                    }
                });
                order.retain(|key| *key != child);
                let Some(index) = order.iter().position(|key| *key == relative) else {
                    continue;
                };
                order.insert(index + usize::from(above), child);
                let root = order
                    .iter()
                    .position(|key| key == id)
                    .ok_or_else(|| missing("missing parent"))? as i32;
                for (i, key) in order.iter().enumerate() {
                    if key != id {
                        self.window(key)?.z = i as i32 - root;
                    }
                }
            }
        }
        let children = std::mem::take(&mut changes.children);
        self.publish(h, id, changes)?;
        for (role, update) in children {
            let child = self.link(&role)?;
            self.apply(h, &child, update)?;
        }
        Ok(())
    }

    pub(crate) fn make_room(&mut self, id: &Id, bytes: usize, budget: usize) -> Result<()> {
        let mut retained = bytes;
        for (key, w) in &self.windows {
            if key != id {
                retained += w.frame.pixels.capacity();
            }
        }
        if retained <= budget {
            return Ok(());
        }
        // Old resize capacity should never be the sole reason an application
        // loses its display. Reclaim the slack on this slow path only.
        for (key, w) in &mut self.windows {
            if key != id {
                let pixels = &mut w.frame.pixels;
                let before = pixels.capacity();
                pixels.shrink_to_fit();
                retained -= before - pixels.capacity();
                if retained <= budget {
                    return Ok(());
                }
            }
        }
        Err(missing("display memory limit"))
    }

    fn publish(&mut self, h: &Handle, id: &Id, changes: Changes) -> Result<()> {
        let w = self.window(id)?;
        let first = w.frame.layout.is_none();
        if let Some(input) = changes.input {
            w.input = input;
        }
        if let Some((x, y, width, height)) = changes.geometry {
            w.extent = (width, height);
            w.geometry = (x, y);
        }
        if let Some(scale) = changes.scale {
            w.scale = scale;
        }
        if let Some(view) = changes.view {
            w.destination = view;
        }
        if let Some(transform) = changes.transform {
            w.transform = transform;
        }
        if let Some(source) = changes.source {
            w.source = source;
        }
        w.view = match (w.source, w.destination) {
            (Some((_, _, width, height)), (0, 0)) => {
                check(
                    width % 256 == 0 && height % 256 == 0,
                    "fractional source needs a destination",
                )?;
                (width / 256, height / 256)
            }
            _ => w.destination,
        };
        if !w.configured && matches!(w.kind, Some(TOP | POPUP)) {
            self.configure(h, id, 0)?;
        }
        match changes.attach {
            Some(None) => {
                let w = self.window(id)?;
                w.frame = Frame::default();
                w.configured = false;
                w.popup_grabbed = false;
                self.seat.unmap(h, id);
                if !first {
                    self.output.surface(h, id, false)?;
                }
            }
            Some(Some((key, buffer))) => {
                let w = self
                    .windows
                    .get_mut(id)
                    .ok_or_else(|| missing("surface gone"))?;
                if w.kind.is_some() {
                    let layout = buffer.layout;
                    let bytes = layout.w * layout.h * 4;
                    if bytes > w.frame.pixels.capacity() {
                        self.make_room(id, bytes, FRAME_BUDGET)?;
                    }
                    let w = self
                        .windows
                        .get_mut(id)
                        .ok_or_else(|| missing("surface gone"))?;
                    let local =
                        if (w.source.is_some() || w.transform != 0) && !changes.damage.empty() {
                            // Surface-local damage is after rotating and cropping.
                            // Buffer damage below is already in file coordinates.
                            layout.full()
                        } else if w.view.0 > 0 {
                            changes.damage.project(w.view, layout)
                        } else {
                            changes.damage.scale(w.scale)
                        };
                    let damage = changes.buffer_damage.union(local);
                    w.frame.publish(&buffer, damage, &mut self.scratch)?;
                    if first {
                        self.output.surface(h, id, true)?;
                    }
                }
                // A buffer destroyed before commit still has its owned file.
                // Do not send a release to a new object with the same wire ID.
                emit(h, &key, "release", vec![])?;
            }
            None => {}
        }
        let w = self.window(id)?;
        w.frame.map(w.transform, w.source, w.scale)?;
        if w.kind == Some(crate::shell::CURSOR)
            && let Some((x, y)) = changes.offset
        {
            let (conn, number) = (w.conn, w.number);
            self.seat.offset_cursor(conn, number, x, y);
        }
        let w = self.window(id)?;
        w.feedback.discard(h);
        w.feedback = changes.feedback;
        if !w.feedback.is_empty() {
            self.feedback_due = true;
        }
        let w = self.window(id)?;
        if !changes.callbacks.is_empty() {
            check(
                w.waiting.len() + changes.callbacks.len() <= MAX_CALLBACKS,
                "too many committed frame callbacks",
            )?;
            w.waiting.extend(changes.callbacks);
            if self.can_redraw(id) {
                self.frames.request();
            }
        }
        let w = self
            .windows
            .get(id)
            .ok_or_else(|| missing("surface gone"))?;
        self.seat.constraint_commit(h, id, w)?;
        Ok(())
    }
}
