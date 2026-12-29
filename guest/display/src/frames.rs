//! Frame callbacks pace redraw requests only. Buffer release, seat events,
//! the last submitted image, and the clipboard are independent of the clock.
use crate::shell::{MINIMIZED, TOP};
use crate::{Handle, Id, Result, Session, emit};
use rustix::event::Timespec;
use std::time::{Duration, Instant};
use wayland_backend::protocol::Argument::Uint;

#[derive(Default)]
pub struct FrameClock {
    pub suspended: bool,
    pub attached: bool,
    next: Option<Instant>,
    last: Option<Instant>,
}

impl FrameClock {
    fn interval(&self) -> Duration {
        // Keep clients making progress before the first viewer and while a
        // tab is inactive, at the same idle cadence as the previous relay.
        Duration::from_millis(if self.attached && !self.suspended {
            16
        } else {
            256
        })
    }

    pub fn request(&mut self) {
        if self.next.is_none() {
            self.next = Some(self.last.unwrap_or_else(Instant::now) + self.interval());
        }
    }

    pub fn timeout(&self) -> Option<Timespec> {
        self.next.map(|next| Timespec {
            tv_sec: 0,
            tv_nsec: next.saturating_duration_since(Instant::now()).as_nanos() as i64,
        })
    }
}

impl Session {
    pub fn can_redraw(&self, id: &Id) -> bool {
        let mut current = self.windows.get(id);
        for _ in 0..self.windows.len() {
            let Some(w) = current else { return true };
            if w.kind == Some(TOP) {
                return !w.hidden && w.state & MINIMIZED == 0;
            }
            current = w
                .parent
                .as_ref()
                .and_then(|parent| self.windows.get(parent));
        }
        true
    }

    // Only arm a timer when a visible surface has requested a callback.
    // A hidden window becoming visible must also wake any children of it.
    pub fn schedule_visible_frames(&mut self) {
        self.frames.next = None;
        if self
            .windows
            .iter()
            .any(|(id, w)| !w.waiting.is_empty() && self.can_redraw(id))
        {
            self.frames.request();
        }
    }

    pub fn finish_frames(&mut self, h: &Handle) -> Result<()> {
        let Some(next) = self.frames.next else {
            return Ok(());
        };
        let now = Instant::now();
        if next > now {
            return Ok(());
        }
        self.frames.next = None;
        self.frames.last = Some(now);
        let time = self.seat.tick();
        let ready: Vec<_> = self
            .windows
            .iter()
            .filter(|(id, w)| !w.waiting.is_empty() && self.can_redraw(id))
            .map(|(id, _)| id.clone())
            .collect();
        for id in ready {
            for callback in self.window(&id)?.waiting.drain(..) {
                emit(h, &callback, "done", vec![Uint(time)])?;
            }
        }
        Ok(())
    }

    pub fn set_visible(&mut self, h: &Handle, id: &Id, visible: bool) -> Result<()> {
        let w = self.window(id)?;
        if w.kind != Some(TOP) || w.hidden != visible {
            return Ok(());
        }
        w.hidden = !visible;
        let notify = w.state & MINIMIZED == 0 && w.wants_visibility(h) && !self.frames.suspended;
        if notify {
            self.configure(h, id, 0)?;
        }
        self.cancel_hidden_touches(h)?;
        self.schedule_visible_frames();
        Ok(())
    }

    pub fn set_suspended(&mut self, h: &Handle, value: bool) -> Result<()> {
        self.update_viewer(h, true, value)
    }

    pub fn viewer_gone(&mut self, h: &Handle) -> Result<()> {
        self.update_viewer(h, false, true)
    }

    fn update_viewer(&mut self, h: &Handle, attached: bool, suspended: bool) -> Result<()> {
        if self.frames.attached == attached && self.frames.suspended == suspended {
            return Ok(());
        }
        let old = self.frames.suspended;
        self.frames.attached = attached;
        self.frames.suspended = suspended;
        let mut notify = Vec::new();
        for (id, w) in &mut self.windows {
            let was = old || w.hidden;
            // Visibility is per viewer. The next one chooses its own windows.
            let untile = !attached && w.tiled != 0;
            if !attached && w.kind == Some(TOP) {
                w.hidden = false;
                w.tiled = 0;
                w.origin = (0, 0);
            }
            if ((untile || !attached && w.activated) && w.configured && w.xdg.is_some())
                || (was != (suspended || w.hidden)
                    && w.state & MINIMIZED == 0
                    && w.wants_visibility(h))
            {
                notify.push(id.clone());
            }
        }
        for id in notify {
            self.configure(h, &id, 0)?;
        }
        self.schedule_visible_frames();
        Ok(())
    }
}

impl crate::Window {
    fn wants_visibility(&self, h: &Handle) -> bool {
        self.kind == Some(TOP)
            && self.configured
            && self.xdg.is_some()
            && self
                .role
                .as_ref()
                .is_some_and(|id| h.object_info(id.clone()).is_ok_and(|obj| obj.version >= 6))
    }
}

#[cfg(test)]
impl FrameClock {
    pub fn advance(&mut self) {
        self.next = self.next.map(|_| Instant::now());
    }
}
