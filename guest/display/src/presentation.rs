//! Presentation is relative to the guest's virtual output. Its observable
//! boundary is the completed handoff to the display link. There is no host
//! scanout timestamp, retrace counter, hardware clock, or refresh guarantee.
use crate::{Handle, Id, Result, Session, Viewer, check, emit};
use rustix::time::{ClockId, clock_gettime};
use wayland_backend::protocol::Argument::{Object, Uint};

#[derive(Default)]
pub struct Feedback(Vec<Id>);

impl Feedback {
    pub fn request(&mut self, id: Id) -> Result<()> {
        check(self.0.len() < 256, "too many presentation requests")?;
        self.0.push(id);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn discard(&mut self, h: &Handle) {
        for id in self.0.drain(..) {
            // Also used during client destruction, when the resource may
            // already be gone.
            let _ = emit(h, &id, "discarded", vec![]);
        }
    }

    fn presented(&mut self, h: &Handle, outputs: &[Id]) -> Result<()> {
        let clock = clock_gettime(ClockId::Monotonic);
        for id in self.0.drain(..) {
            for output in outputs.iter().filter(|out| out.same_client_as(&id)) {
                emit(h, &id, "sync_output", vec![Object(output.clone())])?;
            }
            emit(
                h,
                &id,
                "presented",
                vec![
                    Uint((clock.tv_sec >> 32) as u32),
                    Uint(clock.tv_sec as u32),
                    Uint(clock.tv_nsec as u32),
                    Uint(0),
                    Uint(0),
                    Uint(0),
                    Uint(0),
                ],
            )?;
        }
        Ok(())
    }
}

impl Session {
    pub fn finish_feedback(&mut self, h: &Handle, viewer: Option<&Viewer>) -> Result<()> {
        if !std::mem::take(&mut self.feedback_due) {
            return Ok(());
        }
        let submitted: Vec<_> = self
            .windows
            .iter()
            .filter(|(_, w)| !w.feedback.is_empty())
            .map(|(id, _)| id.clone())
            .collect();
        for id in submitted {
            let w = &self.windows[&id];
            let shown = viewer.filter(|_| {
                self.frames.attached
                    && !self.frames.suspended
                    && w.frame.layout.is_some()
                    && !w.pending_parent
                    && self.can_redraw(&id)
            });
            match shown.and_then(|viewer| viewer.frame_sent(self, w)) {
                None => self.window(&id)?.feedback.discard(h),
                Some(true) => {
                    let mut feedback = std::mem::take(&mut self.window(&id)?.feedback);
                    feedback.presented(h, &self.output.resources)?;
                }
                // No extra polling. The pending socket write will wake us.
                Some(false) => self.feedback_due = true,
            }
        }
        Ok(())
    }
}
