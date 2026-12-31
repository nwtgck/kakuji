//! Wayland data-device drag and drop. The viewer supplies target and
//! coordinates. Data, MIME negotiation and transfer fds stay in the guest.

use super::{Clipboard, new_offer, send_to_guest};
use crate::bridge::Events;
use crate::input::{RequestArg, Seat};
use crate::{DisplayConnectionId, Handle, Id, Result, connection_id, emit};
use std::collections::HashMap;
use std::ffi::CString;
use wayland_backend::protocol::Argument as A;
use wayland_client::protocol::__interfaces::WL_DATA_OFFER_INTERFACE;

const DRAG_START: u32 = 4;
const DRAG_END: u32 = 5;
const COPY: u32 = 1;
const MOVE: u32 = 2;
const ASK: u32 = 4;
const ACTION_VERSION: u32 = 3;

pub(crate) struct DragRequest {
    pub device: Id,
    pub source: Id,
    pub origin: Id,
    pub origin_number: u32,
    pub icon: u32,
    pub serial: u32,
}

struct Receiver {
    device: Id,
    offer: Id,
    accepted: bool,
    action: u32,
}

struct Target {
    surface: Id,
    receivers: Vec<Receiver>,
}

struct Drag {
    conn: DisplayConnectionId,
    button: u32,
    origin: Id,
    number: u32,
    icon: u32,
    source: Option<Id>,
    actions: u32,
    target: Option<Target>,
}

#[derive(Default)]
pub(super) struct DragState {
    actions: HashMap<Id, u32>,
    active: Option<Drag>,
    // A target can request bytes and finish after the physical drop.
    dropped: HashMap<Id, Id>,
    ended: Option<(DisplayConnectionId, u32)>,
}

impl Seat {
    pub fn start_drag(
        &mut self,
        h: &Handle,
        request: DragRequest,
        events: &mut Events,
    ) -> Result<bool> {
        let DragRequest {
            device,
            source,
            origin,
            origin_number,
            icon,
            serial,
        } = request;
        let valid = self.clipboard.drag.active.is_none()
            && self.clipboard.devices.contains(&device)
            && origin.same_client_as(&device)
            && (source.is_null()
                || source.same_client_as(&device) && self.clipboard.sources.contains_key(&source));
        let button = if valid {
            self.take_drag_button(&origin, serial)
        } else {
            None
        };
        let Some(button) = button else {
            if !source.is_null() && source.same_client_as(&device) {
                emit(h, &source, "cancelled", vec![])?;
            }
            return Ok(false);
        };
        let conn = connection_id(h, &origin)?;
        let drag = &mut self.clipboard.drag;
        let actions = drag.actions.get(&source).copied().unwrap_or(COPY);
        drag.flush(events);
        drag.active = Some(Drag {
            conn,
            button,
            origin,
            number: origin_number,
            icon,
            source: (!source.is_null()).then_some(source),
            actions,
            target: None,
        });
        events.interactive(conn, origin_number, DRAG_START, icon);
        Ok(true)
    }

    pub(in crate::input) fn drag_button(&self) -> Option<u32> {
        self.clipboard.drag.active.as_ref().map(|d| d.button)
    }

    pub fn drag_icon(&self, conn: DisplayConnectionId, number: u32) -> bool {
        self.clipboard
            .drag
            .active
            .as_ref()
            .is_some_and(|d| d.conn == conn && d.icon == number)
    }

    pub fn drag_motion(
        &mut self,
        h: &Handle,
        hit: Option<&Id>,
        ms: u32,
        x: i32,
        y: i32,
    ) -> Result<()> {
        let time = self.time(ms);
        let serial = self.serial();
        self.clipboard.motion(h, hit, time, x, y, serial)
    }

    pub fn drag_drop(&mut self, h: &Handle) -> Result<()> {
        self.clipboard.drag.end(h, true)
    }

    pub fn drag_cancel(&mut self, h: &Handle) -> Result<()> {
        self.clipboard.drag.end(h, false)
    }
}

impl Clipboard {
    fn motion(
        &mut self,
        h: &Handle,
        hit: Option<&Id>,
        time: u32,
        x: i32,
        y: i32,
        serial: u32,
    ) -> Result<()> {
        let Some(drag) = &mut self.drag.active else {
            return Ok(());
        };
        // Without an external data source only the origin client can be a destination.
        let hit =
            hit.filter(|surface| drag.source.is_some() || surface.same_client_as(&drag.origin));
        if let Some(target) = &drag.target
            && Some(&target.surface) == hit
        {
            for receiver in &target.receivers {
                emit(
                    h,
                    &receiver.device,
                    "motion",
                    vec![A::Uint(time), A::Fixed(x), A::Fixed(y)],
                )?;
            }
            return Ok(());
        }
        drag.leave(h)?;
        let Some(surface) = hit else { return Ok(()) };
        let mut receivers = Vec::new();
        for device in self.devices.iter().filter(|d| d.same_client_as(surface)) {
            let Ok(info) = h.object_info(device.clone()) else {
                continue;
            };
            let offer = if let Some(source) = &drag.source {
                let Some(types) = self.sources.get(source) else {
                    continue;
                };
                let offer = new_offer(h, device, &WL_DATA_OFFER_INTERFACE, types)?;
                emit(h, &offer, "source_actions", vec![A::Uint(drag.actions)])?;
                offer
            } else {
                Id::null()
            };
            emit(
                h,
                device,
                "enter",
                vec![
                    A::Uint(serial),
                    A::Object(surface.clone()),
                    A::Fixed(x),
                    A::Fixed(y),
                    A::Object(offer.clone()),
                ],
            )?;
            receivers.push(Receiver {
                device: device.clone(),
                offer,
                accepted: drag.source.is_none(),
                action: if info.version < ACTION_VERSION || drag.source.is_none() {
                    COPY
                } else {
                    0
                },
            });
        }
        if !receivers.is_empty() {
            drag.target = Some(Target {
                surface: surface.clone(),
                receivers,
            });
        }
        Ok(())
    }
}

impl Drag {
    fn leave(&mut self, h: &Handle) -> Result<()> {
        if let Some(target) = self.target.take() {
            for receiver in target.receivers {
                emit(h, &receiver.device, "leave", vec![])?;
            }
        }
        Ok(())
    }
}

impl DragState {
    pub(super) fn set_actions(&mut self, source: &Id, mask: u32) {
        self.actions
            .insert(source.clone(), mask & (COPY | MOVE | ASK));
    }
    pub(super) fn detach(&mut self) {
        self.ended = None;
    }

    pub(super) fn request(
        &mut self,
        h: &Handle,
        types: &HashMap<Id, Vec<CString>>,
        id: &Id,
        name: &str,
        mut args: impl Iterator<Item = RequestArg>,
    ) -> Result<()> {
        if name == "finish" {
            if let Some(source) = self.dropped.remove(id) {
                self.dropped.retain(|_, other| *other != source);
                emit(h, &source, "dnd_finished", vec![])?;
            }
            return Ok(());
        }
        let active = self.active.as_mut().and_then(|drag| {
            let source = drag.source.as_ref()?;
            let receiver = drag
                .target
                .as_mut()?
                .receivers
                .iter_mut()
                .find(|receiver| &receiver.offer == id)?;
            Some((source, receiver, drag.actions))
        });
        let (source, receiver, actions) = match active {
            Some((source, receiver, actions)) => (source, Some(receiver), actions),
            None => {
                let Some(source) = self.dropped.get(id) else {
                    return Ok(());
                };
                (
                    source,
                    None,
                    self.actions.get(source).copied().unwrap_or(COPY),
                )
            }
        };
        let Some(mimes) = types.get(source) else {
            return Ok(());
        };
        match (name, args.next(), args.next()) {
            ("receive", Some(A::Str(Some(mime))), Some(A::Fd(fd))) if mimes.contains(&mime) => {
                send_to_guest(h, source, *mime, fd)?;
            }
            ("accept", Some(A::Uint(_)), Some(A::Str(mime))) => {
                if let Some(receiver) = receiver {
                    let mime = mime.filter(|m| mimes.contains(m));
                    receiver.accepted = mime.is_some();
                    emit(h, source, "target", vec![A::Str(mime)])?;
                }
            }
            ("set_actions", Some(A::Uint(mask)), Some(A::Uint(preferred))) => {
                // An ASK target can also settle on Copy or Move after drop.
                let common = actions & mask;
                let chosen = [preferred, COPY, MOVE]
                    .into_iter()
                    .find(|action| action.is_power_of_two() && action & common != 0)
                    .unwrap_or(0);
                if let Some(receiver) = receiver {
                    receiver.action = chosen;
                }
                emit(h, id, "action", vec![A::Uint(chosen)])?;
                emit(h, source, "action", vec![A::Uint(chosen)])?;
            }
            _ => {}
        }
        Ok(())
    }

    // Either endpoint can be halfway through teardown. Events to objects
    // still alive are best-effort, and dead offers immediately lose access.
    pub(super) fn remove(&mut self, h: &Handle, id: &Id) {
        if id.interface().name == "wl_data_source" {
            self.actions.remove(id);
            self.dropped.retain(|_, source| source != id);
        } else if let Some(source) = self.dropped.remove(id)
            && !self.dropped.values().any(|s| s == &source)
        {
            let _ = emit(h, &source, "cancelled", vec![]);
        }
        let Some(drag) = &mut self.active else { return };
        if drag.origin == *id || drag.source.as_ref() == Some(id) {
            let _ = self.end(h, false);
        } else if let Some(target) = &mut drag.target {
            if target.surface == *id {
                let _ = drag.leave(h);
            } else {
                target
                    .receivers
                    .retain(|r| r.device != *id && r.offer != *id);
                if target.receivers.is_empty() {
                    drag.target = None;
                }
            }
        }
    }

    pub(super) fn flush(&mut self, events: &mut Events) {
        if let Some((conn, number)) = self.ended.take() {
            events.interactive(conn, number, DRAG_END, 0);
        }
    }

    fn end(&mut self, h: &Handle, drop: bool) -> Result<()> {
        let Some(mut drag) = self.active.take() else {
            return Ok(());
        };
        self.ended = Some((drag.conn, drag.number));
        let mut accepted = false;
        if drop && let Some(target) = &drag.target {
            for receiver in &target.receivers {
                if receiver.accepted && receiver.action != 0 {
                    emit(h, &receiver.device, "drop", vec![])?;
                    accepted = true;
                    if let Some(source) = &drag.source {
                        self.dropped.insert(receiver.offer.clone(), source.clone());
                    }
                } else {
                    emit(h, &receiver.device, "leave", vec![])?;
                }
            }
        } else {
            drag.leave(h)?;
        }
        if let Some(source) = &drag.source {
            emit(
                h,
                source,
                if accepted {
                    "dnd_drop_performed"
                } else {
                    "cancelled"
                },
                vec![],
            )?;
        }
        Ok(())
    }
}
