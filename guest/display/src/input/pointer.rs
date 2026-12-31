mod constraints;

use super::{Focus, PointerMotion, RequestArg, Seat};
use crate::bridge::Events;
use crate::{Arg, DisplayConnectionId, Handle, Id, Result, emit};
use std::collections::{BTreeMap, HashSet};
use wayland_backend::protocol::Argument as A;

const MOUSE_BUTTONS: std::ops::Range<u32> = 0x110..0x118;
const WHEEL_SOURCE: u32 = 0;
const WHEEL_UNITS: i32 = 120;
const AXIS_VALUE120_VERSION: u32 = 8;
const LAST_CURSOR_SHAPE_V1: u32 = 34;

#[test]
fn committed_cursor_offset_applies_to_the_last_sent_hotspot() -> std::io::Result<()> {
    let mut seat = Seat::new()?;
    let mut events = Events::default();
    let owner = DisplayConnectionId::from_raw(1);
    seat.pointer.cursor = Some((
        owner,
        Cursor::Surface {
            number: 9,
            hx: 4,
            hy: 5,
        },
    ));
    seat.pointer.cursor_changed = true;
    seat.pointer.flush(&mut events);
    seat.offset_cursor(DisplayConnectionId::from_raw(2), 9, 2, 1);
    seat.offset_cursor(owner, 8, 2, 1);
    assert!(!seat.pointer.cursor_changed);
    seat.offset_cursor(owner, 9, 2, 1);
    assert!(seat.pointer.cursor_changed);
    assert!(matches!(
        seat.pointer.cursor,
        Some((
            conn,
            Cursor::Surface {
                number: 9,
                hx: 2,
                hy: 4
            }
        )) if conn == owner
    ));
    Ok(())
}

#[derive(Clone, Copy)]
enum Cursor {
    Shape(u32),
    Surface { number: u32, hx: i32, hy: i32 },
}

#[derive(Default)]
pub(super) struct Pointer {
    devices: Vec<Id>,
    relative: Vec<Id>,
    constraints: constraints::Constraints,
    shapes: HashSet<Id>,
    focus: Option<Focus>,
    position: (i32, i32),
    enter_serial: u32,
    presses: BTreeMap<u32, u32>,
    cursor: Option<(DisplayConnectionId, Cursor)>,
    cursor_changed: bool,
}

impl Pointer {
    pub(super) fn forget_viewer(&mut self) {
        self.constraints.forget_viewer();
    }

    pub(super) fn targets(&self, conn: DisplayConnectionId) -> bool {
        self.focus.as_ref().is_some_and(|focus| focus.conn == conn)
    }

    pub(super) fn remove(&mut self, h: &Handle, id: &Id) {
        self.devices.retain(|device| device != id);
        self.relative.retain(|device| device != id);
        self.shapes.remove(id);
        if self
            .focus
            .as_ref()
            .is_some_and(|focus| &focus.surface == id)
        {
            // The surface may already be gone. Only the constraint object
            // can still receive an event, and the client may have exited.
            let _ = self.constraints.leave(h, id);
            self.presses.clear();
            self.focus = None;
            self.cursor = None;
        }
        self.constraints.remove(id);
    }

    pub(super) fn relative_device(&mut self, id: Id, pointer: &Id) -> Result<()> {
        crate::check(self.devices.contains(pointer), "missing pointer")?;
        self.relative.push(id);
        Ok(())
    }

    fn enter(&self, h: &Handle, device: &Id, surface: &Id) -> Result<()> {
        emit(
            h,
            device,
            "enter",
            vec![
                A::Uint(self.enter_serial),
                A::Object(surface.clone()),
                A::Fixed(self.position.0),
                A::Fixed(self.position.1),
            ],
        )?;
        emit(h, device, "frame", vec![])
    }

    fn send(&self, h: &Handle, surface: &Id, event: &str, args: &[Arg]) -> Result<()> {
        for device in self.devices.iter().filter(|d| d.same_client_as(surface)) {
            emit(h, device, event, args.to_vec())?;
            emit(h, device, "frame", vec![])?;
        }
        Ok(())
    }

    pub(super) fn axis(
        &self,
        h: &Handle,
        time: u32,
        axis: u32,
        distance: i32,
        value120: i32,
    ) -> Result<()> {
        let Some(focus) = &self.focus else {
            return Ok(());
        };
        if axis > 1 {
            return Ok(());
        }
        for device in self
            .devices
            .iter()
            .filter(|d| d.same_client_as(&focus.surface))
        {
            let Ok(info) = h.object_info(device.clone()) else {
                continue;
            };
            emit(h, device, "axis_source", vec![A::Uint(WHEEL_SOURCE)])?;
            if info.version >= AXIS_VALUE120_VERSION {
                if value120 != 0 {
                    emit(
                        h,
                        device,
                        "axis_value120",
                        vec![A::Uint(axis), A::Int(value120)],
                    )?;
                }
            } else if value120 / WHEEL_UNITS != 0 {
                emit(
                    h,
                    device,
                    "axis_discrete",
                    vec![A::Uint(axis), A::Int(value120 / WHEEL_UNITS)],
                )?;
            }
            emit(
                h,
                device,
                "axis",
                vec![A::Uint(time), A::Uint(axis), A::Fixed(distance)],
            )?;
            emit(h, device, "frame", vec![])?;
        }
        Ok(())
    }

    fn cursor(&mut self, device: &Id, serial: u32, cursor: Cursor) {
        if let Some(focus) = &self.focus
            && device.same_client_as(&focus.surface)
            && serial == self.enter_serial
        {
            self.cursor = Some((focus.conn, cursor));
            self.cursor_changed = true;
        }
    }

    pub(super) fn shape_request(
        &mut self,
        id: &Id,
        name: &str,
        mut args: impl Iterator<Item = RequestArg>,
    ) {
        match (name, args.next(), args.next()) {
            ("get_pointer", Some(A::NewId(device)), Some(A::Object(pointer)))
                if self.devices.contains(&pointer) =>
            {
                self.shapes.insert(device);
            }
            ("set_shape", Some(A::Uint(serial)), Some(A::Uint(shape)))
                if self.shapes.contains(id) && (1..=LAST_CURSOR_SHAPE_V1).contains(&shape) =>
            {
                self.cursor(id, serial, Cursor::Shape(shape))
            }
            _ => {}
        }
    }

    pub(super) fn flush(&mut self, events: &mut Events) {
        self.constraints.flush(events);
        if !std::mem::take(&mut self.cursor_changed) {
            return;
        }
        match self.cursor {
            Some((conn, Cursor::Shape(shape))) => events.cursor_shape(conn, shape),
            Some((conn, Cursor::Surface { number, hx, hy })) => {
                events.cursor_surface(conn, number, hx, hy)
            }
            None => {}
        }
    }
}

impl Seat {
    pub(super) fn add_pointer(&mut self, h: &Handle, device: Id) -> Result<()> {
        let p = &mut self.pointer;
        if let Some(focus) = &p.focus
            && device.same_client_as(&focus.surface)
        {
            p.enter(h, &device, &focus.surface)?;
        }
        p.devices.push(device);
        Ok(())
    }

    pub fn set_cursor(&mut self, id: &Id, serial: u32, number: u32, hx: i32, hy: i32) {
        self.pointer
            .cursor(id, serial, Cursor::Surface { number, hx, hy });
    }

    pub fn offset_cursor(&mut self, conn: DisplayConnectionId, number: u32, x: i32, y: i32) {
        if let Some((
            owner,
            Cursor::Surface {
                number: surface,
                hx,
                hy,
            },
        )) = &mut self.pointer.cursor
            && *owner == conn
            && *surface == number
            && number != 0
            && (x != 0 || y != 0)
        {
            let next = (hx.saturating_sub(x), hy.saturating_sub(y));
            self.pointer.cursor_changed |= (*hx, *hy) != next;
            (*hx, *hy) = next;
        }
    }

    pub fn owns_press(&self, surface: &Id, serial: u32) -> bool {
        self.pointer_press(surface, serial).is_some() || self.touch.owns_press(surface, serial)
    }

    fn pointer_press(&self, surface: &Id, serial: u32) -> Option<u32> {
        if !surface.same_client_as(&self.pointer.focus.as_ref()?.surface) {
            return None;
        }
        self.pointer
            .presses
            .iter()
            .find_map(|(&code, &s)| (s == serial).then_some(code))
    }

    pub(super) fn take_drag_button(&mut self, surface: &Id, serial: u32) -> Option<u32> {
        // The data device owns this press now. A subsequent pointer.leave
        // must not signal a normal button release before the actual drop.
        let code = self.pointer_press(surface, serial)?;
        self.pointer.presses.remove(&code);
        Some(code)
    }

    pub fn grab_surface(&self) -> Option<&Id> {
        let surface = &self.pointer.focus.as_ref()?.surface;
        (!self.pointer.presses.is_empty() || self.pointer.constraints.active(surface))
            .then_some(surface)
    }

    pub fn motion(
        &mut self,
        h: &Handle,
        surface: &Id,
        conn: DisplayConnectionId,
        x: i32,
        y: i32,
        motion: Option<PointerMotion>,
    ) -> Result<()> {
        if self
            .pointer
            .focus
            .as_ref()
            .is_none_or(|focus| &focus.surface != surface)
        {
            self.pointer_leave(h)?;
            self.pointer.enter_serial = self.serial();
            self.pointer.focus = Some(Focus {
                surface: surface.clone(),
                conn,
            });
            self.pointer.position = (x, y);
            for device in self
                .pointer
                .devices
                .iter()
                .filter(|d| d.same_client_as(surface))
            {
                self.pointer.enter(h, device, surface)?;
            }
        }
        if let Some(motion) = motion {
            let time = self.time(motion.time_ms);
            self.pointer.moved(h, surface, (x, y), time, motion)?;
        }
        self.pointer
            .constraints
            .enter(h, surface, self.pointer.position)?;
        Ok(())
    }

    pub(super) fn leave_surface(&mut self, h: &Handle, surface: &Id) {
        if self
            .pointer
            .focus
            .as_ref()
            .is_some_and(|f| &f.surface == surface)
        {
            let _ = self.pointer_leave(h);
        }
    }

    pub fn pointer_leave(&mut self, h: &Handle) -> Result<()> {
        self.release_buttons(h)?;
        if let Some(focus) = self.pointer.focus.take() {
            self.pointer.constraints.leave(h, &focus.surface)?;
            let serial = self.serial();
            self.pointer.send(
                h,
                &focus.surface,
                "leave",
                &[A::Uint(serial), A::Object(focus.surface.clone())],
            )?;
            self.pointer.cursor = Some((focus.conn, Cursor::Shape(0)));
            self.pointer.cursor_changed = true;
        }
        Ok(())
    }

    pub(super) fn button(&mut self, h: &Handle, time: u32, code: u32, state: u32) -> Result<()> {
        if self.drag_button() == Some(code) && state <= 1 {
            // A viewer without drag support sends an ordinary button-up.
            // A new press also ends a drag that lost its release off-window.
            self.drag_cancel(h)?;
            if state == 0 {
                return Ok(());
            }
        }
        let serial = self.serial();
        let p = &mut self.pointer;
        let Some(focus) = &p.focus else { return Ok(()) };
        if !MOUSE_BUTTONS.contains(&code) {
            return Ok(());
        }
        match state {
            0 if p.presses.remove(&code).is_some() => {}
            1 if !p.presses.contains_key(&code) => {
                p.presses.insert(code, serial);
            }
            _ => return Ok(()),
        }
        p.send(
            h,
            &focus.surface,
            "button",
            &[
                A::Uint(serial),
                A::Uint(time),
                A::Uint(code),
                A::Uint(state),
            ],
        )?;
        // A key may follow this click in the same viewer read. Flush the
        // complete pointer frame before processing the next call so the app
        // can move its caret without waiting for another display iteration.
        if let Ok(client) = h.get_client(focus.surface.clone()) {
            let _ = h.clone().flush(Some(client));
        }
        Ok(())
    }

    pub(super) fn release_buttons(&mut self, h: &Handle) -> Result<()> {
        while let Some((&code, _)) = self.pointer.presses.first_key_value() {
            self.button(h, self.release_time(), code, 0)?;
        }
        Ok(())
    }
}

impl Pointer {
    fn moved(
        &mut self,
        h: &Handle,
        surface: &Id,
        point: (i32, i32),
        time: u32,
        motion: PointerMotion,
    ) -> Result<()> {
        let mouse = |device: &&Id| device.same_client_as(surface);
        let position = self.constraints.motion(surface, point);
        if let Some((x, y)) = position {
            self.position = (x, y);
            for device in self.devices.iter().filter(mouse) {
                emit(
                    h,
                    device,
                    "motion",
                    vec![A::Uint(time), A::Fixed(x), A::Fixed(y)],
                )?;
            }
        }
        // Relative deltas remain unclipped, even while absolute motion
        // is suppressed by a lock. Both precede wl_pointer.frame.
        let moved = motion.deltas != [0; 4];
        if moved {
            let [dx, dy, raw_x, raw_y] = motion.deltas;
            for device in self.relative.iter().filter(mouse) {
                emit(
                    h,
                    device,
                    "relative_motion",
                    vec![
                        A::Uint((motion.time_us >> 32) as u32),
                        A::Uint(motion.time_us as u32),
                        A::Fixed(dx),
                        A::Fixed(dy),
                        A::Fixed(raw_x),
                        A::Fixed(raw_y),
                    ],
                )?;
            }
        }
        if moved || position.is_some() {
            for device in self.devices.iter().filter(mouse) {
                emit(h, device, "frame", vec![])?;
            }
        }
        Ok(())
    }
}
