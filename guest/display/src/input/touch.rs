//! Touch IDs and frame groups belong to one client. Keep the target from
//! down to up, even when a point crosses a surface boundary.
use super::Seat;
use crate::bridge::Events;
use crate::{Arg, DisplayConnectionId, Handle, Id, Result, Session, emit};
use std::collections::BTreeMap;
use wayland_backend::protocol::Argument::{Fixed, Int, Object, Uint};

const MAX_CONTACTS: usize = 10;

struct Contact {
    point: i32,
    surface: Id,
    serial: u32,
}

#[derive(Default)]
struct Client {
    devices: Vec<Id>,
    contacts: Vec<Contact>,
    advertised: bool,
    pending: bool,
}

impl Client {
    fn send(&self, h: &Handle, name: &str, args: &[Arg]) -> Result<()> {
        for id in &self.devices {
            emit(h, id, name, args.to_vec())?;
        }
        Ok(())
    }

    fn cancel(&mut self, h: &Handle) -> Result<()> {
        if !self.contacts.is_empty() || self.pending {
            self.contacts.clear();
            self.pending = false;
            self.send(h, "cancel", &[])?;
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Touch(BTreeMap<DisplayConnectionId, Client>);

impl Touch {
    pub(super) fn bind(&mut self, conn: DisplayConnectionId, device: Id) {
        self.0.entry(conn).or_default().devices.push(device);
    }

    pub(super) fn remove(&mut self, h: &Handle, id: &Id) {
        self.0.retain(|_, client| {
            client.devices.retain(|device| device != id);
            if client.contacts.iter().any(|point| &point.surface == id) {
                // A disappearing surface ends the client's whole gesture.
                let _ = client.cancel(h);
            }
            if client.devices.is_empty() {
                client.contacts.clear();
                client.pending = false;
            }
            client.advertised || !client.devices.is_empty()
        });
    }

    pub(super) fn flush(&mut self, events: &mut Events) {
        self.0.retain(|&conn, client| {
            let bound = !client.devices.is_empty();
            if client.advertised != bound {
                client.advertised = bound;
                events.touch_bound(conn, bound);
            }
            bound
        });
    }

    pub(super) fn disconnect(&mut self, h: &Handle) -> Result<()> {
        for client in self.0.values_mut() {
            client.advertised = false;
            client.cancel(h)?;
        }
        Ok(())
    }

    pub(super) fn owns_press(&self, surface: &Id, serial: u32) -> bool {
        self.0.values().any(|client| {
            client
                .contacts
                .iter()
                .any(|c| c.serial == serial && c.surface.same_client_as(surface))
        })
    }
}

impl Session {
    pub fn cancel_hidden_touches(&mut self, h: &Handle) -> Result<()> {
        // A browser can have fingers down in multiple clients at once. A
        // wl_touch.cancel ends all points of just the affected client.
        let mut cancel = Vec::new();
        for (&conn, client) in &self.seat.touch.0 {
            if client.contacts.iter().any(|c| !self.can_redraw(&c.surface)) {
                cancel.push(conn);
            }
        }
        for conn in cancel {
            self.seat.touch_cancel(h, conn)?;
        }
        Ok(())
    }

    pub fn touch_down(
        &mut self,
        h: &Handle,
        id: Id,
        ms: u32,
        point: i32,
        x: i32,
        y: i32,
    ) -> Result<()> {
        let Some(w) = self.windows.get(&id) else {
            return Ok(());
        };
        if !self.can_redraw(&id) || !w.accepts(x.div_euclid(256), y.div_euclid(256)) {
            return Ok(());
        }
        let serial = self.seat.serial();
        let time = self.seat.time(ms);
        let Some(client) = self.seat.touch.0.get_mut(&w.conn) else {
            return Ok(());
        };
        if client.devices.is_empty()
            || client.contacts.len() >= MAX_CONTACTS
            || client.contacts.iter().any(|c| c.point == point)
        {
            return Ok(());
        }
        client.contacts.push(Contact {
            point,
            surface: id.clone(),
            serial,
        });
        client.pending = true;
        client.send(
            h,
            "down",
            &[
                Uint(serial),
                Uint(time),
                Object(id),
                Int(point),
                Fixed(x),
                Fixed(y),
            ],
        )
    }
}

impl Seat {
    pub fn touch_motion(
        &mut self,
        h: &Handle,
        conn: DisplayConnectionId,
        ms: u32,
        point: i32,
        x: i32,
        y: i32,
    ) -> Result<()> {
        let time = self.time(ms);
        let Some(client) = self.touch.0.get_mut(&conn) else {
            return Ok(());
        };
        if !client.contacts.iter().any(|c| c.point == point) {
            return Ok(());
        }
        client.pending = true;
        client.send(h, "motion", &[Uint(time), Int(point), Fixed(x), Fixed(y)])
    }

    pub fn touch_up(
        &mut self,
        h: &Handle,
        conn: DisplayConnectionId,
        ms: u32,
        point: i32,
    ) -> Result<()> {
        let serial = self.serial();
        let time = self.time(ms);
        let Some(client) = self.touch.0.get_mut(&conn) else {
            return Ok(());
        };
        if let Some(index) = client.contacts.iter().position(|c| c.point == point) {
            client.contacts.swap_remove(index);
            client.pending = true;
            client.send(h, "up", &[Uint(serial), Uint(time), Int(point)])?;
        }
        Ok(())
    }

    pub fn touch_frame(&mut self, h: &Handle, conn: DisplayConnectionId) -> Result<()> {
        if let Some(client) = self.touch.0.get_mut(&conn)
            && std::mem::take(&mut client.pending)
        {
            client.send(h, "frame", &[])?;
        }
        Ok(())
    }

    pub fn touch_cancel(&mut self, h: &Handle, conn: DisplayConnectionId) -> Result<()> {
        if let Some(client) = self.touch.0.get_mut(&conn) {
            client.cancel(h)?;
        }
        Ok(())
    }
}
