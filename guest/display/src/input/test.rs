use super::Seat;
use crate::bridge::{Call, Events};
use crate::protocol::Handler;
use crate::{DisplayConnectionId, Handle, Id, Session};
use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use wayland_backend::protocol::{Argument as A, Interface};
use wayland_backend::server::{Backend, ClientId};
use wayland_client::protocol::__interfaces::{
    WL_DATA_DEVICE_INTERFACE, WL_DATA_DEVICE_MANAGER_INTERFACE, WL_DATA_SOURCE_INTERFACE,
    WL_KEYBOARD_INTERFACE, WL_POINTER_INTERFACE, WL_SURFACE_INTERFACE,
};
use wayland_protocols::wp::text_input::zv3::client::__interfaces::{
    ZWP_TEXT_INPUT_MANAGER_V3_INTERFACE, ZWP_TEXT_INPUT_V3_INTERFACE,
};

struct Client {
    stream: UnixStream,
    id: ClientId,
}

impl Client {
    fn new(handle: &mut Handle, conn: u32) -> io::Result<Self> {
        let (server, stream) = UnixStream::pair()?;
        stream.set_nonblocking(true)?;
        let id = handle.insert_client(server, Arc::new(DisplayConnectionId::from_raw(conn)))?;
        Ok(Self { stream, id })
    }

    fn object(&self, handle: &Handle, interface: &'static Interface, version: u32) -> Id {
        handle
            .create_object::<Session>(self.id.clone(), interface, version, Arc::new(Handler))
            .unwrap()
    }

    // Decode what reached this client, including frame boundaries. The
    // server sends the fds normally, but these tests only read the events.
    fn events(
        &mut self,
        handle: &mut Handle,
        objects: &[&Id],
    ) -> io::Result<Vec<(&'static str, Vec<u8>)>> {
        handle.flush(None)?;
        let mut bytes = Vec::new();
        match self.stream.read_to_end(&mut bytes) {
            Ok(_) => panic!("disconnected"),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        let mut rest = bytes.as_slice();
        let mut out = Vec::new();
        while !rest.is_empty() {
            let id = word(rest, 0);
            let header = word(rest, 1);
            let object = objects.iter().find(|o| o.protocol_id() == id).unwrap();
            let name = object.interface().events[(header & 0xffff) as usize].name;
            let (event, next) = rest.split_at((header >> 16) as usize);
            out.push((name, event[8..].to_vec()));
            rest = next;
        }
        Ok(out)
    }
}

fn word(bytes: &[u8], index: usize) -> u32 {
    u32::from_ne_bytes(bytes[index * 4..][..4].try_into().unwrap())
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|word| word.to_le_bytes()).collect()
}

#[test]
fn click_frame_precedes_key_and_handoff_releases_held_inputs() -> io::Result<()> {
    let backend = Backend::<Session>::new().map_err(io::Error::other)?;
    let mut h = backend.handle();
    let mut app = Client::new(&mut h, 1)?;
    let top = app.object(&h, &WL_SURFACE_INTERFACE, 4);
    let child = app.object(&h, &WL_SURFACE_INTERFACE, 4);
    let pointer = app.object(&h, &WL_POINTER_INTERFACE, 8);
    let keyboard = app.object(&h, &WL_KEYBOARD_INTERFACE, 8);
    let objects = [&pointer, &keyboard];
    let mut seat = Seat::new()?;
    seat.focus(&h, &top, DisplayConnectionId::from_raw(1))?;
    seat.motion(
        &h,
        &child,
        DisplayConnectionId::from_raw(1),
        512,
        -256,
        None,
    )?;
    seat.add_pointer(&h, pointer.clone())?;
    seat.add_keyboard(&h, keyboard.clone())?;
    let setup = app.events(&mut h, &objects)?;
    assert_eq!(word(&setup[0].1, 1), child.protocol_id());
    assert_eq!(word(&setup[0].1, 3) as i32, -256);
    assert_eq!(word(&setup[4].1, 1), top.protocol_id());
    let mut events = Events::default();
    seat.call(
        &h,
        Call::PointerButton as u16,
        &words(&[1, 1000, 272, 1]),
        &mut events,
    )?;
    seat.call(&h, Call::Key as u16, &words(&[1, 1183, 42, 1]), &mut events)?;
    assert_eq!(seat.grab_surface(), Some(&child));
    seat.release(&h)?;
    seat.pointer_leave(&h)?;
    assert!(seat.grab_surface().is_none());
    let output = app.events(&mut h, &objects)?;
    assert_eq!(
        output.iter().map(|e| e.0).collect::<Vec<_>>(),
        [
            "button",
            "frame",
            "key",
            "modifiers",
            "key",
            "modifiers",
            "leave",
            "button",
            "frame",
            "leave",
            "frame",
        ]
    );
    assert_eq!(
        word(&output[2].1, 1).wrapping_sub(word(&output[0].1, 1)),
        183
    );
    assert_eq!(word(&output[3].1, 1), 1);
    assert!(word(&output[4].1, 1).wrapping_sub(word(&output[2].1, 1)) < (1 << 31));
    assert_eq!(word(&output[4].1, 3), 0);
    assert_eq!(word(&output[5].1, 1), 0);
    assert_eq!(word(&output[7].1, 3), 0);
    Ok(())
}

#[test]
fn wheel_uses_the_clients_version_and_wrong_connection_input_is_ignored() -> io::Result<()> {
    let backend = Backend::<Session>::new().map_err(io::Error::other)?;
    let mut h = backend.handle();
    let mut app = Client::new(&mut h, 1)?;
    let top = app.object(&h, &WL_SURFACE_INTERFACE, 4);
    let legacy = app.object(&h, &WL_POINTER_INTERFACE, 5);
    let current = app.object(&h, &WL_POINTER_INTERFACE, 8);
    let mut seat = Seat::new()?;
    let mut events = Events::default();
    seat.add_pointer(&h, legacy.clone())?;
    seat.add_pointer(&h, current.clone())?;
    seat.motion(&h, &top, DisplayConnectionId::from_raw(1), 0, 0, None)?;
    let devices = [&legacy, &current];
    app.events(&mut h, &devices)?;
    for conn in [2, 1] {
        seat.call(
            &h,
            Call::PointerAxis as u16,
            &words(&[conn, 120, 0, 2560, 120]),
            &mut events,
        )?;
    }
    let output = app.events(&mut h, &devices)?;
    assert_eq!(
        output.iter().map(|e| e.0).collect::<Vec<_>>(),
        [
            "axis_source",
            "axis_discrete",
            "axis",
            "frame",
            "axis_source",
            "axis_value120",
            "axis",
            "frame",
        ]
    );
    assert_eq!(word(&output[1].1, 1), 1);
    assert_eq!(word(&output[5].1, 1), 120);
    Ok(())
}

#[test]
fn losing_the_selection_owner_clears_the_focused_clients_offer() -> io::Result<()> {
    let backend = Backend::<Session>::new().map_err(io::Error::other)?;
    let mut h = backend.handle();
    let owner = Client::new(&mut h, 1)?;
    let mut recipient = Client::new(&mut h, 2)?;
    let source = owner.object(&h, &WL_DATA_SOURCE_INTERFACE, 3);
    let device = owner.object(&h, &WL_DATA_DEVICE_INTERFACE, 3);
    let manager = owner.object(&h, &WL_DATA_DEVICE_MANAGER_INTERFACE, 3);
    let next = recipient.object(&h, &WL_DATA_DEVICE_INTERFACE, 3);
    let manager2 = recipient.object(&h, &WL_DATA_DEVICE_MANAGER_INTERFACE, 3);
    let mut seat = Seat::new()?;
    seat.focus(
        &h,
        &owner.object(&h, &WL_SURFACE_INTERFACE, 4),
        DisplayConnectionId::from_raw(1),
    )?;
    seat.request(
        &h,
        &manager,
        "create_data_source",
        [A::NewId(source.clone())].into_iter(),
    )?;
    seat.request(
        &h,
        &device,
        "set_selection",
        [A::Object(source.clone()), A::Uint(1)].into_iter(),
    )?;
    seat.request(
        &h,
        &manager2,
        "get_data_device",
        [A::NewId(next.clone())].into_iter(),
    )?;
    seat.focus(
        &h,
        &recipient.object(&h, &WL_SURFACE_INTERFACE, 4),
        DisplayConnectionId::from_raw(2),
    )?;
    seat.remove_source(&h, &source);
    let output = recipient.events(&mut h, &[&next])?;
    assert_eq!(
        output.iter().map(|e| e.0).collect::<Vec<_>>(),
        ["data_offer", "selection", "selection"]
    );
    assert_ne!(word(&output[1].1, 0), 0);
    assert_eq!(word(&output[2].1, 0), 0);
    Ok(())
}

#[test]
fn preedit_and_commit_use_the_focused_fields_serial_only() -> io::Result<()> {
    let backend = Backend::<Session>::new().map_err(io::Error::other)?;
    let mut h = backend.handle();
    let mut app = Client::new(&mut h, 1)?;
    let other = Client::new(&mut h, 2)?;
    let top = app.object(&h, &WL_SURFACE_INTERFACE, 4);
    let second = other.object(&h, &WL_SURFACE_INTERFACE, 4);
    let manager = app.object(&h, &ZWP_TEXT_INPUT_MANAGER_V3_INTERFACE, 1);
    let field = app.object(&h, &ZWP_TEXT_INPUT_V3_INTERFACE, 1);
    let mut seat = Seat::new()?;
    seat.focus(&h, &top, DisplayConnectionId::from_raw(1))?;
    seat.request(
        &h,
        &manager,
        "get_text_input",
        [A::NewId(field.clone())].into_iter(),
    )?;
    seat.request(&h, &field, "enable", std::iter::empty())?;
    seat.request(&h, &field, "commit", std::iter::empty())?;
    seat.request(&h, &field, "commit", std::iter::empty())?;
    let mut events = Events::default();
    let mut composing = words(&[1, 3]);
    composing.extend("あ".as_bytes());
    composing.extend(words(&[3, 3]));
    seat.call(&h, 17, &composing, &mut events)?;
    let mut text = words(&[1, 6]);
    text.extend("日本".as_bytes());
    seat.call(&h, 18, &text, &mut events)?;
    seat.focus(&h, &second, DisplayConnectionId::from_raw(2))?;
    seat.call(&h, 18, &text, &mut events)?;
    seat.focus(&h, &top, DisplayConnectionId::from_raw(1))?;
    seat.call(&h, 18, &text, &mut events)?;
    let output = app.events(&mut h, &[&field])?;
    assert_eq!(
        output.iter().map(|e| e.0).collect::<Vec<_>>(),
        [
            "enter",
            "preedit_string",
            "done",
            "commit_string",
            "done",
            "leave",
            "enter"
        ]
    );
    assert_eq!(&output[1].1[4..7], "あ".as_bytes());
    assert_eq!(word(&output[2].1, 0), 2);
    assert_eq!(&output[3].1[4..10], "日本".as_bytes());
    assert_eq!(word(&output[4].1, 0), 2);
    Ok(())
}

mod contacts;
mod selection;
