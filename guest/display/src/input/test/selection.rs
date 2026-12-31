use super::{
    A, Backend, Client, Events, Handle, Id, Seat, Session, WL_DATA_DEVICE_INTERFACE,
    WL_DATA_DEVICE_MANAGER_INTERFACE, WL_DATA_SOURCE_INTERFACE, WL_POINTER_INTERFACE,
    WL_SURFACE_INTERFACE, io, word,
};
use crate::DisplayConnectionId;
use crate::input::DragRequest;
use wayland_protocols::wp::primary_selection::zv1::client::__interfaces::{
    ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_INTERFACE, ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
    ZWP_PRIMARY_SELECTION_SOURCE_V1_INTERFACE,
};

#[test]
fn primary_follows_focus_and_clears_on_source_loss() -> io::Result<()> {
    let backend = Backend::<Session>::new().map_err(io::Error::other)?;
    let mut h = backend.handle();
    let owner = Client::new(&mut h, 1)?;
    let mut peer = Client::new(&mut h, 2)?;
    let manager = owner.object(&h, &ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_INTERFACE, 1);
    let device = owner.object(&h, &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE, 1);
    let source = owner.object(&h, &ZWP_PRIMARY_SELECTION_SOURCE_V1_INTERFACE, 1);
    let recipient = peer.object(&h, &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE, 1);
    let next = peer.object(&h, &ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_INTERFACE, 1);
    let a = owner.object(&h, &WL_SURFACE_INTERFACE, 4);
    let b = peer.object(&h, &WL_SURFACE_INTERFACE, 4);
    let mut seat = Seat::new()?;
    seat.request(
        &h,
        &next,
        "get_device",
        [A::NewId(recipient.clone())].into_iter(),
    )?;
    seat.request(
        &h,
        &manager,
        "create_source",
        [A::NewId(source.clone())].into_iter(),
    )?;
    seat.focus(&h, &a, DisplayConnectionId::from_raw(1))?;
    seat.request(
        &h,
        &device,
        "set_selection",
        [A::Object(source.clone()), A::Uint(1)].into_iter(),
    )?;
    assert!(peer.events(&mut h, &[&recipient])?.is_empty());
    seat.focus(&h, &b, DisplayConnectionId::from_raw(2))?;
    seat.focus(&h, &a, DisplayConnectionId::from_raw(1))?;
    seat.focus(&h, &b, DisplayConnectionId::from_raw(2))?;
    seat.remove_source(&h, &source);
    let events = peer.events(&mut h, &[&recipient])?;
    let offers: Vec<_> = events
        .iter()
        .filter(|event| event.0 == "selection")
        .map(|event| word(&event.1, 0))
        .collect();
    assert_eq!(offers.len(), 4);
    assert_ne!(offers[0], 0);
    assert_ne!(offers[2], 0);
    assert_ne!(offers[0], offers[2]);
    assert_eq!((offers[1], offers[3]), (0, 0));
    Ok(())
}

fn data_device(h: &Handle, app: &Client, seat: &mut Seat) -> io::Result<(Id, Id)> {
    let manager = app.object(h, &WL_DATA_DEVICE_MANAGER_INTERFACE, 3);
    let device = app.object(h, &WL_DATA_DEVICE_INTERFACE, 3);
    seat.request(
        h,
        &manager,
        "get_data_device",
        [A::NewId(device.clone())].into_iter(),
    )?;
    Ok((manager, device))
}

#[test]
fn viewer_detach_cancels_drag_without_transferring_the_offer() -> io::Result<()> {
    let backend = Backend::<Session>::new().map_err(io::Error::other)?;
    let mut h = backend.handle();
    let mut sender = Client::new(&mut h, 1)?;
    let mut receiver = Client::new(&mut h, 2)?;
    let mut seat = Seat::new()?;
    let (manager, device) = data_device(&h, &sender, &mut seat)?;
    let (_, target) = data_device(&h, &receiver, &mut seat)?;
    let pointer = sender.object(&h, &WL_POINTER_INTERFACE, 3);
    let origin = sender.object(&h, &WL_SURFACE_INTERFACE, 4);
    let dest = receiver.object(&h, &WL_SURFACE_INTERFACE, 4);
    let source = sender.object(&h, &WL_DATA_SOURCE_INTERFACE, 3);
    seat.request(
        &h,
        &manager,
        "create_data_source",
        [A::NewId(source.clone())].into_iter(),
    )?;
    seat.add_pointer(&h, pointer.clone())?;
    seat.motion(&h, &origin, DisplayConnectionId::from_raw(1), 0, 0, None)?;
    seat.button(&h, 25, 272, 1)?;
    let press = sender.events(&mut h, &[&pointer])?;
    assert_eq!(press[1].0, "button");
    let mut events = Events::default();
    let request = DragRequest {
        device,
        source: source.clone(),
        origin,
        origin_number: 5,
        icon: 8,
        serial: word(&press[1].1, 0),
    };
    assert!(seat.start_drag(&h, request, &mut events)?);
    assert!(seat.drag_icon(DisplayConnectionId::from_raw(1), 8));
    assert!(seat.grab_surface().is_none());
    seat.drag_motion(&h, Some(&dest), 36, 100, 200)?;
    seat.release(&h)?;
    assert!(!seat.drag_icon(DisplayConnectionId::from_raw(1), 8));
    assert!(seat.drag_button().is_none());
    seat.drag_drop(&h)?;
    let mut objects = Vec::new();
    h.with_all_objects_for(receiver.id.clone(), |obj| objects.push(obj))
        .unwrap();
    let observed = receiver.events(&mut h, &objects.iter().collect::<Vec<_>>())?;
    assert_eq!(
        observed.iter().map(|e| e.0).collect::<Vec<_>>(),
        ["data_offer", "source_actions", "enter", "leave"]
    );
    assert_eq!(word(&observed[2].1, 1), dest.protocol_id());
    let replies = sender.events(&mut h, &[&pointer, &source])?;
    assert!(!replies.iter().any(|e| e.0 == "button"));
    assert_eq!(replies.iter().filter(|e| e.0 == "cancelled").count(), 1);
    assert!(receiver.events(&mut h, &[&target])?.is_empty());
    Ok(())
}

#[test]
fn drag_takes_the_press_and_all_exit_paths_allow_a_new_one() -> io::Result<()> {
    let backend = Backend::<Session>::new().map_err(io::Error::other)?;
    let mut h = backend.handle();
    let mut sender = Client::new(&mut h, 1)?;
    let mut seat = Seat::new()?;
    let (_, device) = data_device(&h, &sender, &mut seat)?;
    let pointer = sender.object(&h, &WL_POINTER_INTERFACE, 3);
    let origin = sender.object(&h, &WL_SURFACE_INTERFACE, 4);
    let mut events = Events::default();
    seat.add_pointer(&h, pointer.clone())?;
    enum Exit {
        Drop,
        Cancel,
        ButtonUp,
        Disconnect,
    }
    for exit in [Exit::Drop, Exit::Cancel, Exit::ButtonUp, Exit::Disconnect] {
        seat.motion(&h, &origin, DisplayConnectionId::from_raw(1), 0, 0, None)?;
        sender.events(&mut h, &[&pointer])?;
        seat.button(&h, 100, 272, 1)?;
        let press = sender.events(&mut h, &[&pointer])?;
        assert_eq!(press.len(), 1);
        let serial = word(&press[0].1, 0);
        let request = DragRequest {
            device: device.clone(),
            source: Id::null(),
            origin: origin.clone(),
            origin_number: 4,
            icon: 0,
            serial,
        };
        assert!(seat.start_drag(&h, request, &mut events)?);
        assert!(!seat.owns_press(&origin, serial));
        match exit {
            Exit::Drop | Exit::Cancel => {
                seat.pointer_leave(&h)?;
                let left = sender.events(&mut h, &[&pointer])?;
                assert_eq!(left.len(), 1);
                assert_eq!(left[0].0, "leave");
                seat.drag_motion(&h, Some(&origin), 101, 2, 3)?;
                let ending = if matches!(exit, Exit::Drop) {
                    seat.drag_drop(&h)?;
                    "drop"
                } else {
                    seat.drag_cancel(&h)?;
                    "leave"
                };
                let received = sender.events(&mut h, &[&device])?;
                assert_eq!(
                    received.iter().map(|e| e.0).collect::<Vec<_>>(),
                    ["enter", ending]
                );
            }
            Exit::ButtonUp => seat.button(&h, 102, 272, 0)?,
            Exit::Disconnect => seat.release(&h)?,
        }
        assert_eq!(seat.drag_button(), None);
        assert!(seat.grab_surface().is_none());
        assert!(
            sender
                .events(&mut h, &[&pointer])
                .is_ok_and(|events| events.iter().all(|e| e.0 != "button"))
        );
    }
    Ok(())
}
