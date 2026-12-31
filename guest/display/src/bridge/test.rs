use super::{ClipboardReadId, Events, Viewer, region, word, words};
use crate::shell::{POPUP, SUB, TOP, Window};
use crate::shm::{Layout, Rect};
use crate::{DisplayConnectionId, Handle, Id, Session};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use wayland_backend::server::Backend;
use wayland_client::protocol::__interfaces::WL_DISPLAY_INTERFACE;

fn link() -> io::Result<(Viewer, UnixStream)> {
    let (server, client) = UnixStream::pair()?;
    Ok((Viewer::new(server)?, client))
}

// These tests use distinct live object IDs as opaque keys. No Wayland
// requests or events are sent to these clients.
fn id(h: &mut Handle) -> Id {
    let (server, _client) = UnixStream::pair().unwrap();
    let client = h.insert_client(server, Arc::new(())).unwrap();
    h.object_for_protocol_id(client, &WL_DISPLAY_INTERFACE, 1)
        .unwrap()
}

fn window(number: u32, kind: &'static str) -> Window {
    let mut w = Window::new(DisplayConnectionId::from_raw(2), number);
    w.frame.layout = Some(Layout {
        w: 2,
        h: 1,
        format: 0,
    });
    w.frame.pixels = vec![1, 2, 3, 4, 5, 6, 7, 8];
    w.kind = Some(kind);
    w
}

fn command(op: u16, data: &[u32]) -> Vec<u8> {
    let mut b = vec![15];
    b.extend_from_slice(&op.to_le_bytes());
    words(&mut b, &[data.len() as u32 * 4]);
    words(&mut b, data);
    b
}

fn packet(calls: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    words(&mut bytes, &[calls.len() as u32]);
    bytes.extend_from_slice(calls);
    bytes
}

#[test]
fn confinement_uses_the_displayed_surface_extent() -> io::Result<()> {
    let mut w = window(1, TOP);
    let mut area = region::ConstraintArea::default();
    w.frame.map(1, None, 1)?;
    area.update(&w, None)?;
    assert_eq!(area.nearest((512, 512)), Some((255, 511)));
    w.view = (5, 4);
    area.update(&w, None)?;
    assert_eq!(area.nearest((1280, 1280)), Some((1279, 1023)));
    Ok(())
}

#[test]
fn fragmented_init_without_bounds_and_batched_browser_calls() -> io::Result<()> {
    let mut session = Session::new()?;
    let backend = Backend::<Session>::new().map_err(io::Error::other)?;
    let h = backend.handle();
    let (mut viewer, mut socket) = link()?;
    assert!(viewer.write(&mut session)?);
    let mut feature = [0; 21];
    socket.read_exact(&mut feature)?;
    assert_eq!(&feature[..13], &[17, 0, 0, 0, 12, 4, 0, 0, 0, 8, 0, 0, 0]);
    // Browser zoom can put automatic density outside the CLI's 1..=4.
    for byte in packet(&command(1, &[1, 96, 0])) {
        socket.write_all(&[byte])?;
        assert!(viewer.read(&mut session, &h));
    }
    assert!(session.events.attached);
    assert!(viewer.pack(&mut session)?);
    assert!(viewer.wire.ends_with(&[16, 13, 0, 0, 0, 0, 0]));
    assert!(!viewer.pack(&mut session)?);

    // Unknown operations can contain unaligned arguments.
    let mut calls = vec![15, 99, 0, 1, 0, 0, 0, 42];
    calls.extend(command(3, &[4, 600]));
    calls.extend(command(3, &[2, 180]));
    calls.extend(command(5, &[1]));
    calls.extend(command(5, &[0]));
    calls.extend(command(4, &[800, 450]));
    calls.extend(command(30, &[800, 400, 0, 0]));
    socket.write_all(&packet(&calls))?;
    assert!(viewer.read(&mut session, &h));
    assert_eq!((session.output.width, session.output.height), (800, 450));
    assert_eq!(session.output.bounds, (800, 400));
    assert!(!session.frames.suspended);
    socket.write_all(&packet(&command(5, &[1])))?;
    assert!(viewer.read(&mut session, &h));
    assert!(session.frames.suspended);
    // Bad framing ends this link, without replacing the app state.
    socket.write_all(&packet(&[15, 1, 0, 4, 0, 0, 0]))?;
    assert!(!viewer.read(&mut session, &h));
    assert_eq!(session.output.bounds, (800, 400));
    session.events = Events::default();
    let (mut next, mut peer) = link()?;
    peer.write_all(&packet(&command(1, &[1, 120, 0])))?;
    assert!(next.read(&mut session, &h));
    assert_eq!(session.output.bounds, (0, 0));
    assert!(!session.frames.suspended);
    Ok(())
}

#[test]
fn pending_events_cannot_double_a_large_frame_or_starve() -> io::Result<()> {
    let mut session = Session::new()?;
    let mut root = window(1, TOP);
    let full = Rect::new(0, 0, 1024, 128);
    root.frame.layout = Some(Layout {
        w: 1024,
        h: 128,
        format: 0,
    });
    root.frame.pixels.resize(full.bytes(), 0);
    session.windows.insert(Id::null(), root);
    session.events.attached = true;
    session.events.keyboard_locks(1);
    let (mut viewer, _client) = link()?;
    assert!(viewer.pack(&mut session)?);
    assert!(viewer.wire.capacity() < 2 * full.bytes());
    assert!(viewer.events_due);
    session
        .windows
        .get_mut(&Id::null())
        .unwrap()
        .frame
        .pending
        .full(full);
    assert!(viewer.pack(&mut session)?);
    assert_eq!(&viewer.wire[4..], &[16, 12, 0, 4, 0, 0, 0, 1, 0, 0, 0]);
    assert!(viewer.pack(&mut session)?);
    assert_eq!(viewer.wire.len(), 4 + 21 + 16 + full.bytes());
    assert!(!viewer.pack(&mut session)?);
    Ok(())
}

#[test]
fn window_position_requires_the_matching_connection_and_surface() -> io::Result<()> {
    let mut session = Session::new()?;
    let backend = Backend::<Session>::new().map_err(io::Error::other)?;
    let mut h = backend.handle();
    let top = id(&mut h);
    session.windows.insert(top.clone(), window(3, TOP));
    session.events.attached = true;
    let (mut viewer, _client) = link()?;
    let set_position = super::Call::SetWindowPosition as u16;
    for (conn, surface, expected) in [(3, 2, (0, 0)), (1, 3, (0, 0)), (2, 3, (7, 11))] {
        let bytes = packet(&command(set_position, &[conn, surface, 7, 11]));
        assert_eq!(viewer.receive(&bytes, &mut session, &h)?, bytes.len());
        assert_eq!(session.windows[&top].origin, expected);
    }
    let truncated = packet(&command(set_position, &[2]));
    assert!(viewer.receive(&truncated, &mut session, &h).is_err());
    Ok(())
}

#[test]
fn parent_first_geometry_and_destroy() -> io::Result<()> {
    let mut session = Session::new()?;
    let backend = Backend::<Session>::new().map_err(io::Error::other)?;
    let mut h = backend.handle();
    let top = id(&mut h);
    let popup = id(&mut h);
    let sub = id(&mut h);
    let mut root = window(3, TOP);
    root.geometry = (9, 7);
    root.view = (1, 1);
    root.scale = 2;
    let mut menu = window(2, POPUP);
    menu.popup_grabbed = true;
    menu.parent = Some(top.clone());
    menu.position = (14, 16);
    menu.geometry = (2, 5);
    let mut child = window(1, SUB);
    child.parent = Some(popup.clone());
    child.pending_parent = true;
    child.position = (-1, 4);
    child.z = -2;
    session.windows.insert(top.clone(), root);
    session.windows.insert(popup, menu);
    session.windows.insert(sub.clone(), child);
    assert!(super::Placement::mapped(&session, &session.windows[&sub]).is_none());
    session.window(&sub)?.pending_parent = false;
    session.events.attached = true;
    let (mut viewer, _client) = link()?;
    viewer.replay = true;
    for fields in [
        [2, 3, 1, 2, 1, 1, 0, 3, 0, 0, 0, 0],
        [2, 2, 4, 1, 0, 0, 0x10, 3, 3, 21, 18, 0],
        [2, 1, 2, 1, 0, 0, 0, 3, 2, 20, 22, -2],
    ] {
        assert!(viewer.pack(&mut session)?);
        let mut frame = &viewer.wire[4..];
        if fields[1] == 3 {
            assert_eq!(&frame[..5], &[3, 2, 0, 0, 0]);
            frame = &frame[5..];
        }
        assert_eq!(frame[0], 17);
        for (field, data) in fields.iter().zip(frame[1..].chunks_exact(4)) {
            assert_eq!(*field, word(data) as i32);
        }
        assert!(frame.ends_with(&[3, 2, 1, 4, 7, 6, 5, 8]));
    }
    assert!(viewer.pack(&mut session)?);
    assert_eq!(&viewer.wire[4..], &[16, 13, 0, 0, 0, 0, 0]);
    assert!(!viewer.pack(&mut session)?);
    session.windows.remove(&top);
    assert!(viewer.pack(&mut session)?);
    assert_eq!(viewer.wire[4..].len(), 3 * 19);
    assert!(viewer.last.is_empty());
    session.windows.clear();
    assert!(viewer.pack(&mut session)?);
    assert_eq!(&viewer.wire[4..], &[4, 2, 0, 0, 0]);
    Ok(())
}

#[test]
fn pending_frame_survives_later_commits_and_disconnect() -> io::Result<()> {
    let mut session = Session::new()?;
    session.windows.insert(Id::null(), window(1, TOP));
    session.events.attached = true;
    let (mut viewer, peer) = link()?;
    assert!(viewer.pack(&mut session)?);
    let frame = &mut session.windows.get_mut(&Id::null()).unwrap().frame;
    frame.pixels[4] = 23;
    frame.pending.full(Rect::new(1, 0, 1, 1));
    assert!(viewer.wire.ends_with(&[3, 2, 1, 4, 7, 6, 5, 8]));
    assert!(viewer.pack(&mut session)?);
    assert_eq!(viewer.wire.len(), 4 + 21 + 16 + 4);
    assert!(viewer.wire.ends_with(&[7, 6, 23, 8]));
    drop(peer);
    assert!(!viewer.write(&mut session)?);
    let (mut reconnected, _peer) = link()?;
    assert!(reconnected.pack(&mut session)?);
    assert!(reconnected.wire.ends_with(&[3, 2, 1, 4, 7, 6, 23, 8]));
    assert!(!reconnected.pack(&mut session)?);
    Ok(())
}

#[test]
fn input_region_subtract_and_readd() {
    let mut bytes = Vec::new();
    let region = vec![(true, 0, 0, 9, 9), (false, 2, 2, 5, 5), (true, 3, 3, 1, 1)];
    region::encode(
        &mut bytes,
        DisplayConnectionId::from_raw(1),
        2,
        Some(&region),
    );
    assert_eq!(&bytes[..3], &[16, 8, 0]);
    assert_eq!(word(&bytes[15..]), 0);
    assert_eq!(word(&bytes[19..]), 5);
    for x in -1..10 {
        for y in -1..10 {
            let contains = bytes[23..].chunks_exact(16).any(|r| {
                let left = word(r) as i32;
                let top = word(&r[4..]) as i32;
                (left..left + word(&r[8..]) as i32).contains(&x)
                    && (top..top + word(&r[12..]) as i32).contains(&y)
            });
            let inside = |range: std::ops::Range<i32>| range.contains(&x) && range.contains(&y);
            assert_eq!(
                contains,
                inside(0..9) && (!inside(2..7) || (x, y) == (3, 3))
            );
        }
    }
}

#[test]
fn failed_selection_read_echoes_the_request_id_before_status() -> io::Result<()> {
    let mut session = Session::new()?;
    let backend = Backend::<Session>::new().map_err(io::Error::other)?;
    session.events.attached = true;
    let mut request = b"\x0a\0\0\0text/plain".to_vec();
    words(&mut request, &[0x1234_5678, 4096]);
    session
        .seat
        .call(&backend.handle(), 28, &request, &mut session.events)?;
    // SelectionData: request ID, failed status, no clipboard bytes.
    assert_eq!(
        session.events.bytes,
        [
            16, 11, 0, 12, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 3, 0, 0, 0, 0, 0, 0, 0
        ]
    );
    Ok(())
}

#[test]
fn unattached_events_are_not_saved_and_slow_viewers_are_bounded() {
    let mut events = Events::default();
    events.selection_data(ClipboardReadId::from_raw(1), 0, b"text");
    assert!(events.bytes.is_empty());
    events.attached = true;
    for i in 0..5000 {
        events.keyboard_locks(i);
    }
    assert!(events.overflow);
    assert!(events.bytes.len() <= 4096 * 11);
}
