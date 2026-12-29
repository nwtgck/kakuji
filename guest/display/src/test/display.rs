//! Feedback and decoration handshakes over actual in-memory Wayland sockets.
use super::{App, Events, Server, paint};
use crate::bridge::Viewer;
use rustix::time::{ClockId, clock_gettime};
use std::io::Write;
use std::os::unix::net::UnixStream;
use wayland_client::{
    Connection, Dispatch, Proxy, QueueHandle, delegate_noop, protocol::wl_output,
};
use wayland_protocols::wp::presentation_time::client::{wp_presentation, wp_presentation_feedback};
use wayland_protocols::xdg::decoration::zv1::client::{
    zxdg_decoration_manager_v1, zxdg_toplevel_decoration_v1,
};
use wayland_protocols::xdg::shell::client::{xdg_popup, xdg_positioner, xdg_wm_base};

impl Dispatch<wp_presentation::WpPresentation, ()> for Events {
    fn event(
        state: &mut Self,
        _: &wp_presentation::WpPresentation,
        event: wp_presentation::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wp_presentation::Event::ClockId { clk_id } = event {
            state.presentation_clock = Some(clk_id);
        }
    }
}

impl Dispatch<wp_presentation_feedback::WpPresentationFeedback, ()> for Events {
    fn event(
        state: &mut Self,
        feedback: &wp_presentation_feedback::WpPresentationFeedback,
        event: wp_presentation_feedback::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        use wp_presentation_feedback::Event;
        let id = feedback.id().protocol_id();
        match event {
            Event::SyncOutput { .. } => state.sync_outputs += 1,
            Event::Presented {
                tv_sec_hi,
                tv_sec_lo,
                tv_nsec,
                refresh,
                seq_hi,
                seq_lo,
                flags,
            } => {
                assert_eq!((refresh, seq_hi, seq_lo, u32::from(flags)), (0, 0, 0, 0));
                assert!(tv_nsec < 1_000_000_000);
                let sec = u64::from(tv_sec_hi) << 32 | u64::from(tv_sec_lo);
                state
                    .presentations
                    .push((id, Some(sec * 1_000_000_000 + u64::from(tv_nsec))));
            }
            Event::Discarded => state.presentations.push((id, None)),
            _ => {}
        }
    }
}

fn now() -> u64 {
    let t = clock_gettime(ClockId::Monotonic);
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

fn viewer(server: &mut Server) -> (Viewer, UnixStream) {
    let (socket, mut link) = UnixStream::pair().unwrap();
    let mut viewer = Viewer::new(socket).unwrap();
    let mut init = vec![];
    init.extend(19u32.to_le_bytes());
    init.push(15); // STREAM CALL
    init.extend(1u16.to_le_bytes());
    init.extend(12u32.to_le_bytes());
    for arg in [1u32, 120, 0] {
        init.extend(arg.to_le_bytes());
    }
    link.write_all(&init).unwrap();
    assert!(viewer.read(&mut server.state, &server.backend.handle()));
    (viewer, link)
}

#[test]
fn feedback_only_reports_a_completed_virtual_output_update() {
    let mut server = Server::new();
    let h = server.backend.handle();
    let mut app = App::new(&mut server, 1);
    let q = app.queue.handle();
    let surface = app.toplevel(&mut server);
    let presentation = app.bind::<wp_presentation::WpPresentation>();
    app.bind::<wl_output::WlOutput>();
    let hidden = presentation.feedback(&surface, &q, ());
    paint(&app, &surface, 4);
    app.send(&mut server);
    server.state.finish_feedback(&h, None).unwrap();
    server.dispatch();
    app.receive();
    assert_eq!(
        app.events.presentation_clock,
        Some(ClockId::Monotonic as u32)
    );
    assert_eq!(
        app.events.presentations,
        [(hidden.id().protocol_id(), None)]
    );

    let (mut viewer, _link) = viewer(&mut server);
    let retired = presentation.feedback(&surface, &q, ());
    paint(&app, &surface, 7);
    let shown = presentation.feedback(&surface, &q, ());
    let duplicate = presentation.feedback(&surface, &q, ());
    paint(&app, &surface, 10);
    app.send(&mut server);
    server.state.finish_feedback(&h, Some(&viewer)).unwrap();
    server.dispatch();
    app.receive();
    assert_eq!(app.events.presentations.len(), 2);
    assert_eq!(
        app.events.presentations[1],
        (retired.id().protocol_id(), None)
    );
    let before = now();
    for _ in 0..5 {
        assert!(viewer.write(&mut server.state).unwrap());
        server.state.finish_feedback(&h, Some(&viewer)).unwrap();
        if !server.state.feedback_due {
            break;
        }
    }
    server.dispatch();
    app.receive();
    assert_eq!(app.events.sync_outputs, 2);
    let timestamp = app.events.presentations[2].1.unwrap();
    assert!((before..=now()).contains(&timestamp));
    assert_eq!(
        &app.events.presentations[2..],
        &[
            (shown.id().protocol_id(), Some(timestamp)),
            (duplicate.id().protocol_id(), Some(timestamp))
        ]
    );
}

delegate_noop!(Events: ignore zxdg_decoration_manager_v1::ZxdgDecorationManagerV1);
delegate_noop!(Events: ignore xdg_positioner::XdgPositioner);
delegate_noop!(Events: ignore wayland_client::protocol::wl_seat::WlSeat);

impl Dispatch<zxdg_toplevel_decoration_v1::ZxdgToplevelDecorationV1, ()> for Events {
    fn event(
        state: &mut Self,
        _: &zxdg_toplevel_decoration_v1::ZxdgToplevelDecorationV1,
        event: zxdg_toplevel_decoration_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let zxdg_toplevel_decoration_v1::Event::Configure { mode } = event {
            state.decoration_modes.push(mode.into());
        }
    }
}

impl Dispatch<xdg_popup::XdgPopup, ()> for Events {
    fn event(
        state: &mut Self,
        _: &xdg_popup::XdgPopup,
        event: xdg_popup::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_popup::Event::Configure {
            x,
            y,
            width,
            height,
        } = event
        {
            state.popups.push((x, y, width, height));
        }
    }
}

#[test]
fn client_side_decoration_is_negotiated_with_the_initial_configure() {
    use zxdg_toplevel_decoration_v1::Mode;
    let mut server = Server::new();
    let mut app = App::new(&mut server, 1);
    let q = app.queue.handle();
    let surface = app.surface();
    let xdg = app
        .bind::<xdg_wm_base::XdgWmBase>()
        .get_xdg_surface(&surface, &q, ());
    let top = xdg.get_toplevel(&q, ());
    let manager = app.bind::<zxdg_decoration_manager_v1::ZxdgDecorationManagerV1>();
    let decoration = manager.get_toplevel_decoration(&top, &q, ());
    decoration.set_mode(Mode::ServerSide);
    surface.commit();
    app.send(&mut server);
    app.receive();
    assert_eq!(app.events.decoration_modes, [Mode::ClientSide as u32]);
    decoration.unset_mode();
    app.send(&mut server);
    app.receive();
    assert_eq!(app.events.decoration_modes, [Mode::ClientSide as u32; 2]);
    decoration.destroy();
    top.destroy();
    xdg.destroy();
    surface.destroy();
    app.send(&mut server);
    assert!(server.state.windows.is_empty());
}

#[test]
fn explicit_grab_belongs_to_the_popup_role() {
    let mut server = Server::new();
    let mut app = App::new(&mut server, 1);
    let shell = app.bind::<xdg_wm_base::XdgWmBase>();
    let seat = app.bind::<wayland_client::protocol::wl_seat::WlSeat>();
    let q = app.queue.handle();
    let top = app.surface();
    let main = shell.get_xdg_surface(&top, &q, ());
    let _role = main.get_toplevel(&q, ());
    top.commit();
    app.send(&mut server);
    app.receive();
    paint(&app, &top, 0x33);
    let positioner = shell.create_positioner(&q, ());
    positioner.set_size(2, 2);
    positioner.set_anchor_rect(0, 0, 1, 1);
    let child = app.surface();
    for grab in [true, false] {
        let xdg = shell.get_xdg_surface(&child, &q, ());
        let popup = xdg.get_popup(Some(&main), &positioner, &q, ());
        if grab {
            popup.grab(&seat, 8);
        }
        child.commit();
        app.send(&mut server);
        app.receive();
        let id = app.id(&server, &child);
        assert_eq!(server.state.windows[&id].popup_grabbed, grab);
        popup.destroy();
        xdg.destroy();
        app.send(&mut server);
        assert!(!server.state.windows[&id].popup_grabbed);
    }
}

#[test]
fn reactive_popup_stays_on_screen_when_moving_parent_and_shrinking_output() {
    let mut server = Server::new();
    let h = server.backend.handle();
    let mut app = App::new(&mut server, 1);
    let shell = app.bind::<xdg_wm_base::XdgWmBase>();
    let q = app.queue.handle();
    let top = app.surface();
    let main = shell.get_xdg_surface(&top, &q, ());
    let _role = main.get_toplevel(&q, ());
    top.commit();
    app.send(&mut server);
    app.receive();
    paint(&app, &top, 0x33);
    app.send(&mut server);
    let id = app.id(&server, &top);
    server.state.set_position(&h, &id, 11, 10).unwrap();
    let positioner = shell.create_positioner(&q, ());
    positioner.set_size(20, 4);
    positioner.set_anchor_rect(4, 2, 2, 2);
    positioner.set_anchor(xdg_positioner::Anchor::Right);
    positioner.set_gravity(xdg_positioner::Gravity::Right);
    positioner.set_constraint_adjustment(xdg_positioner::ConstraintAdjustment::SlideX);
    positioner.set_reactive();
    let child = app.surface();
    let xdg = shell.get_xdg_surface(&child, &q, ());
    let _popup = xdg.get_popup(Some(&main), &positioner, &q, ());
    positioner.destroy();
    child.commit();
    app.send(&mut server);
    app.receive();
    let (_, buf) = app.buffer(20, 4, 0x66);
    child.attach(Some(&buf), 0, 0);
    child.damage_buffer(0, 0, 20, 4);
    child.commit();
    app.send(&mut server);
    app.receive();
    server.state.set_position(&h, &id, 1272, 10).unwrap();
    server.state.set_position(&h, &id, 601, 10).unwrap();
    server.state.desktop_size(&h, 609, 400).unwrap();
    app.connection
        .display()
        .get_registry(&app.queue.handle(), ());
    app.send(&mut server);
    app.receive();
    assert_eq!(
        app.events.popups,
        [
            (6, 1, 20, 4),
            (-12, 1, 20, 4),
            (6, 1, 20, 4),
            (-12, 1, 20, 4)
        ]
    );
}

#[test]
fn feedback_is_discarded_when_only_the_parent_loses_its_buffer() {
    let mut server = Server::new();
    let h = server.backend.handle();
    let (mut screen, _link) = viewer(&mut server);
    let mut app = App::new(&mut server, 1);
    let top = app.toplevel(&mut server);
    let (child, role) = super::sub(&app, &top);
    role.set_desync();
    paint(&app, &child, 0x43);
    paint(&app, &top, 0x66);
    app.send(&mut server);
    app.receive();
    drain(&mut screen, &mut server);
    top.attach(None, 0, 0);
    top.commit();
    let presentation = app.bind::<wp_presentation::WpPresentation>();
    let feedback = presentation.feedback(&child, &app.queue.handle(), ());
    paint(&app, &child, 0x51);
    app.send(&mut server);
    drain(&mut screen, &mut server);
    server.state.finish_feedback(&h, Some(&screen)).unwrap();
    server.dispatch();
    app.receive();
    let child_id = app.id(&server, &child);
    assert_eq!(server.state.windows[&child_id].frame.pixels, [0x51; 256]);
    assert_eq!(
        app.events.presentations,
        [(feedback.id().protocol_id(), None)]
    );
    assert_eq!(app.events.sync_outputs, 0);
    assert!(!server.state.feedback_due);
}

// Enough for the initial feature record, two small surfaces and their events.
// Bound the loop so an erroneously repeated update fails rather than stalling.
fn drain(viewer: &mut Viewer, server: &mut Server) {
    use rustix::event::PollFlags;
    for _ in 0..8 {
        assert!(viewer.write(&mut server.state).unwrap());
        if !viewer.interests().contains(PollFlags::OUT) {
            return;
        }
    }
    panic!("viewer still has queued output");
}

use wayland_protocols::wp::viewporter::client::{wp_viewport, wp_viewporter};
delegate_noop!(Events: ignore wp_viewporter::WpViewporter);
delegate_noop!(Events: ignore wp_viewport::WpViewport);

#[test]
fn fractional_viewport_damage_includes_the_final_pixel() {
    use std::os::unix::fs::FileExt;
    let mut server = Server::new();
    let h = server.backend.handle();
    let (mut screen, _link) = viewer(&mut server);
    server.state.set_scale(&h, 2, 150).unwrap();
    let mut app = App::new(&mut server, 1);
    let top = app.toplevel(&mut server);
    let view =
        app.bind::<wp_viewporter::WpViewporter>()
            .get_viewport(&top, &app.queue.handle(), ());
    view.set_destination(5, 3);
    let (file, buffer) = app.buffer(7, 4, 0x55);
    top.attach(Some(&buffer), 0, 0);
    top.damage(0, 0, 5, 3);
    top.commit();
    app.send(&mut server);
    app.receive();
    drain(&mut screen, &mut server);
    assert_eq!(app.events.releases, [buffer.id().protocol_id()]);

    let pixel = [0x11, 0x22, 0x33, 0xff];
    file.write_all_at(&pixel, 4 * (7 * 4 - 1)).unwrap();
    top.attach(Some(&buffer), 0, 0);
    top.damage(4, 2, 1, 1);
    top.commit();
    app.send(&mut server);
    app.receive();
    let frame = &server.state.windows[&app.id(&server, &top)].frame;
    let [patch] = frame.pending.areas() else {
        panic!("one changed pixel expected")
    };
    assert_eq!(
        (patch.left, patch.top, patch.right, patch.bottom),
        (6, 3, 7, 4)
    );
    assert_eq!(&frame.pixels[4 * (7 * 4 - 1)..], &pixel);
    assert_eq!(app.events.releases.len(), 2);
}
