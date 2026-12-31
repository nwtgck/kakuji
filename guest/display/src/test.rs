//! Drive the real Unix protocol with generated Wayland proxies. No display,
//! filesystem socket, running guest, or platform window system is needed.
use super::{DisplayConnectionId, Id, Session, protocol};
use rustix::fs::{MemfdFlags, memfd_create};
use std::{
    collections::HashMap, fs::File, io::Write, os::fd::AsFd, os::unix::net::UnixStream, sync::Arc,
};
use wayland_backend::server::{Backend, ClientId};
use wayland_client::{
    Connection as ClientConnection, Dispatch, EventQueue, Proxy, QueueHandle, delegate_noop,
    protocol::{
        wl_buffer, wl_callback, wl_compositor, wl_output, wl_registry, wl_shm, wl_shm_pool,
        wl_subcompositor, wl_subsurface, wl_surface,
    },
};
use wayland_protocols::wp::fractional_scale::v1::client::{
    wp_fractional_scale_manager_v1, wp_fractional_scale_v1,
};
use wayland_protocols::xdg::shell::client::{xdg_surface, xdg_toplevel, xdg_wm_base};

struct Server {
    backend: Backend<Session>,
    state: Session,
}
impl Server {
    fn new() -> Self {
        let backend = Backend::new().unwrap();
        protocol::advertise(&backend.handle());
        Self {
            backend,
            state: Session::new().unwrap(),
        }
    }
    fn dispatch(&mut self) {
        self.backend.dispatch_all_clients(&mut self.state).unwrap();
        self.backend.flush(None).unwrap();
    }
}

#[derive(Default)]
struct Events {
    globals: HashMap<String, (u32, u32)>,
    releases: Vec<u32>,
    sizes: Vec<(i32, i32)>,
    suspended: bool,
    active: bool,
    presentation_clock: Option<u32>,
    sync_outputs: u32,
    presentations: Vec<(u32, Option<u64>)>,
    decoration_modes: Vec<u32>,
    popups: Vec<(i32, i32, i32, i32)>,
    frames: Vec<u32>,
    modes: Vec<(i32, i32)>,
    scales: Vec<i32>,
    fractional: Vec<u32>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for Events {
    fn event(
        state: &mut Self,
        _: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &ClientConnection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            state.globals.insert(interface, (name, version));
        }
    }
}
impl Dispatch<wl_buffer::WlBuffer, ()> for Events {
    fn event(
        state: &mut Self,
        buffer: &wl_buffer::WlBuffer,
        _: wl_buffer::Event,
        _: &(),
        _: &ClientConnection,
        _: &QueueHandle<Self>,
    ) {
        state.releases.push(buffer.id().protocol_id());
    }
}
impl Dispatch<wl_callback::WlCallback, ()> for Events {
    fn event(
        state: &mut Self,
        callback: &wl_callback::WlCallback,
        _: wl_callback::Event,
        _: &(),
        _: &ClientConnection,
        _: &QueueHandle<Self>,
    ) {
        state.frames.push(callback.id().protocol_id());
    }
}
impl Dispatch<wl_output::WlOutput, ()> for Events {
    fn event(
        state: &mut Self,
        _: &wl_output::WlOutput,
        event: wl_output::Event,
        _: &(),
        _: &ClientConnection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wl_output::Event::Mode { width, height, .. } => state.modes.push((width, height)),
            wl_output::Event::Scale { factor } => state.scales.push(factor),
            _ => {}
        }
    }
}
impl Dispatch<wp_fractional_scale_v1::WpFractionalScaleV1, ()> for Events {
    fn event(
        state: &mut Self,
        _: &wp_fractional_scale_v1::WpFractionalScaleV1,
        event: wp_fractional_scale_v1::Event,
        _: &(),
        _: &ClientConnection,
        _: &QueueHandle<Self>,
    ) {
        if let wp_fractional_scale_v1::Event::PreferredScale { scale } = event {
            state.fractional.push(scale);
        }
    }
}
impl Dispatch<xdg_surface::XdgSurface, ()> for Events {
    fn event(
        _: &mut Self,
        surface: &xdg_surface::XdgSurface,
        event: xdg_surface::Event,
        _: &(),
        _: &ClientConnection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_surface::Event::Configure { serial } = event {
            surface.ack_configure(serial);
        }
    }
}
impl Dispatch<xdg_toplevel::XdgToplevel, ()> for Events {
    fn event(
        state: &mut Self,
        _: &xdg_toplevel::XdgToplevel,
        event: xdg_toplevel::Event,
        _: &(),
        _: &ClientConnection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_toplevel::Event::Configure {
            width,
            height,
            states,
        } = event
        {
            state.sizes.push((width, height));
            state.active = states
                .chunks_exact(4)
                .any(|v| v == (xdg_toplevel::State::Activated as u32).to_ne_bytes());
            state.suspended = states
                .chunks_exact(4)
                .any(|state| state == (xdg_toplevel::State::Suspended as u32).to_ne_bytes());
        }
    }
}

delegate_noop!(Events: ignore wl_compositor::WlCompositor);
delegate_noop!(Events: ignore wl_surface::WlSurface);
delegate_noop!(Events: ignore wl_subcompositor::WlSubcompositor);
delegate_noop!(Events: ignore wl_subsurface::WlSubsurface);
delegate_noop!(Events: ignore wl_shm::WlShm);
delegate_noop!(Events: ignore wl_shm_pool::WlShmPool);
delegate_noop!(Events: ignore xdg_wm_base::XdgWmBase);
delegate_noop!(Events: ignore wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1);

struct App {
    client: ClientId,
    connection: ClientConnection,
    queue: EventQueue<Events>,
    registry: wl_registry::WlRegistry,
    events: Events,
}

impl App {
    fn new(server: &mut Server, number: u32) -> Self {
        let (socket, peer) = UnixStream::pair().unwrap();
        let client = server
            .backend
            .handle()
            .insert_client(socket, Arc::new(DisplayConnectionId::from_raw(number)))
            .unwrap();
        let connection = ClientConnection::from_socket(peer).unwrap();
        let queue = connection.new_event_queue();
        let registry = connection.display().get_registry(&queue.handle(), ());
        let mut app = Self {
            client,
            connection,
            queue,
            registry,
            events: Events::default(),
        };
        app.send(server);
        app.receive();
        app
    }

    fn send(&self, server: &mut Server) {
        self.connection.flush().unwrap();
        server.dispatch();
    }

    fn receive(&mut self) {
        self.queue.prepare_read().unwrap().read().unwrap();
        self.queue.dispatch_pending(&mut self.events).unwrap();
    }

    fn bind<P: Proxy + 'static>(&self) -> P
    where
        Events: Dispatch<P, ()>,
    {
        let (name, version) = self.events.globals[P::interface().name];
        self.registry.bind(name, version, &self.queue.handle(), ())
    }

    fn surface(&self) -> wl_surface::WlSurface {
        self.bind::<wl_compositor::WlCompositor>()
            .create_surface(&self.queue.handle(), ())
    }

    fn toplevel(&mut self, server: &mut Server) -> wl_surface::WlSurface {
        let surface = self.surface();
        let xdg = self.bind::<xdg_wm_base::XdgWmBase>().get_xdg_surface(
            &surface,
            &self.queue.handle(),
            (),
        );
        xdg.get_toplevel(&self.queue.handle(), ());
        surface.commit();
        self.send(server);
        self.receive();
        surface
    }

    fn id(&self, server: &Server, surface: &wl_surface::WlSurface) -> Id {
        server
            .backend
            .handle()
            .object_for_protocol_id(
                self.client.clone(),
                wl_surface::WlSurface::interface(),
                surface.id().protocol_id(),
            )
            .unwrap()
    }

    fn buffer(&self, width: i32, height: i32, value: u8) -> (File, wl_buffer::WlBuffer) {
        let mut file = File::from(memfd_create("test", MemfdFlags::CLOEXEC).unwrap());
        let size = width * height * 4;
        file.write_all(&vec![value; size as usize]).unwrap();
        let pool =
            self.bind::<wl_shm::WlShm>()
                .create_pool(file.as_fd(), size, &self.queue.handle(), ());
        let buffer = pool.create_buffer(
            0,
            width,
            height,
            width * 4,
            wl_shm::Format::Argb8888,
            &self.queue.handle(),
            (),
        );
        pool.destroy();
        (file, buffer)
    }
}

#[test]
fn protocol_error_and_disconnect_leave_other_clients_running() {
    let mut server = Server::new();
    let mut first = App::new(&mut server, 41);
    let mut second = App::new(&mut server, 73);
    let a = first.toplevel(&mut server);
    let b = second.toplevel(&mut server);
    assert_eq!(a.id().protocol_id(), b.id().protocol_id());
    let a_id = first.id(&server, &a);
    let b_id = second.id(&server, &b);
    assert_eq!(
        server.state.windows[&a_id].conn,
        DisplayConnectionId::from_raw(41)
    );
    assert_eq!(
        server.state.windows[&b_id].conn,
        DisplayConnectionId::from_raw(73)
    );
    assert_ne!(
        server.state.windows[&a_id].number,
        server.state.windows[&b_id].number
    );
    a.set_buffer_scale(0);
    first.send(&mut server);
    assert!(!server.state.windows.contains_key(&a_id));
    assert!(server.state.windows.contains_key(&b_id));
    let (_file, buffer) = second.buffer(3, 2, 42);
    b.attach(Some(&buffer), 0, 0);
    b.commit();
    second.send(&mut server);
    second.receive();
    assert_eq!(second.events.releases, [buffer.id().protocol_id()]);
    assert_eq!(server.state.windows[&b_id].frame.pixels, [42; 24]);
    drop(second);
    server.dispatch();
    assert!(server.state.windows.is_empty());
    assert!(server.state.buffers.is_empty());
    assert!(server.state.links.is_empty());
}

#[test]
fn synchronized_child_latches_only_committed_state_and_releases_after_parent() {
    let mut server = Server::new();
    let mut app = App::new(&mut server, 1);
    let top = app.toplevel(&mut server);
    let child = app.surface();
    let sub = app
        .bind::<wl_subcompositor::WlSubcompositor>()
        .get_subsurface(&child, &top, &app.queue.handle(), ());
    sub.set_position(12, 9);
    let (_file, buffer) = app.buffer(8, 4, 15);
    child.attach(Some(&buffer), 0, 0);
    child.set_buffer_scale(2);
    child.commit();
    child.set_buffer_scale(1);
    app.send(&mut server);
    let id = app.id(&server, &child);
    assert!(server.state.windows[&id].frame.layout.is_none());
    assert_eq!(server.state.windows[&id].position, (0, 0));
    app.receive();
    assert!(app.events.releases.is_empty());
    top.commit();
    app.send(&mut server);
    app.receive();
    assert_eq!(app.events.releases, [buffer.id().protocol_id()]);
    let w = &server.state.windows[&id];
    assert_eq!(w.frame.pixels, [15; 128]);
    assert_eq!(w.scale, 2);
    assert_eq!(w.position, (12, 9));
    child.commit();
    sub.set_desync();
    app.send(&mut server);
    assert_eq!(server.state.windows[&id].scale, 1);
}

#[test]
fn hidden_children_release_buffers_and_resume_with_the_latest_pixels() {
    let mut server = Server::new();
    let h = server.backend.handle();
    server.state.set_suspended(&h, false).unwrap();
    let mut app = App::new(&mut server, 1);
    let top = app.toplevel(&mut server);
    let root = app.id(&server, &top);
    let child = app.surface();
    let sub = app
        .bind::<wl_subcompositor::WlSubcompositor>()
        .get_subsurface(&child, &top, &app.queue.handle(), ());
    sub.set_desync();
    server.state.set_visible(&h, &root, false).unwrap();
    let (_file, buffer) = app.buffer(2, 1, 23);
    child.attach(Some(&buffer), 0, 0);
    let callback = child.frame(&app.queue.handle(), ());
    child.commit();
    app.send(&mut server);
    app.receive();
    assert!(app.events.suspended);
    assert_eq!(app.events.releases, [buffer.id().protocol_id()]);
    assert!(app.events.frames.is_empty());
    assert!(server.state.frames.timeout().is_none());
    let child_id = app.id(&server, &child);
    assert_eq!(server.state.windows[&child_id].frame.pixels, [23; 8]);

    // A viewer taking over does not inherit the old viewer's per-window
    // visibility. Existing content remains available without another commit.
    server.state.viewer_gone(&h).unwrap();
    assert!(server.state.frames.timeout().is_some());
    server.state.set_suspended(&h, false).unwrap();
    server.state.frames.advance();
    server.state.finish_frames(&h).unwrap();
    server.dispatch();
    app.receive();
    assert!(!app.events.suspended);
    assert_eq!(app.events.frames, [callback.id().protocol_id()]);
    assert!(server.state.frames.timeout().is_none());
    assert_eq!(server.state.windows[&child_id].frame.pixels, [23; 8]);
}

#[test]
fn destroyed_synchronized_subsurface_releases_buffer_without_a_spurious_redraw() {
    let mut server = Server::new();
    let mut app = App::new(&mut server, 1);
    let top = app.toplevel(&mut server);
    let child = app.surface();
    let sub = app
        .bind::<wl_subcompositor::WlSubcompositor>()
        .get_subsurface(&child, &top, &app.queue.handle(), ());
    let (_file, buffer) = app.buffer(2, 1, 9);
    child.attach(Some(&buffer), 0, 0);
    child.frame(&app.queue.handle(), ());
    child.commit();
    sub.destroy();
    child.destroy();
    top.commit();
    app.send(&mut server);
    app.receive();
    assert_eq!(app.events.releases, [buffer.id().protocol_id()]);
    assert!(app.events.frames.is_empty());
    assert!(server.state.frames.timeout().is_none());
    assert_eq!(server.state.windows.len(), 1);
}

#[test]
fn integer_monitor_scale_and_fractional_surface_preference_are_independent() {
    let mut server = Server::new();
    let h = server.backend.handle();
    let mut app = App::new(&mut server, 1);
    let top = app.toplevel(&mut server);
    app.bind::<wl_output::WlOutput>();
    app.bind::<wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1>()
        .get_fractional_scale(&top, &app.queue.handle(), ());
    app.send(&mut server);
    app.receive();
    assert_eq!(app.events.modes, [(1280, 720)]);
    assert_eq!(app.events.scales, [1]);
    assert_eq!(app.events.fractional, [120]);
    // Browser zoom, a fractional display and an integer display. The mode
    // must remain expressed in integer output pixels, not 120ths.
    server.state.set_scale(&h, 1, 96).unwrap();
    server.state.set_scale(&h, 1, 150).unwrap();
    server.state.set_scale(&h, 2, 180).unwrap();
    server.state.set_scale(&h, 2, 240).unwrap();
    server.state.desktop_size(&h, 900, 720).unwrap();
    server.dispatch();
    app.receive();
    assert_eq!(app.events.modes, [(1280, 720), (2560, 1440), (1800, 1440)]);
    assert_eq!(app.events.scales, [1, 2, 2]);
    assert_eq!(app.events.fractional, [120, 96, 150, 180, 240]);
}
fn sub(
    app: &App,
    parent: &wl_surface::WlSurface,
) -> (wl_surface::WlSurface, wl_subsurface::WlSubsurface) {
    let child = app.surface();
    let sub = app
        .bind::<wl_subcompositor::WlSubcompositor>()
        .get_subsurface(&child, parent, &app.queue.handle(), ());
    (child, sub)
}

fn paint(app: &App, surface: &wl_surface::WlSurface, color: u8) -> wl_buffer::WlBuffer {
    let (_, b) = app.buffer(8, 8, color);
    surface.attach(Some(&b), 0, 0);
    surface.damage_buffer(0, 0, 8, 8);
    surface.commit();
    b
}

#[test]
fn ancestor_commit_does_not_latch_future_positions() {
    let mut server = Server::new();
    let mut app = App::new(&mut server, 1);
    let a = app.toplevel(&mut server);
    let (b, _) = sub(&app, &a);
    let (c, role) = sub(&app, &b);
    role.set_position(2, 3);
    paint(&app, &c, 0x33);
    paint(&app, &b, 0x22);
    role.set_position(7, 9);
    paint(&app, &a, 0x11);
    app.send(&mut server);
    let id = app.id(&server, &c);
    assert_eq!(server.state.windows[&id].position, (2, 3));
    b.commit();
    a.commit();
    app.send(&mut server);
    assert_eq!(server.state.windows[&id].position, (7, 9));
}

#[test]
fn redundant_desync_cannot_publish_synchronized_grandchild() {
    let mut server = Server::new();
    let mut app = App::new(&mut server, 1);
    let a = app.toplevel(&mut server);
    let (b, role) = sub(&app, &a);
    role.set_desync();
    paint(&app, &b, 0x22);
    paint(&app, &a, 0x11);
    let (c, _) = sub(&app, &b);
    paint(&app, &c, 0x33);
    app.send(&mut server);
    let id = app.id(&server, &c);
    assert!(server.state.windows[&id].frame.layout.is_none());
    role.set_desync();
    app.send(&mut server);
    assert!(server.state.windows[&id].frame.layout.is_none());
    b.commit();
    app.send(&mut server);
    assert_eq!(server.state.windows[&id].frame.pixels, [0x33; 256]);
}

#[test]
fn inherited_desync_unlocks_committed_grandchild() {
    let mut server = Server::new();
    let mut app = App::new(&mut server, 1);
    let a = app.toplevel(&mut server);
    let (b, role) = sub(&app, &a);
    let (c, subc) = sub(&app, &b);
    subc.set_desync();
    paint(&app, &b, 0x22);
    paint(&app, &a, 0x11);
    paint(&app, &c, 0x33);
    app.send(&mut server);
    let id = app.id(&server, &c);
    assert!(server.state.windows[&id].frame.layout.is_none());
    role.set_desync();
    app.send(&mut server);
    assert_eq!(server.state.windows[&id].frame.pixels, [0x33; 256]);
}

#[test]
fn discarded_role_releases_committed_buffer() {
    let mut server = Server::new();
    let mut app = App::new(&mut server, 1);
    let a = app.toplevel(&mut server);
    let (b, role) = sub(&app, &a);
    let buf = paint(&app, &b, 0x22);
    role.destroy();
    paint(&app, &a, 0x11);
    app.send(&mut server);
    let id = app.id(&server, &b);
    app.receive();
    assert!(server.state.windows[&id].cached.is_none());
    assert!(app.events.releases.contains(&buf.id().protocol_id()));
}

#[test]
fn grandchild_paint_after_parent_commit_waits_for_next_parent_commit() {
    let mut server = Server::new();
    let mut app = App::new(&mut server, 1);
    let a = app.toplevel(&mut server);
    let (b, _) = sub(&app, &a);
    let (c, _) = sub(&app, &b);
    let original = paint(&app, &c, 0x33);
    paint(&app, &b, 0x22);
    let later = paint(&app, &c, 0x44);
    paint(&app, &a, 0x11);
    app.send(&mut server);
    let id = app.id(&server, &c);
    app.receive();
    assert_eq!(server.state.windows[&id].frame.pixels.first(), Some(&0x33));
    assert!(app.events.releases.contains(&original.id().protocol_id()));
    assert!(!app.events.releases.contains(&later.id().protocol_id()));
    b.commit();
    a.commit();
    app.send(&mut server);
    app.receive();
    assert_eq!(server.state.windows[&id].frame.pixels.first(), Some(&0x44));
    assert!(app.events.releases.contains(&later.id().protocol_id()));
}

#[test]
fn keyboard_activation_belongs_to_only_one_viewers_target() {
    let mut server = Server::new();
    let h = server.backend.handle();
    let mut one = App::new(&mut server, 1);
    let mut two = App::new(&mut server, 2);
    let a = one.toplevel(&mut server);
    let b = two.toplevel(&mut server);
    paint(&one, &a, 1);
    one.send(&mut server);
    let id_a = one.id(&server, &a);
    server
        .state
        .focus(&h, &id_a, DisplayConnectionId::from_raw(1))
        .unwrap();
    paint(&two, &b, 2);
    two.send(&mut server);
    one.receive();
    two.receive();
    assert!(one.events.active);
    assert!(!two.events.active);
    let id_b = two.id(&server, &b);
    server
        .state
        .focus(&h, &id_b, DisplayConnectionId::from_raw(2))
        .unwrap();
    server
        .state
        .keyboard_leave(&h, DisplayConnectionId::from_raw(1))
        .unwrap(); // stale leave
    server.dispatch();
    one.receive();
    two.receive();
    assert!(!one.events.active);
    assert!(two.events.active);
    server.state.minimize(&h, &id_b, true).unwrap();
    server.dispatch();
    two.receive();
    assert!(!two.events.active);
    assert!(two.events.suspended);
    assert!(server.state.seat.active_surface().is_none());
    server
        .state
        .focus(&h, &id_b, DisplayConnectionId::from_raw(2))
        .unwrap();
    assert!(server.state.seat.active_surface().is_none());
    server
        .state
        .focus(&h, &id_a, DisplayConnectionId::from_raw(1))
        .unwrap();
    server
        .state
        .keyboard_leave(&h, DisplayConnectionId::from_raw(1))
        .unwrap();
    server.dispatch();
    one.receive();
    assert!(!one.events.active);
}

#[test]
fn resize_reservation_yields_to_live_pixels_before_rejecting_an_update() {
    let mut server = Server::new();
    let mut app = App::new(&mut server, 1);
    let a = app.toplevel(&mut server);
    let b = app.toplevel(&mut server);
    let id = app.id(&server, &a);
    let other = app.id(&server, &b);
    let (file, buffer) = app.buffer(1024, 512, 23);
    a.attach(Some(&buffer), 0, 0);
    a.commit();
    app.send(&mut server);
    drop(file);
    let bytes = server.state.windows[&id].frame.pixels.capacity();
    assert_eq!(bytes, 1024 * 512 * 4);
    paint(&app, &a, 7);
    app.send(&mut server);
    assert_eq!(server.state.windows[&id].frame.pixels.capacity(), 256);
    // Modest shrinks reuse the old allocation. Recover the spare capacity
    // only when another window actually needs those bytes.
    let (_file, buffer) = app.buffer(7, 8, 6);
    a.attach(Some(&buffer), 0, 0);
    a.commit();
    app.send(&mut server);
    assert_eq!(server.state.windows[&id].frame.pixels.capacity(), 256);
    server.state.make_room(&other, 256, 480).unwrap();
    assert_eq!(server.state.windows[&id].frame.pixels.capacity(), 224);
    assert!(server.state.make_room(&other, 256, 479).is_err());
    assert_eq!(server.state.windows[&id].frame.pixels, [6; 224]);
}

mod display;

#[test]
fn a_closed_short_shm_file_does_not_end_another_application() {
    let mut server = Server::new();
    let mut one = App::new(&mut server, 1);
    let mut two = App::new(&mut server, 2);
    let a = one.toplevel(&mut server);
    let b = two.toplevel(&mut server);
    let (fd, buf) = one.buffer(16, 16, 0x11);
    one.send(&mut server);
    fd.set_len(0).unwrap();
    drop(fd);
    a.attach(Some(&buf), 0, 0);
    a.damage_buffer(0, 0, 16, 16);
    a.commit();
    one.send(&mut server);
    let other = paint(&two, &b, 0x51);
    two.send(&mut server);
    two.receive();
    assert_eq!(two.events.releases, [other.id().protocol_id()]);
    let id = two.id(&server, &b);
    assert_eq!(server.state.windows[&id].frame.pixels, [0x51; 256]);
    assert_eq!(server.state.windows.len(), 1);
}

#[test]
fn suspending_the_viewer_keeps_the_focused_wayland_window_active() {
    let mut server = Server::new();
    let h = server.backend.handle();
    server.state.set_suspended(&h, false).unwrap();
    let mut app = App::new(&mut server, 1);
    let top = app.toplevel(&mut server);
    paint(&app, &top, 0x11);
    app.send(&mut server);
    let id = app.id(&server, &top);
    server
        .state
        .focus(&h, &id, DisplayConnectionId::from_raw(1))
        .unwrap();
    for suspended in [true, false] {
        server.state.set_suspended(&h, suspended).unwrap();
        server.dispatch();
        app.receive();
        assert!(app.events.active);
        assert_eq!(app.events.suspended, suspended);
    }
}

#[test]
fn losing_the_viewer_deactivates_a_pre_suspension_client() {
    let mut server = Server::new();
    let h = server.backend.handle();
    server.state.set_suspended(&h, false).unwrap();
    let mut app = App::new(&mut server, 1);
    app.events.globals.get_mut("xdg_wm_base").unwrap().1 = 1;
    let top = app.toplevel(&mut server);
    paint(&app, &top, 0x11);
    app.send(&mut server);
    let id = app.id(&server, &top);
    server
        .state
        .focus(&h, &id, DisplayConnectionId::from_raw(1))
        .unwrap();
    server.dispatch();
    app.receive();
    assert!(app.events.active);
    server.state.seat.release(&h).unwrap();
    server.state.viewer_gone(&h).unwrap();
    server.dispatch();
    app.receive();
    assert!(!app.events.active);
    assert!(!app.events.suspended);
}

#[test]
fn releasing_the_shm_factory_keeps_existing_pools_usable() {
    let mut server = Server::new();
    let mut app = App::new(&mut server, 1);
    let top = app.toplevel(&mut server);
    let q = app.queue.handle();
    let shm = app.bind::<wl_shm::WlShm>();
    assert_eq!(shm.version(), 2);
    let mut file = File::from(memfd_create("released-shm", MemfdFlags::CLOEXEC).unwrap());
    file.write_all(&[0x39; 16]).unwrap();
    let pool = shm.create_pool(file.as_fd(), 16, &q, ());
    app.send(&mut server);
    app.receive();
    let h = server.backend.handle();
    let object = h
        .object_for_protocol_id(
            app.client.clone(),
            wl_shm::WlShm::interface(),
            shm.id().protocol_id(),
        )
        .unwrap();
    shm.release();
    app.send(&mut server);
    assert!(h.object_info(object).is_err());
    assert_eq!(server.state.pools.len(), 1);

    let buffer = pool.create_buffer(0, 2, 2, 8, wl_shm::Format::Argb8888, &q, ());
    pool.destroy();
    top.attach(Some(&buffer), 0, 0);
    top.damage_buffer(0, 0, 2, 2);
    top.commit();
    let rebound = app.bind::<wl_shm::WlShm>();
    app.send(&mut server);
    app.receive();
    assert!(rebound.is_alive());
    assert!(server.state.pools.is_empty());
    assert_eq!(app.events.releases, [buffer.id().protocol_id()]);
    let id = app.id(&server, &top);
    assert_eq!(server.state.windows[&id].frame.pixels, [0x39; 16]);
}
