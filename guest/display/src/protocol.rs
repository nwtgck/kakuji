//! wayland-backend validates request signatures, object identities and FDs.
//! Reject invalid application state at this callback boundary. The display,
//! viewer and other Wayland connections must continue to work.
mod xdg;
use crate::shell::{CURSOR, SUB, Window};
use crate::shm::{Pool, Rect};
use crate::{Handle, Id, Result, Session, check, connection_id, emit, missing};
use Argument::{Fd, Fixed, Int, NewId, Object, Str, Uint};
use std::{ffi::CString, fs::File, os::fd::OwnedFd, sync::Arc};
use wayland_backend::{
    protocol::{Argument, Message},
    server::{ClientId, GlobalHandler, GlobalId, ObjectData},
};
use wayland_client::protocol::__interfaces::{
    WL_COMPOSITOR_INTERFACE, WL_DATA_DEVICE_MANAGER_INTERFACE, WL_OUTPUT_INTERFACE,
    WL_SEAT_INTERFACE, WL_SHM_INTERFACE, WL_SUBCOMPOSITOR_INTERFACE,
};
use wayland_protocols::{
    wp::cursor_shape::v1::client::__interfaces::WP_CURSOR_SHAPE_MANAGER_V1_INTERFACE,
    wp::fractional_scale::v1::client::__interfaces::WP_FRACTIONAL_SCALE_MANAGER_V1_INTERFACE,
    wp::pointer_constraints::zv1::client::__interfaces::ZWP_POINTER_CONSTRAINTS_V1_INTERFACE,
    wp::presentation_time::client::__interfaces::WP_PRESENTATION_INTERFACE,
    wp::primary_selection::zv1::client::__interfaces::ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_INTERFACE,
    wp::relative_pointer::zv1::client::__interfaces::ZWP_RELATIVE_POINTER_MANAGER_V1_INTERFACE,
    wp::text_input::zv3::client::__interfaces::ZWP_TEXT_INPUT_MANAGER_V3_INTERFACE,
    wp::viewporter::client::__interfaces::WP_VIEWPORTER_INTERFACE,
    xdg::decoration::zv1::client::__interfaces::ZXDG_DECORATION_MANAGER_V1_INTERFACE,
    xdg::shell::client::__interfaces::XDG_WM_BASE_INTERFACE,
};
type Request = Message<Id, OwnedFd>;

pub(crate) struct Handler;

pub fn advertise(h: &Handle) {
    for (interface, version) in [
        (&WL_COMPOSITOR_INTERFACE, 6),
        (&WL_OUTPUT_INTERFACE, 4),
        (&WL_SUBCOMPOSITOR_INTERFACE, 1),
        (&WL_SEAT_INTERFACE, 8),
        (&WL_DATA_DEVICE_MANAGER_INTERFACE, 3),
        (&ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_INTERFACE, 1),
        (&WL_SHM_INTERFACE, 2),
        (&XDG_WM_BASE_INTERFACE, 6),
        (&ZXDG_DECORATION_MANAGER_V1_INTERFACE, 1),
        (&WP_PRESENTATION_INTERFACE, 2),
        (&ZWP_POINTER_CONSTRAINTS_V1_INTERFACE, 1),
        (&ZWP_RELATIVE_POINTER_MANAGER_V1_INTERFACE, 1),
        (&WP_VIEWPORTER_INTERFACE, 1),
        (&WP_FRACTIONAL_SCALE_MANAGER_V1_INTERFACE, 1),
        (&WP_CURSOR_SHAPE_MANAGER_V1_INTERFACE, 1),
        (&ZWP_TEXT_INPUT_MANAGER_V3_INTERFACE, 1),
    ] {
        h.create_global::<Session>(interface, version, Arc::new(Handler));
    }
}

fn reject(h: &Handle, id: Id, error: std::io::Error) {
    let message = CString::new(error.to_string()).unwrap_or_default();
    h.post_error(id, 0, message);
}

impl GlobalHandler<Session> for Handler {
    fn bind(
        self: Arc<Self>,
        h: &Handle,
        s: &mut Session,
        _: ClientId,
        _: GlobalId,
        id: Id,
    ) -> Arc<dyn ObjectData<Session>> {
        if let Err(e) = s.bind(h, &id) {
            reject(h, id, e);
        }
        self
    }
}

impl ObjectData<Session> for Handler {
    fn request(
        self: Arc<Self>,
        h: &Handle,
        s: &mut Session,
        _: ClientId,
        msg: Request,
    ) -> Option<Arc<dyn ObjectData<Session>>> {
        let creates = msg.args.iter().any(|arg| matches!(arg, NewId(_)));
        let id = msg.sender_id.clone();
        if let Err(e) = s.request(h, msg) {
            reject(h, id, e);
        }
        if creates { Some(self) } else { None }
    }

    fn destroyed(self: Arc<Self>, h: &Handle, s: &mut Session, _: ClientId, id: Id) {
        match id.interface().name {
            "wl_data_source" | "zwp_primary_selection_source_v1" => s.seat.remove_source(h, &id),
            "wl_buffer" => {
                s.buffers.remove(&id);
            }
            "wl_shm_pool" => {
                s.pools.remove(&id);
            }
            "wl_region" => {
                s.regions.remove(&id);
            }
            "wl_surface" => {
                if let Some(mut w) = s.windows.remove(&id) {
                    if let Some(role) = &w.role {
                        s.discard_child(h, role);
                    }
                    w.discard_commits(h);
                    // Destroy pending callbacks without signalling a redraw.
                    for callback in w.pending.callbacks {
                        let _ = h.destroy_object::<Session>(&callback);
                    }
                }
                s.seat.remove(h, &id);
            }
            "wl_output" => s.output.remove(&id),
            "xdg_positioner" => {
                s.positions.remove(&id);
            }
            "xdg_surface"
            | "wl_subsurface"
            | "xdg_toplevel"
            | "xdg_popup"
            | "zxdg_toplevel_decoration_v1"
            | "wp_fractional_scale_v1"
            | "wp_viewport" => {
                if id.interface().name == "wl_subsurface" {
                    s.discard_child(h, &id);
                }
                if let Some(surface) = s.links.remove(&id)
                    && let Some(w) = s.windows.get_mut(&surface)
                {
                    if w.role.as_ref() == Some(&id) {
                        w.discard_commits(h);
                        w.role = None;
                        w.kind = None;
                        w.configured = false;
                        w.popup_grabbed = false;
                        w.frame = Default::default();
                        w.parent = None;
                        s.seat.unmap(h, &surface);
                    }
                    if w.xdg.as_ref() == Some(&id) {
                        w.xdg = None;
                    }
                    if w.viewport.as_ref() == Some(&id) {
                        w.viewport = None;
                        w.pending.source = Some(None);
                        w.pending.view = Some((0, 0));
                    }
                    if w.decoration.as_ref() == Some(&id) {
                        w.decoration = None;
                    }
                    if w.fractional.as_ref() == Some(&id) {
                        w.fractional = None;
                    }
                }
            }
            _ => s.seat.remove(h, &id),
        }
    }
}

fn coordinates(x: i32, y: i32) -> Result<()> {
    check(
        x.unsigned_abs() <= 32768 && y.unsigned_abs() <= 32768,
        "invalid coordinates",
    )
}

impl Session {
    fn bind(&mut self, h: &Handle, id: &Id) -> Result<()> {
        match id.interface().name {
            "wp_presentation" => emit(
                h,
                id,
                "clock_id",
                vec![Uint(rustix::time::ClockId::Monotonic as u32)],
            )?,
            "wl_shm" => {
                // WL_SHM_FORMAT_ARGB8888, WL_SHM_FORMAT_XRGB8888.
                for format in [0, 1] {
                    emit(h, id, "format", vec![Uint(format)])?;
                }
            }
            "wl_seat" => {
                // wl_seat.capability: pointer, keyboard and touch.
                emit(h, id, "capabilities", vec![Uint(1 | 2 | 4)])?;
                emit(
                    h,
                    id,
                    "name",
                    vec![Str(Some(Box::new(c"seat0".to_owned())))],
                )?;
            }
            "wl_output" => {
                self.output.bind(h, id.clone())?;
                for (surface, w) in &self.windows {
                    if id.same_client_as(surface) && w.frame.layout.is_some() {
                        emit(h, surface, "enter", vec![Object(id.clone())])?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn attach_child(&mut self, role: &Id, surface: &Id, parent: &Id) -> Result<()> {
        let mut ancestor = parent;
        for depth in 1..=32 {
            check(ancestor != surface, "cyclic subsurface")?;
            let parent = self
                .windows
                .get(ancestor)
                .ok_or_else(|| missing("unknown parent"))?;
            if parent.kind != Some(SUB) {
                break;
            }
            check(depth < 32, "too many nested subsurfaces")?;
            ancestor = parent
                .parent
                .as_ref()
                .ok_or_else(|| missing("unparented child"))?;
        }
        let w = self.window(surface)?;
        check(w.xdg.is_none(), "subsurface has xdg role")?;
        w.role(SUB, role.clone())?;
        w.sync = true;
        w.pending_parent = true;
        w.parent = Some(parent.clone());
        w.z = i32::MAX;
        self.window(parent)?
            .pending
            .positions
            .insert(role.clone(), (0, 0));
        self.links.insert(role.clone(), surface.clone());
        Ok(())
    }

    fn request(&mut self, h: &Handle, msg: Request) -> Result<()> {
        let Request {
            sender_id: id,
            opcode,
            args,
        } = msg;
        let kind = id.interface().name;
        let name = id.interface().requests[opcode as usize].name;
        match (kind, name, args.as_slice()) {
            ("wp_presentation", "feedback", [Object(surface), NewId(key)]) => {
                self.window(surface)?
                    .pending
                    .feedback
                    .request(key.clone())?;
            }
            (
                "zxdg_decoration_manager_v1",
                "get_toplevel_decoration",
                [NewId(decoration), Object(top)],
            ) => {
                let id = self.link(top)?;
                let w = self.window(&id)?;
                check(
                    w.decoration.is_none()
                        && w.frame.layout.is_none()
                        && !matches!(w.pending.attach, Some(Some(_))),
                    "duplicate or late decoration",
                )?;
                w.decoration = Some(decoration.clone());
                let configured = w.configured;
                self.links.insert(decoration.clone(), id.clone());
                if configured {
                    self.configure(h, &id, 0)?;
                }
            }
            ("zxdg_toplevel_decoration_v1", "set_mode", [Uint(1 | 2)])
            | ("zxdg_toplevel_decoration_v1", "unset_mode", []) => {
                let surface = self.link(&id)?;
                if self.window(&surface)?.configured {
                    self.configure(h, &surface, 0)?;
                }
            }
            ("xdg_toplevel", "destroy", []) => {
                check(
                    self.role(&id)?.decoration.is_none(),
                    "destroy decoration before toplevel",
                )?;
            }
            ("wl_compositor", "create_region", [NewId(key)]) => {
                check(self.regions.len() < 1024, "too many regions")?;
                self.regions.insert(key.clone(), Vec::new());
            }
            ("wl_region", "add" | "subtract", [Int(x), Int(y), Int(w), Int(height)]) => {
                let region = self
                    .regions
                    .get_mut(&id)
                    .ok_or_else(|| missing("missing region"))?;
                check(region.len() < 4096, "region limit")?;
                if *w > 0 && *height > 0 {
                    region.push((name == "add", *x, *y, *w, *height));
                }
            }
            ("wl_surface", "set_input_region", [Object(region)]) => {
                let input = if region.is_null() {
                    None
                } else {
                    Some(
                        self.regions
                            .get(region)
                            .ok_or_else(|| missing("unknown region"))?
                            .clone(),
                    )
                };
                self.window(&id)?.pending.input = Some(input);
            }
            ("wl_compositor", "create_surface", [NewId(new)]) => {
                check(self.windows.len() < 256, "too many surfaces")?;
                self.number = self
                    .number
                    .checked_add(1)
                    .ok_or_else(|| missing("surface limit"))?;
                self.windows.insert(
                    new.clone(),
                    Window::new(connection_id(h, &id)?, self.number),
                );
                self.output.scale(h, new)?;
            }
            (
                "wl_subcompositor",
                "get_subsurface",
                [NewId(role), Object(surface), Object(parent)],
            ) => self.attach_child(role, surface, parent)?,
            ("wl_subsurface", "set_position", [Int(x), Int(y)]) => {
                coordinates(*x, *y)?;
                let parent = self
                    .role(&id)?
                    .parent
                    .clone()
                    .ok_or_else(|| missing("no parent"))?;
                self.window(&parent)?.pending.positions.insert(id, (*x, *y));
            }
            ("wl_subsurface", "place_above" | "place_below", [Object(sibling)]) => {
                let child = self.link(&id)?;
                let parent = self
                    .window(&child)?
                    .parent
                    .clone()
                    .ok_or_else(|| missing("no parent"))?;
                check(
                    sibling != &child
                        && (sibling == &parent
                            || self.window(sibling)?.parent.as_ref() == Some(&parent)),
                    "invalid sibling",
                )?;
                let stack = &mut self.window(&parent)?.pending.stack;
                check(stack.len() < 512, "too many stack changes")?;
                stack.push((id, sibling.clone(), name == "place_above"));
            }
            ("wl_subsurface", "set_sync", []) => self.role(&id)?.sync = true,
            ("wl_subsurface", "set_desync", []) => self.desync(h, &self.link(&id)?)?,
            (
                "wl_data_device",
                "start_drag",
                [Object(source), Object(origin), Object(icon), Uint(serial)],
            ) => {
                let origin_number = self.window(origin)?.number;
                let number = if icon.is_null() {
                    0
                } else {
                    let surface = self.window(icon)?;
                    check(
                        surface
                            .kind
                            .is_none_or(|role| role == crate::shell::DND_ICON)
                            && surface.xdg.is_none(),
                        "drag icon has another role",
                    )?;
                    surface.number
                };
                let request = crate::input::DragRequest {
                    device: id,
                    source: source.clone(),
                    origin: origin.clone(),
                    origin_number,
                    icon: number,
                    serial: *serial,
                };
                if self.seat.start_drag(h, request, &mut self.events)? && number != 0 {
                    self.window(icon)?.kind = Some(crate::shell::DND_ICON);
                }
            }
            ("wl_pointer", "set_cursor", [Uint(serial), Object(surface), Int(hx), Int(hy)]) => {
                let number = if surface.is_null() {
                    0
                } else {
                    let w = self.window(surface)?;
                    check(
                        w.kind.is_none_or(|kind| kind == CURSOR),
                        "cursor has another role",
                    )?;
                    w.kind = Some(CURSOR);
                    w.number
                };
                self.seat.set_cursor(&id, *serial, number, *hx, *hy);
            }
            (
                "zwp_pointer_constraints_v1" | "zwp_locked_pointer_v1" | "zwp_confined_pointer_v1",
                _,
                _,
            ) => {
                self.constraint_request(h, &id, name, args.as_slice())?;
            }
            (
                "wl_seat"
                | "zwp_relative_pointer_manager_v1"
                | "wl_pointer"
                | "wl_data_device_manager"
                | "wl_data_device"
                | "wl_data_offer"
                | "wl_data_source"
                | "zwp_primary_selection_device_manager_v1"
                | "zwp_primary_selection_device_v1"
                | "zwp_primary_selection_source_v1"
                | "zwp_primary_selection_offer_v1"
                | "zwp_text_input_manager_v3"
                | "zwp_text_input_v3"
                | "wp_cursor_shape_manager_v1"
                | "wp_cursor_shape_device_v1",
                _,
                _,
            ) => {
                self.seat.request(h, &id, name, args.into_iter())?;
            }
            (
                "wp_fractional_scale_manager_v1",
                "get_fractional_scale",
                [NewId(fractional), Object(surface)],
            ) => {
                let w = self.window(surface)?;
                check(w.fractional.is_none(), "duplicate fractional scale")?;
                w.fractional = Some(fractional.clone());
                self.links.insert(fractional.clone(), surface.clone());
                self.output.fractional(h, fractional)?;
            }
            ("wp_viewporter", "get_viewport", [NewId(view), Object(surface)]) => {
                let w = self.window(surface)?;
                check(w.viewport.is_none(), "duplicate viewport")?;
                w.viewport = Some(view.clone());
                self.links.insert(view.clone(), surface.clone());
            }
            ("wp_viewport", "set_destination", [Int(width), Int(height)]) => {
                let size = (*width, *height);
                check(
                    size == (-1, -1) || (1..=32768).contains(width) && (1..=32768).contains(height),
                    "invalid viewport destination",
                )?;
                self.role(&id)?.pending.view = Some(if size == (-1, -1) { (0, 0) } else { size });
            }
            ("wp_viewport", "set_source", [Fixed(x), Fixed(y), Fixed(width), Fixed(height)]) => {
                let source = (*x, *y, *width, *height);
                self.role(&id)?.pending.source = Some(if source == (-256, -256, -256, -256) {
                    None
                } else {
                    check(
                        *x >= 0 && *y >= 0 && *width > 0 && *height > 0,
                        "invalid viewport source",
                    )?;
                    Some(source)
                });
            }
            ("wl_shm", "create_pool", [NewId(key), Fd(_), Int(size)]) => {
                check(self.pools.len() < 256, "pool limit")?;
                let (key, size) = (key.clone(), *size);
                let Some(Fd(fd)) = args.into_iter().nth(1) else {
                    return Err(missing("missing SHM file"));
                };
                self.pools.insert(key, Pool::open(File::from(fd), size)?);
            }
            ("wl_shm_pool", "resize", [Int(size)]) => self
                .pools
                .get_mut(&id)
                .ok_or_else(|| missing("missing pool"))?
                .grow(*size)?,
            (
                "wl_shm_pool",
                "create_buffer",
                [
                    NewId(key),
                    Int(offset),
                    Int(w),
                    Int(height),
                    Int(stride),
                    Uint(format),
                ],
            ) => {
                check(self.buffers.len() < 512, "buffer limit")?;
                let pool = self.pools.get(&id).ok_or_else(|| missing("missing pool"))?;
                self.buffers.insert(
                    key.clone(),
                    pool.buffer(*offset, *w, *height, *stride, *format)?,
                );
            }
            ("wl_surface", "attach", [Object(key), Int(x), Int(y)]) => {
                let buffer = if key.is_null() {
                    None
                } else {
                    let buf = self
                        .buffers
                        .get(key)
                        .ok_or_else(|| missing("unknown buffer"))?;
                    Some((key.clone(), buf.clone()))
                };
                coordinates(*x, *y)?;
                let changes = &mut self.window(&id)?.pending;
                changes.attach = Some(buffer);
                if (*x, *y) != (0, 0) {
                    changes.offset = Some((*x, *y));
                }
            }
            ("wl_surface", "damage" | "damage_buffer", [Int(x), Int(y), Int(w), Int(height)]) => {
                let pending = &mut self.window(&id)?.pending;
                let damage = if name == "damage" {
                    &mut pending.damage
                } else {
                    &mut pending.buffer_damage
                };
                *damage = damage.union(Rect::new(*x, *y, *w, *height));
            }
            ("wl_surface", "frame", [NewId(cb)]) => {
                self.window(&id)?.pending.callback(cb.clone())?
            }
            ("wl_surface", "commit", []) => self.commit(h, &id)?,
            ("wl_surface", "set_buffer_transform", [Int(value)]) => {
                check((0..=7).contains(value), "invalid buffer transform")?;
                self.window(&id)?.pending.transform = Some(*value);
            }
            ("wl_surface", "set_buffer_scale", [Int(scale)]) => {
                check((1..=8192).contains(scale), "invalid buffer scale")?;
                self.window(&id)?.pending.scale = Some(*scale as u32);
            }
            ("wl_surface", "offset", [Int(x), Int(y)]) => {
                coordinates(*x, *y)?;
                self.window(&id)?.pending.offset = Some((*x, *y));
            }
            // Opacity is merely a hint. The host always blends the actual
            // premultiplied alpha, including translucent decorations.
            ("wl_surface", "set_opaque_region", _) | (_, "destroy" | "release", _) => {}
            (kind, _, args) if kind.starts_with("xdg_") => self.xdg_request(h, &id, name, args)?,
            _ => return Err(missing("unsupported Wayland request")),
        }
        Ok(())
    }
}
