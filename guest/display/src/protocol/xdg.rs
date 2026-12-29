//! Application-initiated shell operations. Viewer requests go through the
//! same geometry logic without echoing them back as user interactions.
use super::coordinates;
use crate::shell::{FULLSCREEN, MAXIMIZED, MINIMIZED, POPUP, Positioner, TOP};
use crate::{Handle, Id, Result, Session, check, emit, missing};
use Argument::{Int, NewId, Object, Str, Uint};
use std::os::fd::OwnedFd;
use wayland_backend::protocol::Argument;

impl Session {
    pub(super) fn xdg_request(
        &mut self,
        h: &Handle,
        id: &Id,
        name: &str,
        args: &[Argument<Id, OwnedFd>],
    ) -> Result<()> {
        match (id.interface().name, name, args) {
            ("xdg_wm_base", "get_xdg_surface", [NewId(xdg), Object(surface)]) => {
                let w = self.window(surface)?;
                check(w.xdg.is_none() && w.kind.is_none(), "duplicate xdg_surface")?;
                w.xdg = Some(xdg.clone());
                self.links.insert(xdg.clone(), surface.clone());
            }
            ("xdg_wm_base", "create_positioner", [NewId(position)]) => {
                check(self.positions.len() < 256, "too many positioners")?;
                self.positions
                    .insert(position.clone(), Positioner::default());
            }
            ("xdg_wm_base", "pong", [_]) => {}
            ("xdg_positioner", name, values) => {
                let pos = self
                    .positions
                    .get_mut(id)
                    .ok_or_else(|| missing("unknown positioner"))?;
                match (name, values) {
                    ("set_size", [Int(w), Int(h)]) => {
                        coordinates(*w, *h)?;
                        check(*w > 0 && *h > 0, "invalid positioner size")?;
                        pos.size = (*w, *h);
                    }
                    ("set_anchor_rect", [Int(x), Int(y), Int(w), Int(h)]) => {
                        coordinates(*x, *y)?;
                        coordinates(*w, *h)?;
                        check(*w >= 0 && *h >= 0, "invalid anchor")?;
                        pos.anchor_rect = (*x, *y, *w, *h);
                    }
                    ("set_anchor", [Uint(v)]) if *v <= 8 => pos.anchor = *v,
                    ("set_gravity", [Uint(v)]) if *v <= 8 => pos.gravity = *v,
                    ("set_offset", [Int(x), Int(y)]) => {
                        coordinates(*x, *y)?;
                        pos.offset = (*x, *y);
                    }
                    ("set_constraint_adjustment", [Uint(adjust)]) => pos.adjust = *adjust,
                    ("set_reactive", []) => pos.reactive = true,
                    // Parent size and configure serial are optional prediction
                    // hints. The compositor knows the committed parent geometry.
                    ("set_parent_size" | "set_parent_configure", _) => {}
                    _ => return Err(missing("invalid positioner request")),
                }
            }
            ("xdg_surface", "get_toplevel", [NewId(role)]) => {
                let surface = self.link(id)?;
                check(
                    self.windows
                        .values()
                        .filter(|w| w.kind == Some(TOP))
                        .count()
                        < 64,
                    "too many toplevels",
                )?;
                self.window(&surface)?.role(TOP, role.clone())?;
                self.links.insert(role.clone(), surface);
            }
            ("xdg_surface", "get_popup", [NewId(role), Object(parent), Object(positioner)]) => {
                let position = *self
                    .positions
                    .get(positioner)
                    .ok_or_else(|| missing("unknown positioner"))?;
                let parent = self.link(parent)?;
                let surface = self.link(id)?;
                check(parent != surface, "invalid popup parent")?;
                check(
                    matches!(self.window(&parent)?.kind, Some(TOP | POPUP)),
                    "invalid popup role",
                )?;
                let w = self.window(&surface)?;
                w.role(POPUP, role.clone())?;
                w.parent = Some(parent);
                self.links.insert(role.clone(), surface.clone());
                self.place_popup(&surface, position)?;
            }
            ("xdg_popup", "reposition", [Object(positioner), Uint(token)]) => {
                let position = *self
                    .positions
                    .get(positioner)
                    .ok_or_else(|| missing("unknown positioner"))?;
                let surface = self.link(id)?;
                self.place_popup(&surface, position)?;
                emit(h, id, "repositioned", vec![Uint(*token)])?;
                self.configure(h, &surface, 0)?;
                self.reposition_popups(h, &surface)?;
            }
            // The viewer needs to distinguish a menu from a passive tooltip
            // when the user clicks a different Wayland client's window.
            ("xdg_popup", "grab", [Object(_), Uint(_)]) => {
                self.role(id)?.popup_grabbed = true;
            }
            ("xdg_surface", "set_window_geometry", [Int(x), Int(y), Int(w), Int(height)]) => {
                coordinates(*x, *y)?;
                coordinates(*w, *height)?;
                check(*w > 0 && *height > 0, "invalid window size")?;
                self.role(id)?.pending.geometry = Some((*x, *y, *w, *height));
            }
            ("xdg_surface", "ack_configure", [Uint(serial)]) => self.ack(id, *serial)?,
            ("xdg_toplevel", "set_title", [Str(Some(s))]) => {
                self.role(id)?.title = s.as_bytes().to_vec()
            }
            ("xdg_toplevel", "set_app_id", [Str(Some(s))]) => {
                self.role(id)?.app_id = s.as_bytes().to_vec()
            }
            ("xdg_toplevel", "set_parent", [Object(parent)]) => {
                let parent = self.links.get(parent).cloned();
                self.role(id)?.parent = parent;
            }
            ("xdg_toplevel", "set_min_size" | "set_max_size", [Int(width), Int(height)]) => {
                check(*width >= 0 && *height >= 0, "negative size hint")?;
                let w = self.role(id)?;
                let size = (*width, *height);
                if name == "set_min_size" {
                    w.minimum = size;
                } else {
                    w.maximum = size;
                }
            }
            (
                "xdg_toplevel",
                "set_maximized" | "unset_maximized" | "set_fullscreen" | "unset_fullscreen"
                | "set_minimized",
                _,
            ) => {
                let (flag, on, event) = match name {
                    "set_maximized" => (MAXIMIZED, true, 2),
                    "unset_maximized" => (MAXIMIZED, false, 3),
                    "set_fullscreen" => (FULLSCREEN, true, 6),
                    "unset_fullscreen" => (FULLSCREEN, false, 7),
                    "set_minimized" => (MINIMIZED, true, 8),
                    _ => return Err(missing("invalid state")),
                };
                let surface = self.link(id)?;
                let w = self.window(&surface)?;
                let (conn, number) = (w.conn, w.number);
                self.events.interactive(conn, number, event, 0);
                self.set_state(h, &surface, flag, on, 0)?;
            }
            ("xdg_toplevel", "move" | "resize", [Object(_), Uint(serial), rest @ ..]) => {
                let surface = self.link(id)?;
                if self.seat.owns_press(&surface, *serial) {
                    let w = self.window(&surface)?;
                    let (conn, number) = (w.conn, w.number);
                    if w.state & FULLSCREEN == 0 {
                        let edge = if let [Uint(edge)] = rest { *edge } else { 0 };
                        self.events
                            .interactive(conn, number, u32::from(name == "resize"), edge);
                    }
                }
            }
            // No system menu is advertised in wm_capabilities.
            ("xdg_toplevel", "show_window_menu", _) => {}
            _ => return Err(missing("unknown xdg request")),
        }
        Ok(())
    }
}
