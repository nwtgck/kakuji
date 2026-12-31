//! Keyboard focus belongs to a top-level. Pointer focus can target an
//! individual child and remains captured during a button drag.
use super::{DisplayConnectionId, DisplayMode, Id, Layer, Role, Scene};
use crate::host::gui::evdev::EvdevKeyCode;
use crate::host::gui::viewer_call::{self, Call, POPUP_GRABBED, call, call_for_connection, commit};

#[derive(Default)]
pub(super) struct Seat {
    keyboard: Option<Id>,
    keys: Vec<HeldKey>,
    pointer: Option<Pointer>,
    hover: Option<Id>,
    // Last 24.8 coordinates delivered to the hovered surface. Its origin or
    // viewport can change without a physical pointer event.
    local: (i32, i32),
    buttons: u8,
    dismissing: bool,
    grab: Option<Grab>,
}

// Keep the physical pixel until the target layer is known. Each layer's
// projected origin and width may have rounded at a different edge.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Pointer {
    x: i32,
    y: i32,
}

impl Pointer {
    fn local(self, layer: &Layer) -> (i32, i32) {
        // Sample in the same rectangle as paint(), retaining Wayland 24.8
        // precision. At density >= 1 each logical cell spans at least one pixel.
        fn fixed(pixel: i32, pixels: i32, logical: i32) -> i32 {
            if logical == pixels {
                return pixel * 256;
            }
            (i64::from(pixel) * 256 * i64::from(logical)).div_euclid(i64::from(pixels)) as i32
        }
        let b = layer.pixels;
        (
            fixed(self.x - b.x, b.width, layer.logical.width),
            fixed(self.y - b.y, b.height, layer.logical.height),
        )
    }

    fn drag_from(self, start: Self, mode: DisplayMode) -> (i32, i32) {
        // Moving a window uses the output's ratio, independent of where
        // the window is currently drawn or which layer is under the cursor.
        (
            (self.x - start.x) * i32::from(mode.logical_width) / i32::from(mode.width),
            (self.y - start.y) * i32::from(mode.logical_height) / i32::from(mode.height),
        )
    }
}

// Keep physical modifiers across a window switch without forwarding a
// release into a different client's keyboard.
struct HeldKey {
    code: EvdevKeyCode,
    delivered: bool,
}

#[derive(Clone, Copy)]
struct Grab {
    id: Id,
    edges: u32,
    pointer: Pointer,
    origin: (i32, i32),
    size: (i32, i32),
}

impl Seat {
    pub(super) fn forget(&mut self, id: Id) {
        if self.keyboard == Some(id) {
            self.keyboard = None;
            // A Wayland client disconnected while the viewer is still here.
            // The old target cannot receive releases, but physical keys may
            // still be held until the viewer sends their matching key-up.
            for key in &mut self.keys {
                key.delivered = false;
            }
        }
        if self.hover == Some(id) {
            self.hover = None;
        }
        if self.grab.is_some_and(|g| g.id == id) {
            self.grab = None;
        }
    }

    // Restore held modifiers on the first click or keystroke that uses
    // them. A focus change alone (e.g. Alt+Tab) must not press keys.
    fn restore_modifiers(&mut self, conn: DisplayConnectionId, time: u32, out: &mut Vec<u8>) {
        for key in &mut self.keys {
            if !key.delivered && key.code.is_modifier() {
                viewer_call::key(out, conn, time, key.code, true);
                key.delivered = true;
            }
        }
    }
}

impl Scene {
    fn leave_keyboard(&mut self, out: &mut Vec<u8>) {
        if let Some(old) = self.seat.keyboard.take() {
            let time = self.time();
            for key in &mut self.seat.keys {
                if key.delivered {
                    viewer_call::key(out, old.conn, time, key.code, false);
                    key.delivered = false;
                }
            }
            call_for_connection(out, Call::KeyboardLeave, old.conn, &[]);
        }
    }

    pub(super) fn unfocus_window(&mut self, id: Id, out: &mut Vec<u8>) {
        if self.seat.keyboard == Some(id) {
            self.leave_keyboard(out);
        }
    }

    pub(super) fn leave_destroyed(&mut self, id: Id, out: &mut Vec<u8>) {
        if self.seat.hover == Some(id) {
            self.pointer_buttons(0, self.time(), out);
            call_for_connection(out, Call::PointerLeave, id.conn, &[]);
        }
        self.unfocus_window(id, out);
    }

    pub(super) fn focus_top(&mut self, out: &mut Vec<u8>) {
        let target = self.windows.last().map(|w| w.id);
        if target == self.seat.keyboard {
            return;
        }
        self.leave_keyboard(out);
        self.seat.keyboard = target;
        if let Some(id) = target {
            call_for_connection(out, Call::KeyboardEnter, id.conn, &[id.surface]);
        }
    }

    // Handle Alt+Tab only when a second window can actually be reached.
    // Reserve neither AltGr nor combinations with Control or other keys.
    fn cycle_windows(&mut self, out: &mut Vec<u8>) -> bool {
        if self.windows.len() < 2 || self.seat.buttons != 0 || self.seat.dismissing {
            return false;
        }
        let (mut alt, mut reverse) = (false, false);
        for key in &self.seat.keys {
            match key.code {
                EvdevKeyCode::LEFT_ALT => alt = true,
                EvdevKeyCode::LEFT_SHIFT | EvdevKeyCode::RIGHT_SHIFT => reverse = true,
                _ => return false,
            }
        }
        if !alt {
            return false;
        }
        self.dismiss_popups(None, out);
        if reverse {
            self.windows.rotate_left(1);
        } else {
            self.windows.rotate_right(1);
        }
        self.arrange();
        self.focus_top(out);
        self.track_pointer(out);
        true
    }

    pub(in crate::host::gui) fn key(
        &mut self,
        code: EvdevKeyCode,
        down: bool,
        commands: &mut Vec<u8>,
    ) {
        if code == EvdevKeyCode::TAB && down && self.cycle_windows(commands) {
            return;
        }
        let time = self.time();
        let held = &mut self.seat.keys;
        let position = held.iter().position(|k| k.code == code);
        if !down {
            let Some(i) = position else { return };
            if !held.swap_remove(i).delivered {
                return;
            }
        } else if let Some(i) = position {
            if !held[i].delivered {
                return;
            }
        } else if held.len() < 32 && self.seat.keyboard.is_some() {
            held.push(HeldKey {
                code,
                delivered: true,
            });
        } else {
            return;
        }
        let Some(id) = self.seat.keyboard else {
            return;
        };
        if down && !code.is_modifier() {
            self.seat.restore_modifiers(id.conn, time, commands);
        }
        viewer_call::key(commands, id.conn, time, code, down);
    }

    pub(in crate::host::gui) fn commit_text(&self, ch: char, commands: &mut Vec<u8>) {
        if let Some(id) = self.seat.keyboard {
            commit(commands, id.conn, ch);
        }
    }

    pub(in crate::host::gui) fn synchronize_input(
        &mut self,
        caps: bool,
        num: bool,
        commands: &mut Vec<u8>,
    ) {
        while let Some(key) = self.seat.keys.last() {
            self.key(key.code, false, commands);
        }
        if (self.seat.buttons != 0 || self.seat.dismissing)
            && let Some(pointer) = self.seat.pointer
        {
            self.pointer(pointer.x as u16, pointer.y as u16, 0, commands);
        }
        let locks = u32::from(caps) | (u32::from(num) << 1);
        if self.started {
            call(commands, Call::KeyboardLocks, &[locks]);
        } else {
            // The client may synchronize before the guest asks for Init.
            self.initial_locks = Some(locks);
        }
    }

    pub(super) fn track_pointer(&mut self, out: &mut Vec<u8>) {
        // The compositor owns motion while it is moving a window.
        if self.seat.grab.is_none()
            && let Some(pointer) = self.seat.pointer
        {
            self.update_pointer(pointer, pointer, out);
        }
    }

    fn update_pointer(&mut self, previous: Pointer, pointer: Pointer, out: &mut Vec<u8>) {
        // During a button drag only the pressed surface receives updates.
        let target = if self.seat.buttons != 0 {
            let Some(layer) = self.layers.iter().find(|l| Some(l.id) == self.seat.hover) else {
                // A destroyed target must not pass a held button to another client.
                return;
            };
            Some((layer, pointer.local(layer)))
        } else {
            self.layers.iter().rev().find_map(|layer| {
                if !layer.pixels.contains(pointer.x, pointer.y) {
                    return None;
                }
                let (x, y) = pointer.local(layer);
                let hit = self.surfaces[&layer.id]
                    .input
                    .as_ref()
                    .is_none_or(|areas| areas.iter().any(|r| r.contains(x / 256, y / 256)));
                hit.then_some((layer, (x, y)))
            })
        };
        let next = target.map(|(layer, _)| layer.id);
        let changed = next != self.seat.hover;
        if changed && let Some(old) = self.seat.hover {
            call_for_connection(out, Call::PointerLeave, old.conn, &[]);
        }
        self.seat.hover = next;
        let Some((layer, (x, y))) = target else {
            return;
        };
        if changed {
            call_for_connection(
                out,
                Call::PointerEnter,
                layer.id.conn,
                &[layer.id.surface, x as u32, y as u32],
            );
        }
        // Enter already establishes the new location. On the same surface,
        // refresh changed coordinates before the next button, with zero
        // relative motion if only the surface moved.
        let relocated = !changed && self.seat.local != (x, y);
        self.seat.local = (x, y);
        if previous != pointer || relocated {
            let (last_x, last_y) = previous.local(layer);
            let dx = (x - last_x) as u32;
            let dy = (y - last_y) as u32;
            let elapsed = self.epoch.elapsed();
            let micros = (elapsed.as_micros() as f64).to_bits();
            call_for_connection(
                out,
                Call::PointerMotion,
                layer.id.conn,
                &[
                    elapsed.as_millis() as u32,
                    x as u32,
                    y as u32,
                    dx,
                    dy,
                    dx,
                    dy,
                    micros as u32,
                    (micros >> 32) as u32,
                ],
            );
        }
    }

    fn dismiss_popups(&self, keep_conn: Option<DisplayConnectionId>, out: &mut Vec<u8>) -> bool {
        // Even with xdg_popup.grab, the owner receives pointer events on
        // all its own surfaces and decides when to dismiss its popups.
        let mut grabbed = false;
        for layer in self.layers.iter().rev() {
            if keep_conn == Some(layer.id.conn) {
                continue;
            }
            let placement = &self.surfaces[&layer.id].placement;
            if placement.role == Role::Popup {
                call_for_connection(out, Call::PopupDismiss, layer.id.conn, &[layer.id.surface]);
                grabbed |= placement.state & POPUP_GRABBED != 0;
            }
        }
        grabbed
    }

    fn press(&mut self, out: &mut Vec<u8>) {
        let target = self.seat.hover;
        if self.dismiss_popups(target.map(|id| id.conn), out) {
            self.seat.dismissing = true;
            return;
        }
        let Some(layer) = self.layers.iter().find(|l| Some(l.id) == target) else {
            return;
        };
        let root = layer.root;
        if let Some(i) = self.windows.iter().position(|w| w.id == root)
            && i + 1 < self.windows.len()
        {
            let window = self.windows.remove(i);
            self.windows.push(window);
            self.arrange();
            self.focus_top(out);
        }
        if self.seat.keyboard == Some(root) {
            self.seat.restore_modifiers(root.conn, self.time(), out);
        }
    }

    pub(in crate::host::gui) fn pointer(
        &mut self,
        x: u16,
        y: u16,
        buttons: u8,
        commands: &mut Vec<u8>,
    ) {
        let pointer = Pointer {
            x: i32::from(x.min(self.screen.width - 1)),
            y: i32::from(y.min(self.screen.height - 1)),
        };
        let buttons = buttons & 31;
        let previous = self.seat.pointer.replace(pointer).unwrap_or(pointer);
        if let Some(grab) = self.seat.grab {
            // Measure from the press, so several subpixel steps add up.
            let (dx, dy) = pointer.drag_from(grab.pointer, self.mode);
            if (dx, dy) != previous.drag_from(grab.pointer, self.mode) {
                self.move_window(grab, dx, dy, commands);
            }
        } else {
            self.update_pointer(previous, pointer, commands);
        }
        if !self.seat.dismissing && self.seat.buttons == 0 && buttons != 0 {
            self.press(commands);
        }
        // Viewers provide the whole button mask. Don't deliver an orphan release
        // or a second button of a consumed press to another client.
        if self.seat.dismissing {
            self.seat.dismissing = buttons != 0;
            return;
        }
        self.pointer_buttons(buttons, self.time(), commands);
        let released = self.seat.buttons != 0 && buttons == 0;
        self.seat.buttons = buttons;
        if released {
            self.seat.grab = None;
            self.track_pointer(commands);
        }
    }

    fn pointer_buttons(&self, buttons: u8, time: u32, commands: &mut Vec<u8>) {
        if let Some(id) = self.seat.hover {
            for (mask, code) in [(1, 272), (2, 274), (4, 273), (8, 275), (16, 276)] {
                if (self.seat.buttons ^ buttons) & mask != 0 {
                    call_for_connection(
                        commands,
                        Call::PointerButton,
                        id.conn,
                        &[time, code, u32::from(buttons & mask != 0)],
                    );
                }
            }
        }
    }

    pub(in crate::host::gui) fn wheel(
        &mut self,
        horizontal: i32,
        vertical: i32,
        commands: &mut Vec<u8>,
    ) {
        self.wheel_120(
            horizontal.saturating_mul(120),
            vertical.saturating_mul(120),
            commands,
        );
    }

    // Wayland wheel units are 120 per detent. Retain the smaller deltas
    // emitted by high-resolution wheels without rounding to a whole click.
    pub(in crate::host::gui) fn wheel_120(
        &self,
        horizontal: i32,
        vertical: i32,
        commands: &mut Vec<u8>,
    ) {
        if self.seat.dismissing {
            return;
        }
        let Some(id) = self.seat.hover else { return };
        for (axis, delta) in [(0, vertical), (1, horizontal)] {
            if delta != 0 {
                let distance = delta.saturating_mul(10 * 256) / 120;
                call_for_connection(
                    commands,
                    Call::PointerAxis,
                    id.conn,
                    &[self.time(), axis, distance as u32, delta as u32],
                );
            }
        }
    }

    pub(super) fn interaction(&mut self, id: Id, kind: u32, edges: u32) {
        // A client can initiate a move/resize only while its own window
        // has the current button press. Other requests need no viewer grab.
        if kind > 1 || self.seat.buttons == 0 || self.seat.grab.is_some() {
            return;
        }
        if !self
            .layers
            .iter()
            .any(|l| Some(l.id) == self.seat.hover && l.root == id)
        {
            return;
        }
        let Some(win) = self.windows.iter().find(|w| w.id == id) else {
            return;
        };
        let Some(pointer) = self.seat.pointer else {
            return;
        };
        let g = self.surfaces[&id].geometry();
        self.seat.grab = Some(Grab {
            id,
            edges: if kind == 1 { edges & 15 } else { 0 },
            pointer,
            origin: (win.x, win.y),
            size: (g.width, g.height),
        });
    }

    fn move_window(&mut self, g: Grab, dx: i32, dy: i32, out: &mut Vec<u8>) {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == g.id) else {
            return;
        };
        if g.edges == 0 {
            win.x = g.origin.0 + dx;
            win.y = g.origin.1 + dy;
        } else {
            let (mut w, mut h) = g.size;
            if g.edges & 4 != 0 {
                w -= dx;
            } else if g.edges & 8 != 0 {
                w += dx;
            }
            if g.edges & 1 != 0 {
                h -= dy;
            } else if g.edges & 2 != 0 {
                h += dy;
            }
            w = w.min(i32::from(self.mode.logical_width)).max(1);
            h = h.min(i32::from(self.mode.logical_height)).max(1);
            if g.edges & 4 != 0 {
                win.x = g.origin.0 + g.size.0 - w;
            }
            if g.edges & 1 != 0 {
                win.y = g.origin.1 + g.size.1 - h;
            }
            call_for_connection(
                out,
                Call::RequestResize,
                g.id.conn,
                &[g.id.surface, w as u32, h as u32, 0],
            );
        }
        win.place(self.mode, &self.surfaces[&g.id], out);
        self.arrange();
    }
}
