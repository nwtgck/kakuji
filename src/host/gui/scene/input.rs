//! Keyboard focus belongs to a top-level. Pointer focus can target an
//! individual child and remains captured during a button drag.
use super::{DisplayMode, Id, Layer, Role, Scene};
use crate::host::gui::viewer_call::{Call, call};

#[derive(Default)]
pub(super) struct Seat {
    keyboard: Option<Id>,
    keys: Vec<HeldKey>,
    pointer: Option<Pointer>,
    hover: Option<Id>,
    buttons: u8,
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
    code: u32,
    delivered: bool,
}

const TAB: u32 = 15;
const LEFT_SHIFT: u32 = 42;
const RIGHT_SHIFT: u32 = 54;
const LEFT_ALT: u32 = 56;

fn modifier(code: u32) -> bool {
    // evdev Shift, Control, Alt and Meta (left and right).
    matches!(
        code,
        LEFT_SHIFT | RIGHT_SHIFT | 29 | 97 | LEFT_ALT | 100 | 125 | 126
    )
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
            self.keys.clear();
        }
        if self.hover == Some(id) {
            self.hover = None;
        }
        if self.grab.is_some_and(|g| g.id == id) {
            self.grab = None;
        }
    }
}

impl Scene {
    fn leave_keyboard(&mut self, out: &mut Vec<u8>) {
        if let Some(old) = self.seat.keyboard.take() {
            let time = self.time();
            for key in &mut self.seat.keys {
                if key.delivered {
                    call(out, Call::Key, &[old.conn, time, key.code, 0]);
                    key.delivered = false;
                }
            }
            call(out, Call::KeyboardLeave, &[old.conn]);
        }
    }

    pub(super) fn leave_destroyed(&mut self, id: Id, out: &mut Vec<u8>) {
        if self.seat.hover == Some(id) {
            self.pointer_buttons(0, self.time(), out);
            call(out, Call::PointerLeave, &[id.conn]);
        }
        if self.seat.keyboard == Some(id) {
            self.leave_keyboard(out);
        }
    }

    pub(super) fn focus_top(&mut self, out: &mut Vec<u8>) {
        let target = self.windows.last().map(|w| w.id);
        if target == self.seat.keyboard {
            return;
        }
        self.leave_keyboard(out);
        self.seat.keyboard = target;
        if let Some(id) = target {
            call(out, Call::KeyboardEnter, &[id.conn, id.surface]);
        }
    }

    // Handle Alt+Tab only when a second window can actually be reached.
    // Reserve neither AltGr nor combinations with Control or other keys.
    fn cycle_windows(&mut self, out: &mut Vec<u8>) -> bool {
        if self.windows.len() < 2 || self.seat.buttons != 0 {
            return false;
        }
        let (mut alt, mut reverse) = (false, false);
        for key in &self.seat.keys {
            match key.code {
                LEFT_ALT => alt = true,
                LEFT_SHIFT | RIGHT_SHIFT => reverse = true,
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

    pub(in crate::host::gui) fn key(&mut self, code: u32, down: bool, commands: &mut Vec<u8>) {
        if code == TAB && down && self.cycle_windows(commands) {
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
        // A release on its own belongs to the previous window. Only if the
        // viewer actually types with a still-held modifier should the newly
        // focused client receive it (e.g. Shift+click, then uppercase A).
        if down && !modifier(code) {
            for key in held {
                if !key.delivered && modifier(key.code) {
                    call(commands, Call::Key, &[id.conn, time, key.code, 1]);
                    key.delivered = true;
                }
            }
        }
        call(commands, Call::Key, &[id.conn, time, code, u32::from(down)]);
    }

    pub(super) fn track_pointer(&mut self, out: &mut Vec<u8>) {
        let Some(pointer) = self.seat.pointer else {
            return;
        };
        // A destroyed target must not pass a held button on to another client.
        if self.seat.buttons != 0 {
            return;
        }
        let target = self.layers.iter().rev().find_map(|layer| {
            if !layer.pixels.contains(pointer.x, pointer.y) {
                return None;
            }
            let (x, y) = pointer.local(layer);
            let hit = self.surfaces[&layer.id]
                .input
                .as_ref()
                .is_none_or(|areas| areas.iter().any(|r| r.contains(x / 256, y / 256)));
            hit.then_some((layer.id, x, y))
        });
        if target.map(|(id, _, _)| id) == self.seat.hover {
            return;
        }
        if let Some(old) = self.seat.hover.take() {
            call(out, Call::PointerLeave, &[old.conn]);
        }
        if let Some((id, x, y)) = target {
            self.seat.hover = Some(id);
            call(
                out,
                Call::PointerEnter,
                &[id.conn, id.surface, x as u32, y as u32],
            );
        }
    }

    fn dismiss_popups(&self, target: Option<Id>, out: &mut Vec<u8>) {
        // Dismiss from leaf to parent. Keep the target popup and its parents.
        let mut keep = target;
        for layer in self.layers.iter().rev() {
            let p = &self.surfaces[&layer.id].placement;
            if keep == Some(layer.id) {
                keep = Some(layer.id.sibling(p.parent));
            } else if p.role == Role::Popup {
                call(out, Call::PopupDismiss, &[layer.id.conn, layer.id.surface]);
            }
        }
    }

    fn press(&mut self, out: &mut Vec<u8>) {
        let target = self.seat.hover;
        self.dismiss_popups(target, out);
        let Some(layer) = self.layers.iter().find(|l| Some(l.id) == target) else {
            return;
        };
        if let Some(i) = self.windows.iter().position(|w| w.id == layer.root)
            && i + 1 < self.windows.len()
        {
            let window = self.windows.remove(i);
            self.windows.push(window);
            self.arrange();
            self.focus_top(out);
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
        let buttons = buttons & 7;
        let previous = self.seat.pointer.replace(pointer).unwrap_or(pointer);
        let time = self.time();
        self.track_pointer(commands);
        if previous != pointer {
            if let Some(grab) = self.seat.grab {
                // Measure from the press, so several subpixel steps add up.
                let (dx, dy) = pointer.drag_from(grab.pointer, self.mode);
                if (dx, dy) != previous.drag_from(grab.pointer, self.mode) {
                    self.move_window(grab, dx, dy, commands);
                }
            } else if let Some(layer) = self.layers.iter().find(|l| Some(l.id) == self.seat.hover) {
                let (local_x, local_y) = pointer.local(layer);
                let (last_x, last_y) = previous.local(layer);
                let dx = (local_x - last_x) as u32;
                let dy = (local_y - last_y) as u32;
                let micros = (self.epoch.elapsed().as_micros() as f64).to_bits();
                call(
                    commands,
                    Call::PointerMotion,
                    &[
                        layer.id.conn,
                        time,
                        local_x as u32,
                        local_y as u32,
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
        if self.seat.buttons == 0 && buttons != 0 {
            self.press(commands);
        }
        self.pointer_buttons(buttons, time, commands);
        self.seat.buttons = buttons;
        if buttons == 0 {
            self.seat.grab = None;
            self.track_pointer(commands);
        }
    }

    fn pointer_buttons(&self, buttons: u8, time: u32, commands: &mut Vec<u8>) {
        if let Some(id) = self.seat.hover {
            for (mask, code) in [(1, 272), (2, 274), (4, 273)] {
                if (self.seat.buttons ^ buttons) & mask != 0 {
                    call(
                        commands,
                        Call::PointerButton,
                        &[id.conn, time, code, u32::from(buttons & mask != 0)],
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
        let Some(id) = self.seat.hover else { return };
        for (axis, delta) in [(0, vertical), (1, horizontal)] {
            if delta != 0 {
                let ticks = delta.saturating_mul(120);
                let distance = delta.saturating_mul(10 * 256);
                call(
                    commands,
                    Call::PointerAxis,
                    &[id.conn, self.time(), axis, distance as u32, ticks as u32],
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
            call(
                out,
                Call::RequestResize,
                &[g.id.conn, g.id.surface, w as u32, h as u32, 0],
            );
        }
        win.place(self.mode, &self.surfaces[&g.id], out);
        self.arrange();
    }
}
