use std::io;

use super::{Area, Id, MAX_WINDOWS, Rect, Role, Scene, Surface, invalid};
use crate::host::gui::wland::{Call, call};

impl Area {
    pub(super) fn union(self, other: Self) -> Self {
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        Self {
            x,
            y,
            width: (self.x + self.width).max(other.x + other.width) - x,
            height: (self.y + self.height).max(other.y + other.height) - y,
        }
    }
    pub(super) fn contains(self, x: i32, y: i32) -> bool {
        // Region rectangles come from the guest and can span the full i32 range.
        x >= self.x
            && x < self.x.saturating_add(self.width)
            && y >= self.y
            && y < self.y.saturating_add(self.height)
    }
    fn clip(self, bounds: Rect) -> Option<Rect> {
        let x = self.x.max(i32::from(bounds.x));
        let y = self.y.max(i32::from(bounds.y));
        let right = (self.x + self.width).min(i32::from(bounds.x) + i32::from(bounds.width));
        let bottom = (self.y + self.height).min(i32::from(bounds.y) + i32::from(bounds.height));
        (x < right && y < bottom).then(|| Rect {
            x: x as u16,
            y: y as u16,
            width: (right - x) as u16,
            height: (bottom - y) as u16,
        })
    }
}
fn mark(damage: &mut Option<Rect>, area: Rect) {
    *damage = Some(match *damage {
        None => area,
        Some(old) => {
            let x = area.x.min(old.x);
            let y = area.y.min(old.y);
            Rect {
                x,
                y,
                width: (area.x + area.width).max(old.x + old.width) - x,
                height: (area.y + area.height).max(old.y + old.height) - y,
            }
        }
    });
}

pub(super) struct Window {
    pub(super) id: Id,
    pub(super) x: i32,
    pub(super) y: i32,
    reported: Option<(i32, i32)>,
    fitting: bool,
    restoring: bool,
}
impl Window {
    pub(super) fn place(&mut self, screen: Rect, surface: &Surface, out: &mut Vec<u8>) {
        // The content origin omits shadows and other decoration margins.
        let g = surface.geometry();
        let w = i32::from(screen.width);
        let h = i32::from(screen.height);
        self.x = self.x.clamp(0, (w - g.width).max(0));
        self.y = self.y.clamp(0, (h - g.height).max(0));
        let id = self.id;
        if self.reported != Some((self.x, self.y)) {
            call(
                out,
                Call::SetWindowPosition,
                &[id.conn, id.surface, self.x as u32, self.y as u32],
            );
            self.reported = Some((self.x, self.y));
        }
        let oversized = g.width > w || g.height > h;
        if oversized && !self.fitting {
            // A client with a larger minimum size may decline. Do not loop.
            call(
                out,
                Call::RequestResize,
                &[
                    id.conn,
                    id.surface,
                    g.width.min(w) as u32,
                    g.height.min(h) as u32,
                    0,
                ],
            );
        }
        self.fitting = oversized;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Layer {
    pub(super) id: Id,
    pub(super) root: Id,
    pub(super) bounds: Area,
}

impl Scene {
    pub(super) fn rebuild(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        let visible = |s: &Surface| !s.pixels.is_empty() && s.placement.role == Role::Window;
        self.windows
            .retain(|w| self.surfaces.get(&w.id).is_some_and(visible));
        let mut mapped = self
            .surfaces
            .iter()
            .filter(|(id, s)| visible(s) && !self.windows.iter().any(|w| w.id == **id))
            .map(|(&id, s)| (s.order, id))
            .collect::<Vec<_>>();
        if self.windows.len() + mapped.len() > MAX_WINDOWS {
            return Err(invalid());
        }
        mapped.sort_unstable();
        for (_, id) in mapped {
            let n = self.windows.len() as i32;
            self.windows.push(Window {
                id,
                x: 24 + n % 8 * 40,
                y: 48 + n % 6 * 36,
                reported: None,
                fitting: false,
                restoring: false,
            });
        }
        for i in 0..self.windows.len() {
            let window = &mut self.windows[i];
            let id = window.id;
            let surface = &self.surfaces[&id];
            window.place(self.screen, surface, out);
            // This desktop has no taskbar. Lower a minimized window once and
            // restore its guest state so even the last window stays reachable.
            let minimized = surface.placement.state & 4 != 0;
            let lower = minimized && !window.restoring;
            window.restoring = minimized;
            if lower {
                call(out, Call::SetMinimized, &[id.conn, id.surface, 0]);
                self.windows[..=i].rotate_right(1);
            }
        }
        self.arrange();
        self.focus_top(out);
        Ok(())
    }

    pub(super) fn arrange(&mut self) {
        let mut next = Vec::with_capacity(self.layers.len());
        for window in &self.windows {
            let g = self.surfaces[&window.id].geometry();
            self.stack(
                &mut next,
                window.id,
                window.id,
                window.x - g.x,
                window.y - g.y,
                0,
            );
        }
        if self.layers != next {
            // Movement, removal and z changes expose previously hidden pixels.
            // Include both sides even when no new buffer was received.
            let screen = self.screen;
            let prefix = self
                .layers
                .iter()
                .zip(&next)
                .take_while(|(a, b)| a == b)
                .count();
            let before = &self.layers[prefix..];
            let after = &next[prefix..];
            let suffix = before
                .iter()
                .rev()
                .zip(after.iter().rev())
                .take_while(|(a, b)| a == b)
                .count();
            for item in before[..before.len() - suffix]
                .iter()
                .chain(&after[..after.len() - suffix])
            {
                if let Some(rect) = item.bounds.clip(screen) {
                    mark(&mut self.dirty, rect);
                    mark(&mut self.damage, rect);
                }
            }
            self.layers = next;
        }
        self.layout_changed = false;
    }

    // The wire positions are relative to the top-level origin. Parent IDs
    // determine stacking only. Detached/cyclic subtrees do not get painted.
    fn stack(&self, layers: &mut Vec<Layer>, root: Id, id: Id, x: i32, y: i32, depth: usize) {
        let s = &self.surfaces[&id];
        let p = &s.placement;
        let (width, height) = s.size();
        let bounds = Area {
            x: x + p.x,
            y: y + p.y,
            width,
            height,
        };
        let mut children = Vec::new();
        if depth < 32 {
            for (&key, child) in &self.surfaces {
                let c = &child.placement;
                if key.conn != root.conn
                    || c.root != root.surface
                    || child.pixels.is_empty()
                    || !matches!(c.role, Role::Subsurface | Role::Popup)
                {
                    continue;
                }
                let parent = if c.parent == 0 {
                    root.surface
                } else {
                    c.parent
                };
                if parent == id.surface {
                    children.push((c.role == Role::Popup, c.z, child.order, key));
                }
            }
        }
        children.sort_unstable();
        let split = children.partition_point(|&(popup, z, ..)| !popup && z < 0);
        for &(_, _, _, child) in &children[..split] {
            self.stack(layers, root, child, x, y, depth + 1)
        }
        layers.push(Layer { id, root, bounds });
        for &(_, _, _, child) in &children[split..] {
            self.stack(layers, root, child, x, y, depth + 1)
        }
    }

    pub(super) fn pixels_changed(&mut self, id: Id, changed: Option<Area>) {
        let Some(layer) = self.layers.iter().find(|l| l.id == id) else {
            return;
        };
        let mut bounds = layer.bounds;
        let surface = &self.surfaces[&id];
        if let Some(d) = changed
            && (bounds.width as usize, bounds.height as usize) == (surface.width, surface.height)
        {
            bounds.x += d.x;
            bounds.y += d.y;
            bounds.width = d.width;
            bounds.height = d.height;
        }
        if let Some(rect) = bounds.clip(self.screen) {
            mark(&mut self.dirty, rect);
            mark(&mut self.damage, rect);
        }
    }

    pub(super) fn paint(&mut self, rect: Rect) {
        let stride = usize::from(self.screen.width) * 4;
        self.output
            .resize(stride * usize::from(self.screen.height), 0);
        for y in rect.y..rect.y + rect.height {
            let start = stride * usize::from(y) + 4 * usize::from(rect.x);
            for p in self.output[start..start + usize::from(rect.width) * 4].chunks_exact_mut(4) {
                p.copy_from_slice(&[0, 0, 0, 255]);
            }
        }
        for layer in &self.layers {
            let b = layer.bounds;
            let Some(clip) = b.clip(rect) else { continue };
            let surface = &self.surfaces[&layer.id];
            let x = (i32::from(clip.x) - b.x) as usize;
            let len = 4 * usize::from(clip.width);
            for y in clip.y..clip.y + clip.height {
                let row = (i32::from(y) - b.y) as usize * surface.height / b.height as usize;
                let start = stride * usize::from(y) + 4 * usize::from(clip.x);
                let dst = &mut self.output[start..start + len];
                let src = &surface.pixels[4 * row * surface.width..];
                if b.width as usize == surface.width {
                    for (out, pixel) in dst.chunks_exact_mut(4).zip(src[x * 4..].chunks_exact(4)) {
                        blend(out, pixel);
                    }
                } else {
                    for (i, out) in dst.chunks_exact_mut(4).enumerate() {
                        let offset = (x + i) * surface.width / b.width as usize * 4;
                        blend(out, &src[offset..offset + 4]);
                    }
                }
            }
        }
    }
}

fn blend(out: &mut [u8], pixel: &[u8]) {
    match pixel[3] {
        0 => {}
        255 => out.copy_from_slice(pixel),
        alpha => {
            // STREAM.md, BUFFER: RGBA retains Wayland's premultiplied
            // channels. Only the background needs an alpha factor.
            let uncovered = 255 - u32::from(alpha);
            for i in 0..3 {
                let background = ((uncovered * u32::from(out[i]) + 127) / 255) as u8;
                out[i] = pixel[i].saturating_add(background);
            }
        }
    }
}
