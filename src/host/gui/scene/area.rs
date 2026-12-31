//! A logical Wayland surface, its backing buffer and the desktop can all
//! have different resolutions. Keep the coordinate space on the whole area.
use super::{DisplayMode, Rect, Surface};
use std::marker::PhantomData;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LogicalPixels {}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BufferPixels {}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ScreenPixels {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Area<Space> {
    pub(super) x: i32,
    pub(super) y: i32,
    pub(super) width: i32,
    pub(super) height: i32,
    space: PhantomData<Space>,
}

impl<Space> Area<Space> {
    pub(super) fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width,
            height,
            space: PhantomData,
        }
    }

    fn contains(self, x: i32, y: i32) -> bool {
        // Region rectangles come from the guest and can span the full i32 range.
        x >= self.x
            && x < self.x.saturating_add(self.width)
            && y >= self.y
            && y < self.y.saturating_add(self.height)
    }

    // Painting samples floor(pixel * source / destination). Each source
    // edge therefore starts at ceil(edge * destination / source), even for
    // negative positions. Project both edges so adjacent areas share their
    // boundary, and the last logical edge reaches the last physical edge.
    fn project(
        self,
        source_width: i32,
        source_height: i32,
        target: Area<ScreenPixels>,
    ) -> Area<ScreenPixels> {
        fn span(start: i32, len: i32, source: i32, dest: i32) -> (i32, i32) {
            if source == dest {
                return (start, len);
            }
            let edge = |x: i32| {
                let numerator = i64::from(x) * i64::from(dest) + i64::from(source) - 1;
                numerator.div_euclid(i64::from(source)) as i32
            };
            let left = edge(start);
            (left, edge(start + len) - left)
        }
        let (x, width) = span(self.x, self.width, source_width, target.width);
        let (y, height) = span(self.y, self.height, source_height, target.height);
        Area::new(target.x + x, target.y + y, width, height)
    }
}

impl Default for Area<LogicalPixels> {
    fn default() -> Self {
        Self::new(0, 0, 0, 0)
    }
}

impl Area<LogicalPixels> {
    pub(super) fn accepts_input(self, x_24_8: i32, y_24_8: i32) -> bool {
        self.contains(x_24_8 / 256, y_24_8 / 256)
    }

    pub(super) fn on_screen(self, mode: DisplayMode) -> Area<ScreenPixels> {
        self.project(
            i32::from(mode.logical_width),
            i32::from(mode.logical_height),
            Area::new(0, 0, i32::from(mode.width), i32::from(mode.height)),
        )
    }
}

impl Area<BufferPixels> {
    pub(super) fn union(self, other: Self) -> Self {
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        Self::new(
            x,
            y,
            (self.x + self.width).max(other.x + other.width) - x,
            (self.y + self.height).max(other.y + other.height) - y,
        )
    }

    pub(super) fn in_layer(
        self,
        surface: &Surface,
        target: Area<ScreenPixels>,
    ) -> Area<ScreenPixels> {
        self.project(surface.width as i32, surface.height as i32, target)
    }
}

impl Area<ScreenPixels> {
    pub(super) fn contains_pixel(self, x: i32, y: i32) -> bool {
        self.contains(x, y)
    }

    // Signed Wayland 24.8 positions relative to the rounded layer edges.
    pub(super) fn local_position(
        &self,
        x: i32,
        y: i32,
        logical: &Area<LogicalPixels>,
    ) -> (i32, i32) {
        fn fixed(pixel: i32, pixels: i32, logical: i32) -> i32 {
            if logical == pixels {
                return pixel * 256;
            }
            (i64::from(pixel) * 256 * i64::from(logical)).div_euclid(i64::from(pixels)) as i32
        }
        (
            fixed(x - self.x, self.width, logical.width),
            fixed(y - self.y, self.height, logical.height),
        )
    }

    pub(super) fn clip(self, bounds: Rect) -> Option<Rect> {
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
