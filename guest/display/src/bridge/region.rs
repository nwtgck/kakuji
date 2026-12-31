//! wl_region operations are ordered. STREAM input regions are a union of
//! rectangles, so an exclusion must split every earlier rectangle it covers.

use super::events::{self, Event};
use super::words;
use crate::DisplayConnectionId;
use crate::shell::InputRegion;

const MAX_BOXES: usize = 1024;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct Area {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl Area {
    fn valid(self) -> bool {
        self.left < self.right && self.top < self.bottom
    }

    fn subtract(self, other: Self, out: &mut Vec<Self>) {
        let cut = Self {
            left: self.left.max(other.left),
            top: self.top.max(other.top),
            right: self.right.min(other.right),
            bottom: self.bottom.min(other.bottom),
        };
        if !cut.valid() {
            out.push(self);
            return;
        }
        for piece in [
            Self {
                bottom: cut.top,
                ..self
            },
            Self {
                top: cut.bottom,
                ..self
            },
            Self {
                left: self.left,
                right: cut.left,
                ..cut
            },
            Self {
                left: cut.right,
                right: self.right,
                ..cut
            },
        ] {
            if piece.valid() {
                out.push(piece);
            }
        }
    }
}

fn boxes(region: &InputRegion) -> Option<Vec<Area>> {
    let mut current: Vec<Area> = Vec::new();
    let mut next = Vec::new();
    for &(add, x, y, width, height) in region {
        let area = Area {
            left: x,
            top: y,
            right: x.saturating_add(width),
            bottom: y.saturating_add(height),
        };
        if !area.valid() {
            continue;
        }
        if add {
            current.push(area);
        } else {
            for old in current.drain(..) {
                old.subtract(area, &mut next);
                if next.len() > MAX_BOXES {
                    return None;
                }
            }
            std::mem::swap(&mut current, &mut next);
        }
        if current.len() > MAX_BOXES {
            return None;
        }
    }
    Some(current)
}

pub(super) fn encode(
    out: &mut Vec<u8>,
    conn: DisplayConnectionId,
    number: u32,
    input: Option<&InputRegion>,
) {
    // For an exceptionally fragmented region let the server do the hit test.
    // It retains the original operations even if the viewer cannot store them.
    let boxes = input.and_then(boxes);
    let infinite = boxes.is_none();
    let areas = boxes.as_deref().unwrap_or_default();
    events::begin(out, Event::InputRegion, 16 + 16 * areas.len());
    words(
        out,
        &[
            conn.as_raw(),
            number,
            u32::from(infinite),
            areas.len() as u32,
        ],
    );
    for a in areas {
        words(
            out,
            &[
                a.left as u32,
                a.top as u32,
                (a.right - a.left) as u32,
                (a.bottom - a.top) as u32,
            ],
        );
    }
}

/// The same region arithmetic is used to constrain a pointer to a surface.
/// Store only the intersections, in logical pixels. Input coordinates are
/// signed Wayland fixed point, with right and bottom edges excluded.
#[derive(Default)]
pub(crate) struct ConstraintArea(Vec<Area>);

impl ConstraintArea {
    pub(crate) fn update(
        &mut self,
        w: &crate::Window,
        extra: Option<&InputRegion>,
    ) -> crate::Result<()> {
        self.0.clear();
        let (right, bottom) = w.surface_size();
        if right <= 0 || bottom <= 0 {
            return Ok(());
        }
        let full = [Area {
            left: 0,
            top: 0,
            right,
            bottom,
        }];
        let convert = |region: &InputRegion| {
            boxes(region).ok_or_else(|| crate::missing("complex constraint region"))
        };
        let input = w.input.as_ref().map(convert).transpose()?;
        let other = extra.map(convert).transpose()?;
        for a in input.as_deref().unwrap_or(&full) {
            for b in other.as_deref().unwrap_or(&full) {
                let area = Area {
                    left: a.left.max(b.left).max(0),
                    top: a.top.max(b.top).max(0),
                    right: a.right.min(b.right).min(right),
                    bottom: a.bottom.min(b.bottom).min(bottom),
                };
                if area.valid() {
                    crate::check(self.0.len() < MAX_BOXES, "complex constraint intersection")?;
                    self.0.push(area);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn nearest(&self, (x, y): (i32, i32)) -> Option<(i32, i32)> {
        let clamp = |v: i32, low: i32, high: i32| {
            v.clamp(
                low.saturating_mul(256),
                high.saturating_mul(256).saturating_sub(1),
            )
        };
        self.0
            .iter()
            .map(|a| (clamp(x, a.left, a.right), clamp(y, a.top, a.bottom)))
            .min_by_key(|&(px, py)| {
                (i128::from(px) - i128::from(x)).pow(2) + (i128::from(py) - i128::from(y)).pow(2)
            })
    }
}
