//! RFB requests can cover less than the screen. Remember changes outside
//! the requested region without buffering old copies of the framebuffer.
use super::super::scene::Rect;
use super::DisplayMode;

const MAX_REGIONS: usize = 64;

pub(super) struct Updates {
    screen: Rect,
    request: Option<(bool, Rect)>,
    dirty: Vec<Rect>,
}

impl Updates {
    pub(super) fn new(mode: DisplayMode) -> Self {
        Self {
            screen: Rect {
                x: 0,
                y: 0,
                width: mode.width,
                height: mode.height,
            },
            request: None,
            dirty: Vec::new(),
        }
    }

    pub(super) fn requested(&self) -> bool {
        self.request.is_some()
    }

    pub(super) fn request(&mut self, incremental: bool, area: Rect) {
        // One reply may cover several outstanding requests. A full refresh
        // must still be honored if another incremental request arrives.
        self.request = Some(match self.request {
            Some((previous, region)) => (previous && incremental, bounds(region, area)),
            None => (incremental, area),
        });
    }

    pub(super) fn take(&mut self, damage: Option<Rect>) -> Option<Rect> {
        let (incremental, area) = self.request?;
        if let Some(rect) = damage {
            if rect == self.screen {
                self.dirty.clear();
            }
            self.dirty.push(rect);
        }
        // Tiny partial requests can fragment the list. At the limit send
        // fresh pixels for the affected area, keeping the rest marked dirty.
        if self.dirty.len() > MAX_REGIONS {
            self.dirty.clear();
            self.dirty.push(self.screen);
        }
        let reply = if incremental && area.width != 0 && area.height != 0 {
            self.dirty
                .iter()
                .filter_map(|&rect| intersection(rect, area))
                .reduce(bounds)?
        } else {
            area
        };
        self.request = None;
        if area == self.screen {
            self.dirty.clear();
        } else {
            self.clear_sent(area);
        }
        Some(reply)
    }

    fn clear_sent(&mut self, area: Rect) {
        for i in (0..self.dirty.len()).rev() {
            let r = self.dirty[i];
            let Some(cut) = intersection(r, area) else {
                continue;
            };
            self.dirty.swap_remove(i);
            for remaining in [
                Rect {
                    height: cut.y - r.y,
                    ..r
                },
                Rect {
                    y: bottom(cut),
                    height: bottom(r) - bottom(cut),
                    ..r
                },
                Rect {
                    x: r.x,
                    width: cut.x - r.x,
                    ..cut
                },
                Rect {
                    x: right(cut),
                    width: right(r) - right(cut),
                    ..cut
                },
            ] {
                if remaining.width != 0 && remaining.height != 0 {
                    self.dirty.push(remaining);
                }
            }
        }
    }
}

// Requests and damage have both been clipped to the same display.
fn right(r: Rect) -> u16 {
    r.x + r.width
}
fn bottom(r: Rect) -> u16 {
    r.y + r.height
}

fn intersection(a: Rect, b: Rect) -> Option<Rect> {
    let x = a.x.max(b.x);
    let y = a.y.max(b.y);
    let width = right(a).min(right(b)).saturating_sub(x);
    let height = bottom(a).min(bottom(b)).saturating_sub(y);
    (width > 0 && height > 0).then_some(Rect {
        x,
        y,
        width,
        height,
    })
}

fn bounds(a: Rect, b: Rect) -> Rect {
    let x = a.x.min(b.x);
    let y = a.y.min(b.y);
    Rect {
        x,
        y,
        width: right(a).max(right(b)) - x,
        height: bottom(a).max(bottom(b)) - y,
    }
}
