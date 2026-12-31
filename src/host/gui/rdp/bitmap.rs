//! Slow-path bitmap updates ([MS-RDPBCGR] 2.2.9.1.1.3.1.2).
//! A slow connection holds one bounded batch plus a position in the scene's
//! existing framebuffer. Newer guest damage accumulates in the scene.

mod rle;

use super::protocol::{MAX_PAYLOAD, Protocol, RefreshAreas};
use crate::host::gui::display::DisplayMode;
use crate::host::gui::scene::{Rect, Scene};
use std::io;

const UPDATE: u8 = 2;
const BITMAP: u16 = 1;
// One TS_BITMAP_DATA in each TS_UPDATE_BITMAP_DATA. At most 250 KiB of
// bitmap PDUs (plus transport headers) are generated per writable turn.
const BATCH: usize = 16;
const HEADER: usize = 4 + 18;
const PIXEL_CAPACITY: usize = (MAX_PAYLOAD - HEADER) & !3;

pub(super) struct Bitmap {
    screen: Rect,
    full_refresh: bool,
    suppressed: bool,
    remaining: Option<Strips>,
    payload: Vec<u8>,
    compressed: Vec<u8>,
}

impl Bitmap {
    pub(super) fn new(mode: DisplayMode) -> Self {
        Self {
            screen: Rect {
                x: 0,
                y: 0,
                width: mode.width,
                height: mode.height,
            },
            full_refresh: true,
            suppressed: false,
            remaining: None,
            payload: Vec::new(),
            compressed: Vec::new(),
        }
    }

    pub(super) fn refresh(&self, areas: RefreshAreas<'_>, scene: &mut Scene) -> io::Result<()> {
        // Merge with pending guest damage without restarting a partial
        // transmission. Clip each request before computing their union.
        for area in areas {
            let [x, y, right, bottom] = area?;
            if x < self.screen.width && y < self.screen.height {
                scene.request_repaint(Rect {
                    x,
                    y,
                    width: right.min(self.screen.width - 1) - x + 1,
                    height: bottom.min(self.screen.height - 1) - y + 1,
                });
            }
        }
        Ok(())
    }

    pub(super) fn suppress(&mut self, suppressed: bool) {
        if self.suppressed && !suppressed {
            self.full_refresh = true;
        }
        if suppressed {
            self.remaining = None;
        }
        self.suppressed = suppressed;
    }

    pub(super) fn pending(&self) -> bool {
        !self.suppressed && (self.full_refresh || self.remaining.is_some())
    }

    pub(super) fn update(
        &mut self,
        protocol: &Protocol,
        scene: &mut Scene,
        output: &mut Vec<u8>,
    ) -> io::Result<()> {
        if !output.is_empty() || self.suppressed {
            return Ok(());
        }
        let depth = protocol.depth();
        if !matches!(depth, 16 | 24) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let pixels = if self.remaining.is_some() {
            scene.last_framebuffer()
        } else {
            let area = scene.take_damage();
            let rect = if std::mem::take(&mut self.full_refresh) {
                self.screen
            } else if let Some(rect) = area {
                rect
            } else {
                return Ok(());
            };
            self.remaining = Some(Strips::new(rect));
            scene.framebuffer()
        };
        for _ in 0..BATCH {
            let Some(strips) = &mut self.remaining else {
                break;
            };
            let Some(rect) = strips.next(depth, self.screen.width) else {
                self.remaining = None;
                break;
            };
            encode(&mut self.payload, self.screen.width, pixels, rect, depth);
            let payload = if protocol.bitmap_compression() {
                rle::smaller(&self.payload, &mut self.compressed, rect.width, depth)
                    .unwrap_or(&self.payload)
            } else {
                &self.payload
            };
            protocol.send_data(UPDATE, payload, output)?;
            if strips.area.width == 0 {
                self.remaining = None;
                break;
            }
        }
        Ok(())
    }
}

// Each row must fit even at the maximum desktop width. Split oversized
// rectangles into columns, then take as many complete scanlines as fit.
struct Strips {
    area: Rect,
    y: u16,
}

impl Strips {
    fn new(area: Rect) -> Self {
        Self { area, y: area.y }
    }

    fn next(&mut self, depth: u16, screen_width: u16) -> Option<Rect> {
        let area = &mut self.area;
        if area.width == 0 || area.height == 0 {
            return None;
        }
        // Some clients read tightly packed scanlines. Include adjacent pixels
        // so that the required four-byte stride is also the packed stride.
        // The last column may overlap the previous one on odd-sized desktops.
        // TS_CD_HEADER also requires a multiple of four *pixels* at either depth.
        let unit = 4;
        let limit = (PIXEL_CAPACITY / usize::from(depth / 8)) as u16;
        let aligned = limit.min(screen_width) / unit * unit;
        let (consumed, x, width, rows) = if aligned == 0 {
            // Even the entire desktop is too narrow. No next row can be
            // misaligned if each bitmap contains only one scanline.
            (area.width, area.x, area.width, 1)
        } else {
            let consumed = area.width.min(aligned);
            let width = consumed.next_multiple_of(unit);
            let x = area.x.min(screen_width - width);
            (consumed, x, width, PIXEL_CAPACITY / stride(width, depth))
        };
        let bottom = area.y + area.height;
        let height = (bottom - self.y).min(rows as u16);
        let rect = Rect {
            x,
            y: self.y,
            width,
            height,
        };
        self.y += height;
        if self.y == bottom {
            self.y = area.y;
            area.x += consumed;
            area.width -= consumed;
        }
        Some(rect)
    }
}

fn stride(width: u16, depth: u16) -> usize {
    (usize::from(width) * usize::from(depth / 8)).next_multiple_of(4)
}

fn encode(out: &mut Vec<u8>, screen_width: u16, rgba: &[u8], rect: Rect, depth: u16) {
    let row_bytes = stride(rect.width, depth);
    let len = row_bytes * usize::from(rect.height);
    out.clear();
    out.reserve(HEADER + len);
    for word in [
        BITMAP,
        1,
        rect.x,
        rect.y,
        rect.x + rect.width - 1,
        rect.y + rect.height - 1,
        rect.width,
        rect.height,
        depth,
        0,
        len as u16,
    ] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    // Destinations are inclusive; rows start at the bottom of this strip.
    for y in (rect.y..rect.y + rect.height).rev() {
        let end = out.len() + row_bytes;
        let offset = (usize::from(y) * usize::from(screen_width) + usize::from(rect.x)) * 4;
        let row = &rgba[offset..offset + usize::from(rect.width) * 4];
        if depth == 24 {
            for p in row.chunks_exact(4) {
                out.extend_from_slice(&[p[2], p[1], p[0]]);
            }
        } else {
            for p in row.chunks_exact(4) {
                let rgb565 =
                    u16::from(p[0] >> 3) << 11 | u16::from(p[1] >> 2) << 5 | u16::from(p[2] >> 3);
                out.extend_from_slice(&rgb565.to_le_bytes());
            }
        }
        out.resize(end, 0);
    }
}

#[cfg(test)]
mod test;
