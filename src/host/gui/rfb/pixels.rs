use std::io;

use super::{CURSOR, DisplayMode, Rect, invalid};

const RECT_HEADER: usize = 12;
const MAX_RECTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PixelFormat {
    bytes: usize,
    big_endian: bool,
    max: [u32; 3],
    shift: [u32; 3],
}

impl PixelFormat {
    // 24 useful bits in a little-endian 32-bit word, B G R x on the wire.
    pub(super) const DEFAULT: Self = Self {
        bytes: 4,
        big_endian: false,
        max: [255; 3],
        shift: [16, 8, 0],
    };

    pub(super) const DEFAULT_BYTES: [u8; 16] =
        [32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0];

    pub(super) fn parse(data: &[u8]) -> io::Result<Self> {
        let [
            bpp,
            depth,
            endian,
            true_color,
            r1,
            r2,
            g1,
            g2,
            b1,
            b2,
            r,
            g,
            b,
            _,
            _,
            _,
        ] = *data
        else {
            return Err(invalid("Incomplete RFB pixel format"));
        };
        if !matches!(bpp, 8 | 16 | 32) || depth == 0 || depth > bpp || true_color == 0 {
            return Err(invalid("Unsupported RFB pixel format"));
        }
        // The max fields are always big endian, regardless of pixel order.
        let max = [[r1, r2], [g1, g2], [b1, b2]].map(|v| u32::from(u16::from_be_bytes(v)));
        let shift = [r, g, b].map(u32::from);
        let mut used = 0;
        for (mask, offset) in max.into_iter().zip(shift) {
            if mask == 0
                || !(mask + 1).is_power_of_two()
                || mask.count_ones() + offset > u32::from(bpp)
                || used & (mask << offset) != 0
            {
                return Err(invalid("Invalid RFB color mask"));
            }
            used |= mask << offset;
        }
        Ok(Self {
            bytes: usize::from(bpp / 8),
            big_endian: endian != 0,
            max,
            shift,
        })
    }

    // Keep untrusted component shifts out of the hot path by validating
    // them once at SetPixelFormat. Round to the nearest representable value.
    fn pixel(self, rgb: &[u8], out: &mut Vec<u8>) {
        let mut word = 0;
        for (index, value) in rgb[..3].iter().enumerate() {
            let channel = (u32::from(*value) * self.max[index] + 127) / 255;
            word |= channel << self.shift[index];
        }
        if self.big_endian {
            out.extend_from_slice(&word.to_be_bytes()[4 - self.bytes..]);
        } else {
            out.extend_from_slice(&word.to_le_bytes()[..self.bytes]);
        }
    }

    pub(super) fn update(
        self,
        mode: DisplayMode,
        framebuffer: &[u8],
        areas: &[Rect],
        cursor: bool,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        // One update can carry several disjoint rectangles. Check geometry
        // and account for the whole reply before appending any bytes.
        let stride = usize::from(mode.width);
        let screen_pixels = stride * usize::from(mode.height);
        if areas.len() > MAX_RECTS || (!areas.is_empty() && framebuffer.len() != screen_pixels * 4)
        {
            return Err(invalid("Invalid RFB framebuffer"));
        }
        let mut pixels = 0;
        for rect in areas {
            if rect.width == 0
                || rect.height == 0
                || rect.width > mode.width.saturating_sub(rect.x)
                || rect.height > mode.height.saturating_sub(rect.y)
            {
                return Err(invalid("Invalid RFB update region"));
            }
            pixels += usize::from(rect.width) * usize::from(rect.height);
        }
        if pixels > screen_pixels {
            return Err(invalid("Excessive RFB update area"));
        }
        let count = areas.len() + usize::from(cursor);
        let mut needed = 4 + count * RECT_HEADER + pixels * self.bytes;
        let cursor_bytes = ARROW.len() * (8 * self.bytes + 1);
        if cursor {
            needed += cursor_bytes;
        }
        if out.capacity() - out.len() < needed {
            // A cursor added to a full frame must not double a multi-MiB
            // buffer. Keep ordinary growth for small partial updates.
            let maximum =
                4 + (MAX_RECTS + 1) * RECT_HEADER + screen_pixels * self.bytes + cursor_bytes;
            if out.capacity() > maximum / 2 {
                out.try_reserve_exact(maximum)
            } else {
                out.try_reserve(needed)
            }
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        }
        out.extend_from_slice(&[0, 0]); // FramebufferUpdate
        out.extend_from_slice(&(count as u16).to_be_bytes());
        for rect in areas {
            rect_header(*rect, 0, out); // Raw, one scanline at a time
            let left = usize::from(rect.x);
            for row in rect.y..rect.y + rect.height {
                let start = (usize::from(row) * stride + left) * 4;
                let line = &framebuffer[start..start + usize::from(rect.width) * 4];
                if self == Self::DEFAULT {
                    // Reserve the row as a slice so channel swaps can be vectorized.
                    let offset = out.len();
                    out.resize(offset + line.len(), 0);
                    let (source, _) = line.as_chunks::<4>();
                    let (target, _) = out[offset..].as_chunks_mut::<4>();
                    for (to, [r, g, b, _]) in target.iter_mut().zip(source) {
                        *to = [*b, *g, *r, 0];
                    }
                } else {
                    for rgba in line.chunks_exact(4) {
                        self.pixel(rgba, out);
                    }
                }
            }
        }
        if cursor {
            self.cursor(out);
        }
        Ok(())
    }

    // An optional local pointer keeps motion independent of the frame rate.
    // The generic shape describes no state of the host's desktop.
    fn cursor(self, out: &mut Vec<u8>) {
        rect_header(
            Rect {
                x: 0,
                y: 0,
                width: 8,
                height: ARROW.len() as u16,
            },
            CURSOR,
            out,
        );
        for row in ARROW {
            for dot in row {
                let value = if *dot == b'.' { 255 } else { 0 };
                self.pixel(&[value; 3], out);
            }
        }
        // One byte per 8 pixels. RFB puts the leftmost bit first.
        for row in ARROW {
            out.push(
                row.iter()
                    .fold(0, |mask, dot| (mask << 1) | u8::from(*dot != b' ')),
            );
        }
    }
}

const ARROW: [&[u8; 8]; 12] = [
    b"#       ",
    b"##      ",
    b"#.#     ",
    b"#..#    ",
    b"#...#   ",
    b"#....#  ",
    b"#.....# ",
    b"#......#",
    b"#...####",
    b"#.#.#   ",
    b"## #.#  ",
    b"#   ##  ",
];

fn rect_header(rect: Rect, encoding: i32, out: &mut Vec<u8>) {
    for value in [rect.x, rect.y, rect.width, rect.height] {
        out.extend_from_slice(&value.to_be_bytes());
    }
    out.extend_from_slice(&encoding.to_be_bytes());
}
