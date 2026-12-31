//! A released wl_buffer must not be read again. Store a view into our own
//! retained image so changing the viewport or rotation needs no new buffer
//! and no second full-size bitmap. Ordinary unrotated updates bypass this.
use super::{Frame, Layout, Result, check};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Mapping {
    layout: Layout,
    transform: i32,
    x: Axis,
    y: Axis,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Axis {
    // Half-open interval in 24.8 buffer pixels.
    start: usize,
    span: usize,
    pixels: usize,
}

impl Axis {
    fn new(start: i32, length: i32, scale: u32, limit: usize) -> Result<Self> {
        let start = i64::from(start) * i64::from(scale);
        let span = i64::from(length) * i64::from(scale);
        check(
            start >= 0 && span > 0 && start + span <= (limit * 256) as i64,
            "viewport outside buffer",
        )?;
        Ok(Self {
            start: start as usize,
            span: span as usize,
            pixels: (span as usize).div_ceil(256),
        })
    }

    fn full(pixels: usize) -> Self {
        Self {
            start: 0,
            span: pixels * 256,
            pixels,
        }
    }

    fn sample(self, i: usize) -> usize {
        // Centre sampling keeps a fractional crop inside the source bounds.
        (self.start + (2 * i + 1) * self.span / (2 * self.pixels)) / 256
    }
}

impl Frame {
    pub fn map(
        &mut self,
        transform: i32,
        source: Option<(i32, i32, i32, i32)>,
        scale: u32,
    ) -> Result<()> {
        let Some(raw) = self.layout else {
            return Ok(());
        };
        let (width, height) = if transform & 1 == 0 {
            (raw.w, raw.h)
        } else {
            (raw.h, raw.w)
        };
        let mapping = if source.is_none() && transform == 0 {
            None
        } else {
            let (x, y) = if let Some((left, top, w, h)) = source {
                (
                    Axis::new(left, w, scale, width)?,
                    Axis::new(top, h, scale, height)?,
                )
            } else {
                (Axis::full(width), Axis::full(height))
            };
            let layout = Layout {
                w: x.pixels,
                h: y.pixels,
                format: raw.format,
            };
            Some(Mapping {
                layout,
                transform,
                x,
                y,
            })
        };
        if self.mapping != mapping {
            self.pending.full(raw.full());
            self.mapping = mapping;
        }
        Ok(())
    }

    pub fn mapped_layout(&self) -> Option<Layout> {
        self.mapping.map(|mapping| mapping.layout)
    }

    pub fn append_mapped_pixels(&self, out: &mut Vec<u8>) {
        let (Some(raw), Some(mapping)) = (self.layout, self.mapping) else {
            return;
        };
        for y in 0..mapping.layout.h {
            let v = mapping.y.sample(y);
            for x in 0..mapping.layout.w {
                let mut u = mapping.x.sample(x);
                // wl_output.transform describes what the client applied to
                // the content. Look up its flipped, then rotated buffer pixel.
                if mapping.transform & 4 != 0 {
                    let width = if mapping.transform & 1 == 0 {
                        raw.w
                    } else {
                        raw.h
                    };
                    u = width - 1 - u;
                }
                let (sx, sy) = match mapping.transform & 3 {
                    0 => (u, v),
                    1 => (v, raw.h - 1 - u),
                    2 => (raw.w - 1 - u, raw.h - 1 - v),
                    _ => (raw.w - 1 - v, u),
                };
                let offset = 4 * (sy * raw.w + sx);
                out.extend_from_slice(&self.pixels[offset..offset + 4]);
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::{Frame, Layout};
    fn grid() -> Frame {
        Frame {
            layout: Some(Layout {
                w: 3,
                h: 2,
                format: 0,
            }),
            pixels: (1..=6).flat_map(|x| [x, 0, 0, 255]).collect(),
            ..Frame::default()
        }
    }
    fn rendered(frame: &Frame) -> Vec<u8> {
        let mut bytes = Vec::new();
        frame.append_mapped_pixels(&mut bytes);
        bytes.chunks_exact(4).map(|p| p[0]).collect()
    }
    #[test]
    fn all_buffer_transforms_restore_the_surface_orientation() {
        let mut frame = grid();
        for (transform, expected) in [
            (1, [4, 1, 5, 2, 6, 3]),
            (2, [6, 5, 4, 3, 2, 1]),
            (3, [3, 6, 2, 5, 1, 4]),
            (4, [3, 2, 1, 6, 5, 4]),
            (5, [1, 4, 2, 5, 3, 6]),
            (6, [4, 5, 6, 1, 2, 3]),
            (7, [6, 3, 5, 2, 4, 1]),
        ] {
            frame.map(transform, None, 1).unwrap();
            assert_eq!(rendered(&frame), expected);
        }
        frame.pending.clear();
        frame.map(0, None, 1).unwrap();
        assert!(frame.mapped_layout().is_none());
        assert!(!frame.pending.empty());
    }
    #[test]
    fn surface_size_uses_rotated_axes_before_applying_the_viewport() {
        let mut window = crate::Window::new(crate::DisplayConnectionId::from_raw(1), 1);
        window.frame = grid();
        assert_eq!(window.surface_size(), (3, 2));
        for transform in [1, 3, 5, 7] {
            window.frame.map(transform, None, 1).unwrap();
            assert_eq!(window.surface_size(), (2, 3));
        }
        window.view = (7, 6);
        assert_eq!(window.surface_size(), (7, 6));
    }

    #[test]
    fn crop_follows_transform_and_scale_and_can_change_after_release() {
        let mut frame = grid();
        frame.map(1, Some((128, 0, 128, 384)), 2).unwrap();
        assert_eq!(rendered(&frame), [1, 2, 3]);
        frame.pending.clear();
        frame.map(0, Some((256, 256, 512, 256)), 1).unwrap();
        assert_eq!(rendered(&frame), [5, 6]);
        assert!(!frame.pending.empty());
        assert!(frame.map(0, Some((1, 0, 768, 256)), 1).is_err());
        assert!(
            frame
                .map(0, Some((i32::MAX, 0, i32::MAX, 256)), 8192)
                .is_err()
        );
    }
}
