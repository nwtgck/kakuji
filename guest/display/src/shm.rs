//! Guest-only capture. No mmap, raw pointers or host I/O.
mod mapping;

use std::fs::File;
use std::io::{self, ErrorKind, Result};
use std::os::unix::fs::FileExt;
use std::sync::Arc;

const CAP: usize = 256 * 1024 * 1024;
// Leave space for headers and rectangles in the 64 MiB display record.
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024 - 128 * 1024;

pub fn check(condition: bool, reason: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::new(ErrorKind::InvalidData, reason))
    }
}

pub struct Pool {
    file: Arc<File>,
    size: usize,
}

impl Pool {
    pub fn open(file: File, size: i32) -> Result<Self> {
        check(file.metadata()?.is_file(), "expected a regular SHM file")?;
        let mut pool = Self {
            file: Arc::new(file),
            size: 0,
        };
        pool.grow(size)?;
        Ok(pool)
    }
    pub fn grow(&mut self, size: i32) -> Result<()> {
        let n = size as usize;
        check(
            n <= CAP && n > self.size && self.file.metadata()?.len() >= n as u64,
            "pool size",
        )?;
        self.size = n;
        Ok(())
    }
    pub fn buffer(
        &self,
        offset: i32,
        width: i32,
        height: i32,
        stride: i32,
        format: u32,
    ) -> Result<Buffer> {
        check(
            width > 0 && height > 0 && offset >= 0 && stride > 0 && format <= 1,
            "SHM parameters",
        )?;
        let (w, h, stride, offset) = (
            width as usize,
            height as usize,
            stride as usize,
            offset as usize,
        );
        // AArch64. Bound each dimension before computing the byte address.
        check(
            w <= 8192
                && h <= 8192
                && w * h * 4 <= MAX_FRAME_BYTES
                && w * 4 <= stride
                && stride <= CAP
                && offset < self.size,
            "SHM stride or offset",
        )?;
        check((h - 1) * stride + w * 4 <= self.size - offset, "SHM bounds")?;
        Ok(Buffer {
            file: self.file.clone(),
            offset,
            stride,
            layout: Layout { w, h, format },
        })
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Layout {
    pub w: usize,
    pub h: usize,
    pub format: u32,
}

impl Layout {
    pub fn full(self) -> Rect {
        Rect {
            left: 0,
            top: 0,
            right: self.w as i64,
            bottom: self.h as i64,
        }
    }
}
#[derive(Debug, Copy, Clone, Default)]
pub struct Rect {
    pub left: i64,
    pub top: i64,
    pub right: i64,
    pub bottom: i64,
}

impl Rect {
    pub fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        if w <= 0 || h <= 0 {
            return Self::default();
        }
        Self {
            left: x as i64,
            top: y as i64,
            right: x as i64 + w as i64,
            bottom: y as i64 + h as i64,
        }
    }
    pub fn empty(self) -> bool {
        self.left >= self.right || self.top >= self.bottom
    }
    pub fn scale(self, scale: u32) -> Self {
        let factor = i64::from(scale);
        Self {
            left: self.left * factor,
            top: self.top * factor,
            right: self.right * factor,
            bottom: self.bottom * factor,
        }
    }
    pub fn project(self, view: (i32, i32), layout: Layout) -> Self {
        // Damage is half-open. Round each side away from the rectangle so
        // sampling a scaled buffer never drops a partially covered pixel.
        let (w, h) = (i64::from(view.0), i64::from(view.1));
        Self {
            left: (self.left * layout.w as i64).div_euclid(w),
            top: (self.top * layout.h as i64).div_euclid(h),
            right: (self.right * layout.w as i64 + w - 1).div_euclid(w),
            bottom: (self.bottom * layout.h as i64 + h - 1).div_euclid(h),
        }
    }
    pub fn union(self, b: Self) -> Self {
        if self.empty() {
            return b;
        }
        if b.empty() {
            return self;
        }
        Self {
            left: self.left.min(b.left),
            top: self.top.min(b.top),
            right: self.right.max(b.right),
            bottom: self.bottom.max(b.bottom),
        }
    }
    fn clip(self, layout: Layout) -> Self {
        let out = Self {
            left: self.left.max(0),
            top: self.top.max(0),
            right: self.right.min(layout.w as i64),
            bottom: self.bottom.min(layout.h as i64),
        };
        if out.empty() { Self::default() } else { out }
    }
    fn row_bytes(self) -> usize {
        (self.right - self.left) as usize * 4
    }
    pub fn bytes(self) -> usize {
        self.row_bytes() * (self.bottom - self.top) as usize
    }
}

#[derive(Clone)]
pub struct Buffer {
    // Keep this file alive after wl_shm_pool.destroy. Never keep a shared slice.
    file: Arc<File>,
    offset: usize,
    stride: usize,
    pub layout: Layout,
}

const SCRATCH_CAP: usize = 128 * 1024;
const MAX_AREAS: usize = 64;
const BLOCK: usize = 64 * 4;

#[derive(Default)]
pub struct Pending {
    patches: Vec<Rect>,
    coalesced: bool,
}
impl Pending {
    pub fn empty(&self) -> bool {
        self.patches.is_empty()
    }
    pub fn areas(&self) -> &[Rect] {
        &self.patches
    }
    pub fn clear(&mut self) {
        self.patches.clear();
        self.coalesced = false;
    }
    pub fn full(&mut self, rect: Rect) {
        self.clear();
        self.patches.push(rect);
        self.coalesced = true;
    }
    fn add(&mut self, r: Rect) {
        if self.coalesced {
            self.patches[0] = self.patches[0].union(r);
            return;
        }
        for prev in self.patches.iter_mut().rev().take(8) {
            if prev.bottom < r.top
                || prev.top > r.bottom
                || prev.left > r.right
                || prev.right < r.left
            {
                continue;
            }
            let joined = prev.union(r);
            let total = prev.bytes() + r.bytes();
            if joined.bytes() <= total + total / 8 {
                *prev = joined;
                return;
            }
        }
        if self.patches.len() < MAX_AREAS {
            self.patches.push(r)
        } else {
            let outer = self.patches.iter().copied().fold(r, Rect::union);
            self.full(outer);
        }
    }
    // After a whole-row comparison, split a changed row at equal 64-pixel
    // runs, then trim only the two boundary chunks down to exact pixels.
    fn row(&mut self, x: i64, y: i64, src: &[u8], dst: &mut [u8]) {
        if src == dst {
            return;
        }
        let mut at = 0;
        let changed = |p: usize| {
            let to = (p + BLOCK).min(src.len());
            src[p..to] != dst[p..to]
        };
        let mut ranges = 0;
        while at < src.len() {
            if !changed(at) {
                at += BLOCK;
                continue;
            }
            let mut first = at;
            at += BLOCK;
            while at < src.len() && changed(at) {
                at += BLOCK;
            }
            let mut end = at.min(src.len());
            while src[first..first + 4] == dst[first..first + 4] {
                first += 4;
            }
            while src[end - 4..end] == dst[end - 4..end] {
                end -= 4;
            }
            self.add(Rect {
                left: x + (first / 4) as i64,
                right: x + (end / 4) as i64,
                top: y,
                bottom: y + 1,
            });
            ranges += 1;
        }
        if ranges != 0 {
            dst.copy_from_slice(src)
        }
    }
}
#[derive(Default)]
pub struct Frame {
    pub pending: Pending,
    pub layout: Option<Layout>,
    pub pixels: Vec<u8>,
    mapping: Option<mapping::Mapping>,
}
fn opaque(raw: &mut [u8], format: u32) {
    if format == 1 {
        for px in raw.chunks_exact_mut(4) {
            px[3] = 255
        }
    }
}
impl Frame {
    pub fn publish(&mut self, buf: &Buffer, damage: Rect, scratch: &mut Vec<u8>) -> Result<()> {
        let reset = self.layout != Some(buf.layout);
        let r = if reset {
            buf.layout.full()
        } else {
            damage.clip(buf.layout)
        };
        if r.empty() {
            return Ok(());
        }
        self.layout = None;
        let pitch = buf.layout.w * 4;
        let len = pitch * buf.layout.h;
        let row = r.row_bytes();
        if reset {
            // A reset reads a complete replacement. Drop large spare memory
            // before reading rather than copying old pixels to a smaller Vec.
            // Keep ordinary interactive resize steps allocation-free.
            let capacity = self.pixels.capacity();
            if capacity > len * 2 && capacity - len >= 1024 * 1024 {
                self.pixels = Vec::new();
            }
            if self.pixels.capacity() < len {
                self.pixels
                    .try_reserve_exact(len - self.pixels.len())
                    .map_err(io::Error::other)?;
            }
            self.pixels.resize(len, 0);
            if pitch == buf.stride {
                buf.file
                    .read_exact_at(&mut self.pixels, buf.offset as u64)?;
            } else {
                for (y, line) in self.pixels.chunks_exact_mut(pitch).enumerate() {
                    buf.file
                        .read_exact_at(line, (buf.offset + y * buf.stride) as u64)?;
                }
            }
            opaque(&mut self.pixels, buf.layout.format);
            self.pending.full(r);
        } else {
            // Read adjacent rows together only for broad requests. The bytes
            // between these rows are never compared, copied or sent.
            let rows = if buf.stride - row <= row / 4 {
                (SCRATCH_CAP / buf.stride).max(1)
            } else {
                1
            };
            let x = r.left as usize * 4;
            let mut y = r.top as usize;
            while y < r.bottom as usize {
                let lines = rows.min(r.bottom as usize - y);
                let amount = (lines - 1) * buf.stride + row;
                if scratch.len() < amount {
                    scratch.resize(amount, 0)
                }
                let band = &mut scratch[..amount];
                buf.file
                    .read_exact_at(band, (buf.offset + y * buf.stride + x) as u64)?;
                if pitch == row && row == buf.stride {
                    opaque(band, buf.layout.format);
                    let dst = &self.pixels[y * pitch..y * pitch + amount];
                    if dst == band {
                        y += lines;
                        continue;
                    }
                }
                for (i, src) in band.chunks_mut(buf.stride).enumerate() {
                    let src = &mut src[..row];
                    if pitch != row || row != buf.stride {
                        opaque(src, buf.layout.format)
                    }
                    let offset = (y + i) * pitch + x;
                    self.pending.row(
                        r.left,
                        (y + i) as i64,
                        src,
                        &mut self.pixels[offset..offset + row],
                    );
                }
                y += lines;
            }
        }
        self.layout = Some(buf.layout);
        Ok(())
    }
}
