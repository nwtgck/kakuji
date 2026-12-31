//! STREAM session records with copied buffers can batch unrelated
//! events, placement updates and RGBA damage for multiple surface IDs.
//! <https://github.com/pithings/wland/blob/100fbf298049ca24a1acb9b50d66ca0cda153851/protocol/STREAM.md#L1064-L1261>
use crate::host::gui::viewer_call::{Call, call};
use std::io;

use super::area::{Area, BufferPixels, LogicalPixels};
use super::{
    DisplayConnectionId, Id, MAX_PIXELS_BYTES, MAX_RECORD, MAX_RETAINED_BUFFER, Placement, Role,
    Scene, invalid,
};

const BUFFER: u8 = 2;
const CONNECT: u8 = 3;
const DISCONNECT: u8 = 4;
const BUFFER_LZ: u8 = 7;
const FEATURE: u8 = 12;
const EVENT: u8 = 16;
const SURFACE: u8 = 17;
const SESSION: u32 = 4;
const DESTROYED: u32 = u32::MAX;

const SURFACE_EVENT: u16 = 3;
const INTERACTIVE: u16 = 4;
const INPUT_REGION: u16 = 8;

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (data, rest) = self.0.split_at_checked(n).ok_or_else(invalid)?;
        self.0 = rest;
        Ok(data)
    }
    fn fixed<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let (&data, rest) = self.0.split_first_chunk().ok_or_else(invalid)?;
        self.0 = rest;
        Ok(data)
    }
    fn word(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.fixed()?))
    }
    fn connection(&mut self) -> io::Result<DisplayConnectionId> {
        self.word().map(DisplayConnectionId::from_raw)
    }
    fn id(&mut self) -> io::Result<Id> {
        Ok(Id {
            conn: self.connection()?,
            surface: self.word()?,
        })
    }
    fn block(&mut self) -> io::Result<&'a [u8]> {
        let n = self.word()? as usize;
        self.take(n)
    }
    fn area<Space>(&mut self) -> io::Result<Area<Space>> {
        Ok(Area::new(
            self.word()? as i32,
            self.word()? as i32,
            self.word()? as i32,
            self.word()? as i32,
        ))
    }
    fn placement(&mut self) -> io::Result<Placement> {
        let p = Placement {
            role: role(self.word()?),
            scale: self.word()?,
            view: (self.word()? as i32, self.word()? as i32),
            state: self.word()?,
            root: self.word()?,
            parent: self.word()?,
            x: self.word()? as i32,
            y: self.word()? as i32,
            z: self.word()? as i32,
            geometry: self.area::<LogicalPixels>()?,
        };
        // Keep layout arithmetic and 24.8 pointer coordinates representable.
        let g = p.geometry;
        if [p.x, p.y, p.view.0, p.view.1, g.x, g.y, g.width, g.height]
            .iter()
            .any(|n| n.unsigned_abs() > 32768)
        {
            return Err(invalid());
        }
        Ok(p)
    }
}

fn role(code: u32) -> Role {
    match code {
        1 => Role::Window,
        2 => Role::Subsurface,
        4 => Role::Popup,
        _ => Role::Hidden,
    }
}

impl Scene {
    // Only an explicit viewer request changes frame pacing. Keep receiving
    // the latest pixels and delivering seat events while output is paused.
    pub(in crate::host::gui) fn set_suspended(&mut self, on: bool, commands: &mut Vec<u8>) {
        if self.suspended != on {
            self.suspended = on;
            if self.started {
                call(commands, Call::SetSuspended, &[u32::from(on)]);
            }
        }
    }

    pub(super) fn decode(&mut self, record: &[u8], commands: &mut Vec<u8>) -> io::Result<()> {
        if record.is_empty() || record.len() > MAX_RECORD {
            return Err(invalid());
        }
        let mut reader = Reader(record);
        let mut frames = 0;
        let mut budget = MAX_PIXELS_BYTES;
        while !reader.0.is_empty() {
            frames += 1;
            if frames > 16384 {
                return Err(invalid());
            }
            let [tag] = reader.fixed()?;
            if !self.started && tag != FEATURE {
                return Err(invalid());
            }
            match tag {
                FEATURE => {
                    let feature = reader.word()?;
                    let payload = reader.block()?;
                    if feature == SESSION {
                        if self.started || payload.len() != 8 {
                            return Err(invalid());
                        }
                        self.started = true;
                        let w = u32::from(self.mode.logical_width);
                        let h = u32::from(self.mode.logical_height);
                        let density = u32::from(self.mode.density_120);
                        // Integer output scale for older clients, plus the
                        // exact preference in 120ths for fractional scaling.
                        let scale = (density + 60) / 120;
                        call(commands, Call::Init, &[scale, density, 0]);
                        call(commands, Call::SetGpuSource, &[0]); // CPU buffers only.
                        call(commands, Call::DesktopSize, &[w, h]);
                        call(commands, Call::SetBounds, &[w, h, w, h]);
                        // Init resumes the guest by default, including on
                        // takeover. Apply only this viewer's pending pause.
                        if self.suspended {
                            call(commands, Call::SetSuspended, &[1]);
                        }
                        if let Some(locks) = self.initial_locks.take() {
                            call(commands, Call::KeyboardLocks, &[locks]);
                        }
                    }
                }
                CONNECT => {
                    reader.connection()?;
                }
                DISCONNECT => {
                    let conn = reader.connection()?;
                    let ids = self
                        .surfaces
                        .keys()
                        .filter(|id| id.conn == conn)
                        .copied()
                        .collect::<Vec<_>>();
                    for id in ids {
                        self.remove(id);
                    }
                }
                EVENT => {
                    let op = u16::from_le_bytes(reader.fixed()?);
                    self.event(op, Reader(reader.block()?), commands)?;
                }
                SURFACE => {
                    let id = reader.id()?;
                    let placement = reader.placement()?;
                    let surface = self.surface(id)?;
                    if surface.placement != placement {
                        surface.placement = placement;
                        self.layout_changed = true;
                    }
                }
                BUFFER | BUFFER_LZ => self.buffer(&mut reader, tag == BUFFER_LZ, &mut budget)?,
                _ => return Err(invalid()),
            }
        }
        Ok(())
    }

    fn event(&mut self, op: u16, mut event: Reader, out: &mut Vec<u8>) -> io::Result<()> {
        match op {
            SURFACE_EVENT => {
                let id = event.id()?;
                let code = event.word()?;
                if code == DESTROYED {
                    // A sibling window can still share this client's keyboard.
                    self.leave_destroyed(id, out);
                    self.remove(id);
                } else {
                    self.surface(id)?.placement.role = role(code);
                    self.layout_changed = true;
                }
            }
            INTERACTIVE => {
                let id = event.id()?;
                let kind = event.word()?;
                let edges = event.word()?;
                self.interaction(id, kind, edges);
            }
            INPUT_REGION => {
                let id = event.id()?;
                let infinite = event.word()? != 0;
                let n = event.word()? as usize;
                if n > 1024 || event.0.len() < 16 * n {
                    return Err(invalid());
                }
                self.surface(id)?.input = if infinite {
                    None
                } else {
                    Some(
                        (0..n)
                            .map(|_| event.area::<LogicalPixels>())
                            .collect::<io::Result<_>>()?,
                    )
                };
                self.layout_changed = true;
            }
            // All other events are self-contained. In particular, titles,
            // clipboard data and diagnostic strings never enter the desktop.
            _ => {}
        }
        Ok(())
    }

    fn buffer(
        &mut self,
        reader: &mut Reader,
        compressed: bool,
        budget: &mut usize,
    ) -> io::Result<()> {
        let id = reader.id()?;
        let width = reader.word()? as usize;
        let height = reader.word()? as usize;
        let count = reader.word()? as usize;
        if !(1..=8192).contains(&width)
            || !(1..=8192).contains(&height)
            || !(1..=4096).contains(&count)
        {
            return Err(invalid());
        }
        // Rectangles are followed by one tightly packed RGBA stream. Parse
        // them twice rather than allocating a table on every frame.
        let rects = reader.take(count * 16)?;
        let mut areas = Reader(rects);
        let mut len = 0usize;
        while !areas.0.is_empty() {
            let d = areas.area::<BufferPixels>()?;
            if d.x < 0
                || d.y < 0
                || d.width <= 0
                || d.height <= 0
                || d.width > width as i32 - d.x
                || d.height > height as i32 - d.y
            {
                return Err(invalid());
            }
            len += d.width as usize * d.height as usize * 4;
            if len > MAX_RECORD {
                return Err(invalid());
            }
        }
        *budget = budget.checked_sub(len).ok_or_else(invalid)?;
        let source = if compressed {
            if reader.word()? as usize != len {
                return Err(invalid());
            }
            reader.block()?
        } else {
            reader.take(len)?
        };
        let s = self.surfaces.get_mut(&id).ok_or_else(invalid)?;
        let resized = (width, height) != (s.width, s.height);
        if resized {
            let size = width * height * 4;
            // STREAM requires one full rect on the initial commit and on a
            // size change. Tiny patches must not allocate an entire surface.
            if count != 1 || len != size {
                return Err(invalid());
            }
            *budget = budget.checked_sub(size).ok_or_else(invalid)?;
            let bytes = self.pixel_bytes - s.pixels.len() + size;
            if bytes > MAX_PIXELS_BYTES {
                return Err(invalid());
            }
            s.pixels = vec![0; size];
            self.pixel_bytes = bytes;
            s.width = width;
            s.height = height;
            self.layout_changed = true;
        }
        if count == 1 && len == s.pixels.len() {
            if compressed {
                decompress(source, &mut s.pixels)?
            } else {
                s.pixels.copy_from_slice(source)
            }
            self.pixels_changed(id, None);
            return Ok(());
        }
        let mut pixels = Reader(if compressed {
            self.scratch.resize(len, 0);
            decompress(source, &mut self.scratch)?;
            &self.scratch
        } else {
            source
        });
        let mut areas = Reader(rects);
        let mut damage = None;
        while !areas.0.is_empty() {
            let d = areas.area::<BufferPixels>()?;
            damage = Some(match damage {
                Some(prior) => d.union(prior),
                None => d,
            });
            for y in d.y..d.y + d.height {
                let offset = 4 * (width * y as usize + d.x as usize);
                let row = pixels.take(d.width as usize * 4)?;
                s.pixels[offset..offset + row.len()].copy_from_slice(row);
            }
        }
        if self.scratch.capacity() > MAX_RETAINED_BUFFER {
            self.scratch = Vec::new()
        }
        self.pixels_changed(id, damage);
        Ok(())
    }
}

fn decompress(source: &[u8], dst: &mut [u8]) -> io::Result<()> {
    match lz4_flex::block::decompress_into(source, dst) {
        Ok(n) if n == dst.len() => Ok(()),
        Ok(_) | Err(_) => Err(invalid()),
    }
}
