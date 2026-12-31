//! The desktop seen by a single viewer of the guest's session link.
//! The guest Wayland server retains clients while a viewer is absent. Rebuild the
//! desktop from the guest's initial snapshot on each new connection.
mod input;
mod layout;
mod session;
mod stream;

use std::collections::BTreeMap;
use std::io;
use std::time::Instant;

use super::display::DisplayMode;
use super::viewer_call::DisplayConnectionId;
use input::Seat;
use layout::{Layer, Window};

// Bound independent sources of guest-controlled allocations.
const MAX_RECORD: usize = 64 * 1024 * 1024;
const MAX_COMMANDS: usize = 8192;
// A single read can contain several records or input events. Drain the
// resulting commands to the compositor before accepting another batch.
pub(super) const MAX_COMMAND_BATCH: usize = 8 * MAX_COMMANDS;
const MAX_PIXELS_BYTES: usize = 128 * 1024 * 1024;
// Drop unusually large temporary allocations after processing a record.
const MAX_RETAINED_BUFFER: usize = 8 * 1024 * 1024;
const MAX_SURFACES: usize = 256;
const MAX_WINDOWS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Rect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Area {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

// Wayland object IDs are only unique within a client connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Id {
    conn: DisplayConnectionId,
    surface: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Role {
    Window,
    Subsurface,
    Popup,
    #[default]
    Hidden,
}

#[derive(Default, PartialEq, Eq)]
struct Placement {
    role: Role,
    root: u32,
    parent: u32,
    scale: u32,
    view: (i32, i32),
    state: u32,
    x: i32,
    y: i32,
    z: i32,
    geometry: Area,
}

#[derive(Default)]
struct Surface {
    order: u64,
    placement: Placement,
    input: Option<Vec<Area>>,
    width: usize,
    height: usize,
    pixels: Vec<u8>,
}

impl Surface {
    fn size(&self) -> (i32, i32) {
        let (w, h) = self.placement.view;
        if w > 0 && h > 0 {
            return (w, h);
        }
        let scale = self.placement.scale.max(1) as usize;
        (
            self.width.div_ceil(scale) as i32,
            self.height.div_ceil(scale) as i32,
        )
    }
    fn geometry(&self) -> Area {
        let geometry = self.placement.geometry;
        if geometry.width > 0 && geometry.height > 0 {
            return geometry;
        }
        let (width, height) = self.size();
        Area {
            x: 0,
            y: 0,
            width,
            height,
        }
    }
}

pub(super) struct Scene {
    mode: DisplayMode,
    // RFB requests, damage and the framebuffer use physical pixels.
    screen: Rect,
    record: Vec<u8>,
    output: Vec<u8>,
    // A client can ask about damage without immediately requesting pixels.
    dirty: Option<Rect>,
    damage: Option<Rect>,
    started: bool,
    suspended: bool,
    initial_locks: Option<u32>,
    epoch: Instant,
    surfaces: BTreeMap<Id, Surface>,
    serial: u64,
    pixel_bytes: usize,
    scratch: Vec<u8>,
    windows: Vec<Window>,
    layers: Vec<Layer>,
    layout_changed: bool,
    seat: Seat,
}

impl Scene {
    pub(super) fn with_mode(mode: DisplayMode) -> Self {
        let screen = Rect {
            x: 0,
            y: 0,
            width: mode.width,
            height: mode.height,
        };
        Self {
            mode,
            screen,
            record: Vec::new(),
            output: Vec::new(),
            dirty: Some(screen),
            damage: Some(screen),
            started: false,
            suspended: false,
            initial_locks: None,
            epoch: Instant::now(),
            surfaces: BTreeMap::new(),
            serial: 0,
            pixel_bytes: 0,
            scratch: Vec::new(),
            windows: Vec::new(),
            layers: Vec::new(),
            layout_changed: false,
            seat: Seat::default(),
        }
    }
    /// One record without its length. Replies are length-prefixed for the
    /// guest stream. A malformed message ends this viewer only.
    pub(super) fn feed(&mut self, record: &[u8], commands: &mut Vec<u8>) -> io::Result<()> {
        let start = commands.len();
        self.decode(record, commands)?;
        if self.layout_changed {
            self.rebuild(commands)?;
            self.track_pointer(commands);
        }
        debug_assert!(commands.len() - start <= MAX_COMMANDS);
        Ok(())
    }
    pub(super) fn take_damage(&mut self) -> Option<Rect> {
        self.damage.take()
    }
    pub(super) fn framebuffer(&mut self) -> &[u8] {
        if let Some(rect) = self.dirty.take() {
            self.paint(rect)
        }
        &self.output
    }
    // Finish a multi-packet update from one stable frame. New guest damage
    // stays pending until the next call to framebuffer().
    pub(super) fn last_framebuffer(&self) -> &[u8] {
        &self.output
    }
    fn time(&self) -> u32 {
        self.epoch.elapsed().as_millis() as u32
    }
    fn surface(&mut self, id: Id) -> io::Result<&mut Surface> {
        use std::collections::btree_map::Entry;
        let full = self.surfaces.len() >= MAX_SURFACES;
        match self.surfaces.entry(id) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(_) if full => Err(invalid()),
            Entry::Vacant(entry) => {
                self.serial = self.serial.wrapping_add(1);
                Ok(entry.insert(Surface {
                    order: self.serial,
                    ..Surface::default()
                }))
            }
        }
    }
    fn remove(&mut self, id: Id) {
        if let Some(s) = self.surfaces.remove(&id) {
            self.pixel_bytes -= s.pixels.len();
            self.windows.retain(|w| w.id != id);
            self.seat.forget(id);
            self.layout_changed = true;
        }
    }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid guest display record")
}

#[cfg(test)]
mod test;
