//! One virtual monitor. The viewer can change between two surface commits.
//! wl_output describes integer buffer scale, wp_fractional_scale separately
//! carries the exact preference in 120ths.
use crate::{Handle, Id, Result, Session, check, emit};
use std::ffi::CStr;
use wayland_backend::protocol::Argument::{Int, Object, Str, Uint};

pub struct Output {
    pub width: i32,
    pub height: i32,
    pub bounds: (i32, i32),
    integer: i32,
    density: u32,
    pub resources: Vec<Id>,
}

impl Default for Output {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 720,
            bounds: (0, 0),
            integer: 1,
            density: 120,
            resources: Vec::new(),
        }
    }
}

impl Output {
    fn mode(&self, h: &Handle, id: &Id) -> Result<()> {
        const CURRENT_PREFERRED: u32 = 1 | 2;
        let width = self.width * self.integer;
        let height = self.height * self.integer;
        emit(
            h,
            id,
            "mode",
            vec![
                Uint(CURRENT_PREFERRED),
                Int(width),
                Int(height),
                Int(60_000),
            ],
        )?;
        emit(h, id, "scale", vec![Int(self.integer)])?;
        emit(h, id, "done", vec![])
    }

    pub fn bind(&mut self, h: &Handle, id: Id) -> Result<()> {
        check(self.resources.len() < 256, "too many outputs")?;
        let text = |s: &CStr| Str(Some(Box::new(s.to_owned())));
        // No physical dimensions are known for a remote viewer.
        emit(
            h,
            &id,
            "geometry",
            vec![
                Int(0),
                Int(0),
                Int(0),
                Int(0),
                Int(0),
                text(c"Virtual"),
                text(c"Display"),
                Int(0),
            ],
        )?;
        emit(h, &id, "name", vec![text(c"Virtual-1")])?;
        emit(h, &id, "description", vec![text(c"Virtual display")])?;
        self.mode(h, &id)?;
        self.resources.push(id);
        Ok(())
    }

    pub fn surface(&self, h: &Handle, id: &Id, entered: bool) -> Result<()> {
        for output in self.resources.iter().filter(|out| id.same_client_as(out)) {
            emit(
                h,
                id,
                if entered { "enter" } else { "leave" },
                vec![Object(output.clone())],
            )?;
        }
        Ok(())
    }

    pub fn remove(&mut self, id: &Id) {
        self.resources.retain(|out| out != id);
    }

    fn update(&self, h: &Handle) -> Result<()> {
        for output in &self.resources {
            self.mode(h, output)?;
        }
        Ok(())
    }

    pub fn scale(&self, h: &Handle, id: &Id) -> Result<()> {
        emit(h, id, "preferred_buffer_scale", vec![Int(self.integer)])?;
        emit(h, id, "preferred_buffer_transform", vec![Uint(0)])
    }

    pub fn fractional(&self, h: &Handle, id: &Id) -> Result<()> {
        emit(h, id, "preferred_scale", vec![Uint(self.density)])
    }
}

impl Session {
    pub fn set_scale(&mut self, h: &Handle, integer: u32, density: u32) -> Result<()> {
        // Browser zoom can move automatic devicePixelRatio outside the
        // explicit CLI range. Only the integer scale determines mode size.
        let integer = (integer as i32).clamp(1, 4);
        let density = (density as i32).max(1) as u32;
        if self.output.integer == integer && self.output.density == density {
            return Ok(());
        }
        let changed = self.output.integer != integer;
        self.output.integer = integer;
        self.output.density = density;
        if changed {
            self.output.update(h)?;
        }
        for (id, window) in &self.windows {
            self.output.scale(h, id)?;
            if let Some(fractional) = &window.fractional {
                self.output.fractional(h, fractional)?;
            }
        }
        Ok(())
    }

    pub fn desktop_size(&mut self, h: &Handle, width: u32, height: u32) -> Result<()> {
        check(
            (1..=32768).contains(&width) && (1..=32768).contains(&height),
            "invalid desktop size",
        )?;
        if (self.output.width, self.output.height) != (width as i32, height as i32) {
            self.output.width = width as i32;
            self.output.height = height as i32;
            self.output.update(h)?;
            self.reconfigure(h)?;
        }
        Ok(())
    }

    pub fn set_bounds(
        &mut self,
        h: &Handle,
        width: u32,
        height: u32,
        _decorated_width: u32,
        _decorated_height: u32,
    ) -> Result<()> {
        // All toplevels currently provide their own client-side decorations.
        check(width <= 32768 && height <= 32768, "invalid work area")?;
        let bounds = (width as i32, height as i32);
        if self.output.bounds != bounds {
            self.output.bounds = bounds;
            self.reconfigure(h)?;
        }
        Ok(())
    }
}
