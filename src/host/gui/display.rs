//! Output pixels and the logical desktop exposed to Wayland applications.
//! These are viewer settings, independent of permission to open a listener.

use std::str::FromStr;

// A 5120x2880 RGBA image needs 56.25 MiB, leaving room for framing
// inside a 64 MiB record.
const MAX_EDGE: u16 = 8192;
const MAX_AREA: u32 = 5120 * 2880;
const UNIT: u16 = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DisplaySize {
    width: u16,
    height: u16,
}

impl FromStr for DisplaySize {
    type Err = &'static str;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        const FORMAT: &str = "Expected WIDTHxHEIGHT in pixels, for example 1920x1080";
        const RANGE: &str = "Expected 1 to 8192 pixels per side and at most 14745600 pixels";
        let (width, height) = input.split_once('x').ok_or(FORMAT)?;
        let dimension = |s: &str| {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(FORMAT);
            }
            let pixels = s.parse::<u16>().map_err(|_| RANGE)?;
            if !(1..=MAX_EDGE).contains(&pixels) {
                return Err(RANGE);
            }
            Ok(pixels)
        };
        let width = dimension(width)?;
        let height = dimension(height)?;
        if u32::from(width) * u32::from(height) > MAX_AREA {
            return Err(RANGE);
        }
        Ok(Self { width, height })
    }
}

/// Wayland fractional scale, in units of 1/120.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DisplayDensity(u16);

impl FromStr for DisplayDensity {
    type Err = &'static str;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        const RANGE: &str = "Expected a display density from 1 to 4, for example 1.5";
        let factor: f64 = input.parse().map_err(|_| RANGE)?;
        if !(1.0..=4.0).contains(&factor) {
            return Err(RANGE);
        }
        Ok(Self((factor * f64::from(UNIT)).round() as u16))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DisplayMode {
    pub(super) width: u16,
    pub(super) height: u16,
    pub(super) logical_width: u16,
    pub(super) logical_height: u16,
    pub(super) density_120: u16,
}

impl DisplayMode {
    pub(super) const DEFAULT: Self = Self {
        width: 1280,
        height: 720,
        logical_width: 1280,
        logical_height: 720,
        density_120: UNIT,
    };
}

impl Default for DisplayMode {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DisplayOptions {
    #[default]
    Automatic,
    Density(DisplayDensity),
    Fixed(DisplayMode),
}

impl DisplayOptions {
    pub(crate) fn new(size: Option<DisplaySize>, density: Option<DisplayDensity>) -> Self {
        let Some(DisplaySize { width, height }) = size else {
            return match density {
                Some(value) => Self::Density(value),
                None => Self::Automatic,
            };
        };
        let density_120 = density.unwrap_or(DisplayDensity(UNIT)).0;
        // A fixed desktop always has density >= 1, so rounding the logical
        // size can never exceed the validated resolution.
        let scale = u32::from(density_120);
        let logical =
            |pixels: u16| ((u32::from(pixels) * u32::from(UNIT) + scale / 2) / scale).max(1) as u16;
        Self::Fixed(DisplayMode {
            width,
            height,
            logical_width: logical(width),
            logical_height: logical(height),
            density_120,
        })
    }

    pub(super) fn fixed_mode(self) -> Option<DisplayMode> {
        match self {
            Self::Fixed(mode) => Some(mode),
            Self::Automatic | Self::Density(_) => None,
        }
    }

    pub(super) fn density_120(self) -> Option<u16> {
        match self {
            Self::Automatic => None,
            Self::Density(density) => Some(density.0),
            Self::Fixed(mode) => Some(mode.density_120),
        }
    }

    pub(super) fn framebuffer_mode(self) -> DisplayMode {
        match self {
            Self::Automatic => DisplayMode::DEFAULT,
            Self::Fixed(mode) => mode,
            Self::Density(DisplayDensity(density_120)) => {
                // With no explicit size VNC and RDP keep a 1280x720 workspace.
                // Even at the maximum 4x density it fits the output limits.
                let pixels = |logical: u16| {
                    ((u32::from(logical) * u32::from(density_120) + u32::from(UNIT / 2))
                        / u32::from(UNIT)) as u16
                };
                DisplayMode {
                    width: pixels(DisplayMode::DEFAULT.logical_width),
                    height: pixels(DisplayMode::DEFAULT.logical_height),
                    density_120,
                    ..DisplayMode::DEFAULT
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DisplayDensity, DisplayMode, DisplayOptions, DisplaySize};

    #[test]
    fn automatic_output_is_preserved_until_a_setting_is_requested() {
        let display = DisplayOptions::new(None, None);
        assert_eq!(display, DisplayOptions::default());
        assert_eq!(display.fixed_mode(), None);
        assert_eq!(display.density_120(), None);
        assert_eq!(display.framebuffer_mode(), DisplayMode::DEFAULT);

        for (factor, width, height, ticks) in [
            ("1", 1280, 720, 120),
            ("1.25", 1600, 900, 150),
            ("1.333", 1707, 960, 160),
            ("1.5", 1920, 1080, 180),
            ("2", 2560, 1440, 240),
            ("4", 5120, 2880, 480),
        ] {
            let display = DisplayOptions::new(None, Some(factor.parse().unwrap()));
            assert_eq!(display.fixed_mode(), None);
            assert_eq!(display.density_120(), Some(ticks));
            let mode = display.framebuffer_mode();
            assert_eq!((mode.logical_width, mode.logical_height), (1280, 720));
            assert_eq!(
                (mode.width, mode.height, mode.density_120),
                (width, height, ticks)
            );
        }
    }

    #[test]
    fn fixed_pixel_size_rounds_only_the_workspace() {
        for (size, factor, pixels, logical, ticks) in [
            ("1920x1080", None, (1920, 1080), (1920, 1080), 120),
            ("5120x2880", Some("1"), (5120, 2880), (5120, 2880), 120),
            ("3840x2160", Some("2"), (3840, 2160), (1920, 1080), 240),
            ("1918x1078", Some("1.5"), (1918, 1078), (1279, 719), 180),
            ("1x1", Some("4"), (1, 1), (1, 1), 480),
        ] {
            let display = DisplayOptions::new(
                Some(size.parse().unwrap()),
                factor.map(|s| s.parse().unwrap()),
            );
            let mode = display.fixed_mode().unwrap();
            assert_eq!(display.density_120(), Some(ticks));
            assert_eq!(mode, display.framebuffer_mode());
            assert_eq!((mode.width, mode.height), pixels);
            assert_eq!((mode.logical_width, mode.logical_height), logical);
        }
    }

    #[test]
    fn validate_the_requested_resolution_and_density_before_rounding() {
        for size in [
            "",
            "1",
            "1X2",
            "1x2x3",
            "x2",
            "1x",
            "+1x2",
            "2x-1",
            "0x20",
            "1x0",
            "8193x1",
            "1x8193",
            "5120x2881",
            "8192x8192",
            "65536x65536",
        ] {
            assert!(size.parse::<DisplaySize>().is_err(), "{size}");
        }
        for factor in [
            "", "zero", "NaN", "inf", "-inf", "0", "0.5", "0.9999", "4.001",
        ] {
            assert!(factor.parse::<DisplayDensity>().is_err(), "{factor}");
        }
        assert!("8192x1".parse::<DisplaySize>().is_ok());
    }
}
