//! Private stream from Linux PID 1 to the image builder. Each tag except
//! END is followed by a little-endian header, then path and payload bytes.
//! Header: path length, mode, uid, gid (u32), mtime in seconds and payload
//! length (u64), then the nanosecond part of mtime (u32). Paths are
//! relative to the root of the layer. A DIR with path "." is the root.
pub const HEADER: usize = 36;
pub const FILE: u8 = b'F';
pub const DIR: u8 = b'D';
pub const SYMLINK: u8 = b'S';
pub const HARDLINK: u8 = b'H';
pub const WHITEOUT: u8 = b'W';
pub const OPAQUE: u8 = b'O';
pub const END: u8 = b'E';
