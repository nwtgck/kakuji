// The first NUL-terminated field of /launch describes the primary process's
// three descriptors. Send only guest endpoint kinds, never host metadata.
pub const TTY: [u8; 3] = *b"tty";
pub const PIPE: u8 = b'p';
#[cfg(unix)]
pub const WRITE_ONLY: u8 = b'w';
#[cfg(unix)]
pub const READ_ONLY: u8 = b'r';
#[cfg(target_os = "linux")]
pub const FULL: u8 = b'f';
#[cfg(unix)]
pub const CLOSED: u8 = b'c';
