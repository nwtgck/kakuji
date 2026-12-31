//! Argument types and CLI conventions used by multiple commands.
#[cfg(unix)]
pub(super) mod endpoint;
#[cfg(unix)]
pub(super) mod mount;
#[cfg(unix)]
pub(super) mod named_image;
pub(super) mod resources;
