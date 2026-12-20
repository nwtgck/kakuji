#[path = "linux.rs"]
pub mod linux;

#[cfg_attr(rustfmt, rustfmt::skip)]
#[expect(unused_imports, reason = "crosvm imports two handle_eintr macros already in scope")]
#[path = "../../crosvm/base/src/sys/unix/mod.rs"]
pub mod unix;

// The Linux branch of crosvm's cross-platform re-exports.
pub mod platform {
    pub use super::linux::*;
    pub use super::unix::*;
}

pub use platform::*;
