#[cfg_attr(rustfmt, rustfmt::skip)]
#[macro_use]
#[path = "../../crosvm/base/src/sys/linux/ioctl.rs"]
pub mod ioctl;

include!(concat!(env!("OUT_DIR"), "/source/sys/linux/mod.rs"));
