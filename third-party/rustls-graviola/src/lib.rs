#![forbid(unsafe_code)]

include!(concat!(env!("OUT_DIR"), "/provider.rs"));
pub use upstream::*;
