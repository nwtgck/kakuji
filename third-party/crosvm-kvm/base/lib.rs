// Resolve the macro-exporting modules directly. Including them in a macro
// expansion would break crosvm's absolute references to its own macros.
#[cfg_attr(
    all(target_env = "musl", target_pointer_width = "64"),
    expect(
        deprecated,
        reason = "libc's time_t and suseconds_t already use 64 bits here"
    )
)]
pub mod sys;
include!(concat!(env!("OUT_DIR"), "/source/lib.rs"));
