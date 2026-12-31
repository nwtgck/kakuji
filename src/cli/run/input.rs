// Execution-only inputs. No report receives this argument.
pub(in crate::cli) struct RunInput {
    pub(super) command: Vec<std::ffi::OsString>,
    pub(super) minimal_devices: bool,
    pub(super) guest_kvm: bool,
    #[cfg(unix)]
    pub(super) links: crate::host::process::LinkOptions,
    #[cfg(unix)]
    pub(super) display: crate::host::gui::display::DisplayOptions,
}
