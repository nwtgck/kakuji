// The application root and the initramfs mount the same guest devtmpfs.
// Keep the display private to the user and out of persistent disk layers.
pub(crate) const RUNTIME_DIR: &str = "/dev/kakuji-display";
pub(crate) const NAME: &str = "wayland-0";

pub(crate) fn socket_path() -> String {
    format!("{RUNTIME_DIR}/{NAME}")
}
