//! Bind the selected virtiofs entries into the image before launching user code.
use rustix::mount::{MountFlags as Flags, UnmountFlags, mount, mount_bind, mount_remount, unmount};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

const STAGING: &str = "/dev/.shares";

pub(super) fn install(config: &[u8]) -> io::Result<()> {
    if config.is_empty() {
        return Ok(());
    }
    let flags = Flags::NODEV | Flags::NOSUID;
    fs::create_dir(STAGING)?;
    mount("shares", STAGING, "virtiofs", flags, None)?;
    for (index, item) in config.split_inclusive(|&b| b == 0).enumerate() {
        let [kind, name @ .., 0] = item else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let target = destination(Path::new(OsStr::from_bytes(name)), kind & 2 != 0)?;
        let source = Path::new(STAGING).join(index.to_string());
        mount_bind(source.as_path(), target.as_path())?;
        if kind & 1 == 0 {
            mount_remount(target.as_path(), flags | Flags::BIND | Flags::RDONLY, c"")?;
        }
    }
    unmount(STAGING, UnmountFlags::empty())?;
    fs::remove_dir(STAGING)
}

fn destination(path: &Path, directory: bool) -> io::Result<PathBuf> {
    let mut target = PathBuf::from("/");
    // No image process is running yet. Reject symlinks so a destination
    // cannot silently cover another share or a guest device.
    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        target.push(name);
        let want_dir = directory || components.peek().is_some();
        match fs::symlink_metadata(&target) {
            Ok(m) if (want_dir && m.is_dir()) || (!want_dir && m.is_file()) => {}
            Ok(_) => return Err(io::Error::other("Unexpected guest mount target type")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if want_dir {
                    fs::create_dir(&target)?;
                } else {
                    File::create_new(&target)?;
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(target)
}
