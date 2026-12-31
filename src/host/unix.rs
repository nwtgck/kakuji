//! Socket path ownership shared by control and guest network listeners.
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, open, statat, unlinkat};
use std::ffi::OsStr;
#[cfg(any(target_os = "linux", test))]
use std::fs;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UnixSocketAddress {
    Path(PathBuf),
    Abstract(Vec<u8>),
}

pub(crate) fn abstract_address(name: &[u8]) -> io::Result<std::os::unix::net::SocketAddr> {
    #[cfg(target_os = "linux")]
    {
        use std::os::linux::net::SocketAddrExt as _;
        std::os::unix::net::SocketAddr::from_abstract_name(name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Abstract Unix sockets require Linux",
        ))
    }
}

// Peer credentials only distinguish host accounts. They do not authenticate
// another process owned by the same account or its guest configuration.
pub(crate) fn verify_user(stream: &impl AsFd) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let uid = rustix::net::sockopt::socket_peercred(&stream)?.uid.as_raw();
    #[cfg(target_os = "macos")]
    let uid = nix::unistd::getpeereid(&stream)
        .map_err(|e| io::Error::from_raw_os_error(e as i32))?
        .0
        .as_raw();
    if uid != rustix::process::geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unix socket peer belongs to another user",
        ));
    }
    Ok(())
}

pub(crate) struct SocketPath {
    parent: OwnedFd,
    path: PathBuf,
    identity: (u64, u64),
}

pub(crate) fn bind_socket<T>(
    path: &Path,
    create: impl FnOnce() -> io::Result<T>,
) -> io::Result<(T, SocketPath)> {
    // Never unlink an existing entry, even if it looks like a stale socket.
    let parent = socket_parent(path)?;
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let socket = create()?;
    let metadata = std::fs::symlink_metadata(path)?;
    let identity = (metadata.dev(), metadata.ino());
    // An error from this point on uses the same cleanup as normal shutdown.
    let guard = SocketPath {
        parent,
        path: path.to_owned(),
        identity,
    };
    restrict_socket(&guard.parent, name, identity)?;
    Ok((socket, guard))
}

pub(crate) struct BoundUnixListener {
    listener: UnixListener,
    path: SocketPath,
}

impl BoundUnixListener {
    pub(crate) fn bind(path: &Path) -> io::Result<Self> {
        let (listener, path) = bind_socket(path, || UnixListener::bind(path))?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, path })
    }

    pub(crate) fn identity(&self) -> (u64, u64) {
        self.path.identity
    }

    pub(crate) fn accept(&self) -> io::Result<UnixStream> {
        self.listener.accept().map(|(stream, _)| stream)
    }
}

impl AsFd for BoundUnixListener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        // A process with write access to the directory could still race the
        // comparison and unlink. Keep listeners in a trusted directory.
        if let Some(name) = self.path.file_name()
            && let Ok(meta) = statat(&self.parent, name, AtFlags::SYMLINK_NOFOLLOW)
            && socket_identity(&meta) == Some(self.identity)
        {
            let _ = unlinkat(&self.parent, name, AtFlags::empty());
        }
    }
}

// Unix bind takes a pathname. Pin its parent for all subsequent operations
// and verify the identity of our socket before changing or removing it.
fn socket_parent(path: &Path) -> io::Result<OwnedFd> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    #[cfg(target_os = "linux")]
    let access = OFlags::PATH;
    #[cfg(not(target_os = "linux"))]
    let access = OFlags::RDONLY;
    Ok(open(
        parent,
        access | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

fn socket_identity(stat: &Stat) -> Option<(u64, u64)> {
    (FileType::from_raw_mode(stat.st_mode) == FileType::Socket
        && stat.st_uid == rustix::process::geteuid().as_raw())
    .then_some((stat.st_dev as u64, stat.st_ino as u64))
}

fn restrict_socket(parent: &OwnedFd, name: &OsStr, identity: (u64, u64)) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        // rustix's Linux chmodat lacks SYMLINK_NOFOLLOW. O_PATH pins the
        // exact entry so chmod cannot follow a replacement symlink.
        let fd = rustix::fs::openat(
            parent,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        if socket_identity(&rustix::fs::fstat(&fd)?) != Some(identity) {
            return Err(io::Error::other("Unix socket changed during setup"));
        }
        let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
        let metadata = fs::metadata(&path).map_err(|error| {
            io::Error::other(format!(
                "Accessing the Unix socket through /proc/self/fd: {error}"
            ))
        })?;
        if (metadata.dev(), metadata.ino()) != identity {
            return Err(io::Error::other("Unexpected Unix socket in /proc/self/fd"));
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(target_os = "linux"))]
    {
        if socket_identity(&statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?) != Some(identity) {
            return Err(io::Error::other("Unix socket changed during setup"));
        }
        rustix::fs::chmodat(
            parent,
            name,
            Mode::RUSR | Mode::WUSR,
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn socket_permissions_do_not_apply_to_an_unrelated_file_or_link() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("file");
        fs::write(&path, b"keep")?;
        let metadata = fs::metadata(&path)?;
        let identity = (metadata.dev(), metadata.ino());
        let parent = socket_parent(&path)?;
        symlink(&path, directory.path().join("link"))?;
        for name in ["file", "link"] {
            assert!(restrict_socket(&parent, OsStr::new(name), identity).is_err());
        }
        assert_eq!(fs::metadata(&path)?.mode(), metadata.mode());
        Ok(())
    }
}
