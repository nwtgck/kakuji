use crate::control::{ControlError, ControlResult};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, open, statat, unlinkat};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Endpoint {
    Stdio,
    Unix(PathBuf),
    Tcp(SocketAddr),
    HttpTcp(SocketAddr),
    HttpUnix(PathBuf),
}

impl FromStr for Endpoint {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == "stdio:" {
            return Ok(Self::Stdio);
        }
        if let Some(authority) = text.strip_prefix("http://") {
            let address: SocketAddr = authority
                .strip_suffix('/')
                .unwrap_or(authority)
                .parse()
                .map_err(|_| "Expected a numeric loopback address and port after http://")?;
            validate(address)?;
            return Ok(Self::HttpTcp(address));
        }
        if let Some(path) = text.strip_prefix("http+unix:") {
            if path.is_empty() {
                return Err("Expected a Unix socket path after http+unix:".into());
            }
            return Ok(Self::HttpUnix(path.into()));
        }
        if let Some(path) = text.strip_prefix("unix:") {
            if path.is_empty() {
                return Err("Expected a Unix socket path after unix:".into());
            }
            return Ok(Self::Unix(path.into()));
        }
        if text.is_empty() {
            return Err("Expected a control endpoint".into());
        }
        let address = if text.bytes().all(|byte| byte.is_ascii_digit()) {
            SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                text.parse::<u16>().map_err(|_| "Invalid control port")?,
            ))
        } else if let Some(address) = text.strip_prefix("tcp:") {
            address
                .parse()
                .map_err(|_| "Expected a numeric IP address and port after tcp:")?
        } else if let Ok(address) = text.parse::<SocketAddr>() {
            address
        } else if text.contains(':')
            && !text.starts_with('/')
            && !text.starts_with("./")
            && !text.starts_with("../")
        {
            return Err(
                "Unknown control endpoint. Use unix:PATH for a path containing a colon".into(),
            );
        } else {
            return Ok(Self::Unix(text.into()));
        };
        validate(address)?;
        Ok(Self::Tcp(address))
    }
}

fn validate(address: SocketAddr) -> Result<(), String> {
    // Access to this endpoint grants the ability to run commands in the
    // guest, including access to its explicitly shared host files.
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("Use a loopback IP address and a port between 1 and 65535 for control".into());
    }
    Ok(())
}

// Clients speak the direct protocol only. Select the transport before any
// terminal checks, connection attempt or policy output.
pub(crate) enum DirectEndpoint {
    Unix(PathBuf),
    Tcp(SocketAddr),
}

impl Endpoint {
    pub(crate) fn into_direct(self) -> ControlResult<DirectEndpoint> {
        match self {
            Self::HttpTcp(_) | Self::HttpUnix(_) => {
                crate::diagnostic::bail!(
                    "Use an HTTP client for HTTP endpoints. kakuji exec uses direct TCP or Unix sockets"
                )
            }
            Self::Stdio => {
                crate::diagnostic::bail!(
                    "stdio: is only available when starting a guest with run --control"
                )
            }
            Self::Unix(path) => Ok(DirectEndpoint::Unix(path)),
            Self::Tcp(address) => Ok(DirectEndpoint::Tcp(address)),
        }
    }
}

impl DirectEndpoint {
    pub(crate) fn connect(self) -> ControlResult<File> {
        Ok(File::from(match self {
            Self::Unix(path) => OwnedFd::from(
                UnixStream::connect(&path)
                    .map_err(|e| ControlError::Connect(path.display().to_string(), e))?,
            ),
            Self::Tcp(address) => {
                // Internal callers can construct a peer without parsing CLI text.
                if let Err(message) = validate(address) {
                    crate::diagnostic::bail!("{message}");
                }
                let stream = TcpStream::connect(address)
                    .map_err(|e| ControlError::Connect(address.to_string(), e))?;
                stream.set_nodelay(true)?;
                OwnedFd::from(stream)
            }
        }))
    }
}

pub(super) enum Listener {
    Tcp(TcpListener),
    Unix {
        listener: UnixListener,
        parent: OwnedFd,
        path: PathBuf,
        identity: (u64, u64),
    },
}

#[derive(Debug, thiserror::Error)]
pub(super) enum AcceptError {
    #[error(transparent)]
    Listener(#[from] std::io::Error),
    #[error("Expected a local control client")]
    NonLocal,
    #[error("Configuring control connection")]
    Peer(#[source] std::io::Error),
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
            return Err(io::Error::other("Control socket changed during setup"));
        }
        let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
        let metadata = fs::metadata(&path).map_err(|error| {
            io::Error::other(format!(
                "Accessing the control socket through /proc/self/fd: {error}"
            ))
        })?;
        if (metadata.dev(), metadata.ino()) != identity {
            return Err(io::Error::other(
                "Unexpected control socket in /proc/self/fd",
            ));
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(target_os = "linux"))]
    {
        if socket_identity(&statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?) != Some(identity) {
            return Err(io::Error::other("Control socket changed during setup"));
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

impl Listener {
    pub(super) fn bind(endpoint: Endpoint) -> ControlResult<Self> {
        let result = match endpoint {
            Endpoint::Tcp(address) | Endpoint::HttpTcp(address) => {
                // Internal tests may choose an OS-assigned loopback port.
                if !address.ip().is_loopback() {
                    crate::diagnostic::bail!("Control requires a loopback address");
                }
                let listener =
                    TcpListener::bind(address).map_err(|e| ControlError::BindTcp(address, e))?;
                Self::Tcp(listener)
            }
            Endpoint::Unix(path) | Endpoint::HttpUnix(path) => {
                // Do not remove an existing file, even if it looks like a stale socket.
                let parent =
                    socket_parent(&path).map_err(|e| ControlError::BindUnix(path.clone(), e))?;
                let listener = UnixListener::bind(&path)
                    .map_err(|e| ControlError::BindUnix(path.clone(), e))?;
                let metadata = fs::symlink_metadata(&path)?;
                let identity = (metadata.dev(), metadata.ino());
                Self::Unix {
                    listener,
                    parent,
                    path,
                    identity,
                }
            }
            Endpoint::Stdio => crate::diagnostic::bail!("stdio: does not create a listener"),
        };
        // Once we have an identity, a failed setup uses the same cleanup
        // as a normal shutdown. Leave unidentifiable names untouched.
        match &result {
            Self::Tcp(listener) => listener.set_nonblocking(true)?,
            Self::Unix {
                listener,
                parent,
                path,
                identity,
            } => {
                let name = path
                    .file_name()
                    .ok_or(io::Error::from(io::ErrorKind::InvalidInput))?;
                restrict_socket(parent, name, *identity)
                    .map_err(|e| ControlError::BindUnix(path.clone(), e))?;
                listener.set_nonblocking(true)?;
            }
        }
        Ok(result)
    }
    pub(super) fn accept(&self) -> Result<File, AcceptError> {
        let fd = match self {
            Self::Tcp(listener) => {
                let (stream, addr) = listener.accept()?;
                if !addr.ip().is_loopback() {
                    return Err(AcceptError::NonLocal);
                }
                stream.set_nodelay(true).map_err(AcceptError::Peer)?;
                stream.set_nonblocking(true).map_err(AcceptError::Peer)?;
                OwnedFd::from(stream)
            }
            Self::Unix { listener, .. } => {
                let (stream, _) = listener.accept()?;
                stream.set_nonblocking(true).map_err(AcceptError::Peer)?;
                OwnedFd::from(stream)
            }
        };
        Ok(File::from(fd))
    }
}

impl AsFd for Listener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Tcp(s) => s.as_fd(),
            Self::Unix { listener, .. } => listener.as_fd(),
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // This comparison and unlink are separate operations. Another host
        // process with write access to the directory could still race them.
        if let Self::Unix {
            parent,
            path,
            identity,
            ..
        } = self
            && let Some(name) = path.file_name()
            && let Ok(meta) = statat(&*parent, name, AtFlags::SYMLINK_NOFOLLOW)
            && socket_identity(&meta) == Some(*identity)
        {
            let _ = unlinkat(parent, name, AtFlags::empty());
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    #[test]
    fn direct_selection_only_accepts_exec_transports() -> anyhow::Result<()> {
        for address in ["stdio:", "http://127.0.0.1:8080", "http+unix:./guest.sock"] {
            let endpoint = address.parse::<Endpoint>().map_err(anyhow::Error::msg)?;
            assert!(endpoint.into_direct().is_err());
        }
        let endpoint = "8080".parse::<Endpoint>().map_err(anyhow::Error::msg)?;
        assert!(matches!(endpoint.into_direct()?, DirectEndpoint::Tcp(addr)
            if addr == SocketAddr::from((Ipv4Addr::LOCALHOST, 8080))));
        let path = PathBuf::from("./guest.sock");
        assert!(
            matches!(Endpoint::Unix(path.clone()).into_direct()?, DirectEndpoint::Unix(selected)
            if selected == path)
        );
        Ok(())
    }

    #[test]
    fn internal_control_endpoints_still_require_loopback() {
        let address = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        assert!(matches!(
            DirectEndpoint::Tcp(address).connect(),
            Err(ControlError::Diagnostic(_))
        ));
        for endpoint in [Endpoint::Tcp(address), Endpoint::HttpTcp(address)] {
            assert!(matches!(
                Listener::bind(endpoint),
                Err(ControlError::Diagnostic(_))
            ));
        }
    }

    #[test]
    fn endpoints_are_explicit() -> anyhow::Result<()> {
        let port = Endpoint::Tcp("127.0.0.1:8080".parse()?);
        for text in ["8080", "127.0.0.1:8080", "tcp:127.0.0.1:8080"] {
            assert_eq!(text.parse(), Ok(port.clone()))
        }
        assert_eq!("stdio:".parse(), Ok(Endpoint::Stdio));
        for path in ["./dev.sock", "./8080", "/tmp/guest", "app"] {
            let unix = Endpoint::Unix(path.into());
            assert_eq!(path.parse(), Ok(unix.clone()));
            assert_eq!(format!("unix:{path}").parse(), Ok(unix));
        }
        assert_eq!(
            "http://127.0.0.1:9000".parse(),
            Ok(Endpoint::HttpTcp("127.0.0.1:9000".parse()?))
        );
        assert_eq!(
            "http+unix:./socket".parse(),
            Ok(Endpoint::HttpUnix("./socket".into()))
        );
        for invalid in [
            "",
            "unix:",
            "tcp:",
            "tcp:8080",
            "0",
            "70000",
            "0.0.0.0:80",
            "[::]:8080",
            "http://0.0.0.0:9000",
            "http://127.0.0.1:9000/exec",
            "http://127.0.0.1:0",
            "http+unix:",
        ] {
            assert!(invalid.parse::<Endpoint>().is_err(), "{invalid}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod unix_tests {
    use super::*;
    use std::io::{Read as _, Write as _};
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

    #[test]
    #[ignore = "requires permission to bind and connect to a filesystem Unix socket"]
    fn unix_socket_lifecycle() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("guest.sock");
        let endpoint = Endpoint::Unix(path.clone());
        let listener = Listener::bind(endpoint.clone())?;
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o600);
        assert!(Listener::bind(endpoint.clone()).is_err());
        let mut client = endpoint.clone().into_direct()?.connect()?;
        client.write_all(b"command")?;
        let mut request = [0; 7];
        listener.accept()?.read_exact(&mut request)?;
        assert_eq!(request, *b"command");
        drop(listener);
        assert!(!path.exists());

        let listener = Listener::bind(endpoint.clone())?;
        fs::remove_file(&path)?;
        fs::write(&path, "replacement")?;
        drop(listener);
        assert!(Listener::bind(endpoint).is_err());
        assert_eq!(fs::read(&path)?, b"replacement");

        let parent = directory.path().join("parent");
        let moved = directory.path().join("moved");
        fs::create_dir(&parent)?;
        let path = parent.join("control");
        let listener = Listener::bind(Endpoint::HttpUnix(path.clone()))?;
        fs::rename(&parent, &moved)?;
        fs::create_dir(&parent)?;
        let _other = UnixListener::bind(&path)?;
        drop(listener);
        assert!(!moved.join("control").exists());
        assert!(path.exists());
        Ok(())
    }
}
