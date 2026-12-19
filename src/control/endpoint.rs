use crate::control::{ControlError, ControlResult};
use std::fs::{self, File};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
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

impl Endpoint {
    pub(crate) fn connect(&self) -> ControlResult<File> {
        Ok(File::from(match self {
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
            Self::Unix(path) => OwnedFd::from(
                UnixStream::connect(path)
                    .map_err(|e| ControlError::Connect(path.display().to_string(), e))?,
            ),
            Self::Tcp(address) => {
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

impl Listener {
    pub(super) fn bind(endpoint: Endpoint) -> ControlResult<Self> {
        match endpoint {
            Endpoint::Tcp(address) | Endpoint::HttpTcp(address) => {
                let listener =
                    TcpListener::bind(address).map_err(|e| ControlError::BindTcp(address, e))?;
                listener.set_nonblocking(true)?;
                Ok(Self::Tcp(listener))
            }
            Endpoint::Unix(path) | Endpoint::HttpUnix(path) => {
                // Do not remove an existing file, even if it looks like a stale socket.
                let listener = UnixListener::bind(&path)
                    .map_err(|e| ControlError::BindUnix(path.clone(), e))?;
                let metadata = fs::symlink_metadata(&path)?;
                let result = Self::Unix {
                    listener,
                    path: path.clone(),
                    identity: (metadata.dev(), metadata.ino()),
                };
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
                if let Self::Unix { listener, .. } = &result {
                    listener.set_nonblocking(true)?
                }
                Ok(result)
            }
            Endpoint::Stdio => crate::diagnostic::bail!("stdio: does not create a listener"),
        }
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
        if let Self::Unix { path, identity, .. } = self
            && let Ok(meta) = fs::symlink_metadata(&*path)
            && (meta.dev(), meta.ino()) == *identity
        {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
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

    #[test]
    #[ignore = "requires permission to bind and connect to a filesystem Unix socket"]
    fn unix_socket_lifecycle() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("guest.sock");
        let endpoint = Endpoint::Unix(path.clone());
        let listener = Listener::bind(endpoint.clone())?;
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o600);
        assert!(Listener::bind(endpoint.clone()).is_err());
        let mut client = endpoint.connect()?;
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
        Ok(())
    }
}
