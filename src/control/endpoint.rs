use crate::control::{ControlError, ControlResult};
use crate::host::unix::{BoundUnixListener, UnixSocketAddress, abstract_address, verify_user};
use std::ffi::OsStr;
use std::fs::File;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Endpoint {
    Stdio,
    Unix(UnixSocketAddress),
    Tcp(SocketAddr),
    HttpTcp(SocketAddr),
    HttpUnix(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DirectEndpoint {
    Unix(UnixSocketAddress),
    Tcp(SocketAddr),
}

impl DirectEndpoint {
    pub(crate) fn check_tcp(address: SocketAddr) -> Result<(), &'static str> {
        if !address.ip().is_loopback() || address.port() == 0 {
            return Err("Use a loopback IP address and a port between 1 and 65535 for control");
        }
        Ok(())
    }

    pub(crate) fn tcp(address: SocketAddr) -> Result<Self, &'static str> {
        Self::check_tcp(address).map(|()| Self::Tcp(address))
    }

    pub(crate) fn connect(self) -> ControlResult<File> {
        Ok(File::from(match self {
            Self::Unix(UnixSocketAddress::Abstract(name)) => {
                let address = abstract_address(&name)?;
                let stream = UnixStream::connect_addr(&address).map_err(|e| {
                    ControlError::Connect(format!("@{:?}", OsStr::from_bytes(&name)), e)
                })?;
                verify_user(&stream)?;
                stream.into()
            }
            Self::Unix(UnixSocketAddress::Path(path)) => OwnedFd::from(
                UnixStream::connect(&path)
                    .map_err(|e| ControlError::Connect(path.display().to_string(), e))?,
            ),
            Self::Tcp(address) => {
                // Internal callers can construct a peer without parsing CLI text.
                if let Err(message) = Self::check_tcp(address) {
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
    Unix(BoundUnixListener),
    Abstract(UnixListener),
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
            Endpoint::Unix(UnixSocketAddress::Abstract(name)) => {
                let address = abstract_address(&name)?;
                let listener = UnixListener::bind_addr(&address).map_err(|e| {
                    ControlError::BindAbstract(format!("@{:?}", OsStr::from_bytes(&name)), e)
                })?;
                listener.set_nonblocking(true)?;
                Self::Abstract(listener)
            }
            Endpoint::Unix(UnixSocketAddress::Path(path)) | Endpoint::HttpUnix(path) => Self::Unix(
                BoundUnixListener::bind(&path).map_err(|e| ControlError::BindUnix(path, e))?,
            ),
            Endpoint::Stdio => crate::diagnostic::bail!("stdio: does not create a listener"),
        };
        if let Self::Tcp(listener) = &result {
            listener.set_nonblocking(true)?;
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
            Self::Abstract(listener) => {
                let (stream, _) = listener.accept()?;
                verify_user(&stream).map_err(AcceptError::Peer)?;
                stream.set_nonblocking(true)?;
                OwnedFd::from(stream)
            }
            Self::Unix(listener) => {
                let stream = listener.accept()?;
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
            Self::Unix(listener) => listener.as_fd(),
            Self::Abstract(listener) => listener.as_fd(),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::net::Ipv4Addr;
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
}

#[cfg(test)]
mod unix_tests {
    use super::*;
    use std::fs;
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixListener;

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires permission to bind and connect to an abstract Unix socket"]
    fn abstract_control_has_no_file_and_accepts_the_same_user() -> anyhow::Result<()> {
        let name = format!("kakuji-abstract-{}", std::process::id()).into_bytes();
        let address = UnixSocketAddress::Abstract(name);
        let listener = Listener::bind(Endpoint::Unix(address.clone()))?;
        assert!(Listener::bind(Endpoint::Unix(address.clone())).is_err());
        let mut client = DirectEndpoint::Unix(address.clone()).connect()?;
        client.write_all(b"command")?;
        let mut request = [0; 7];
        listener.accept()?.read_exact(&mut request)?;
        assert_eq!(request, *b"command");
        drop(listener);
        drop(client);
        // The address is reusable immediately without unlinking a file.
        drop(Listener::bind(Endpoint::Unix(address))?);
        Ok(())
    }

    #[test]
    #[ignore = "requires permission to bind and connect to a filesystem Unix socket"]
    fn unix_socket_lifecycle() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("guest.sock");
        let endpoint = Endpoint::Unix(UnixSocketAddress::Path(path.clone()));
        let listener = Listener::bind(endpoint.clone())?;
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o600);
        assert!(Listener::bind(endpoint.clone()).is_err());
        let mut client = DirectEndpoint::Unix(UnixSocketAddress::Path(path.clone())).connect()?;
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
