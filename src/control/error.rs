use crate::diagnostic::Trace;

pub(crate) type ControlResult<T> = Result<T, ControlError>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum ControlError {
    #[error("Connecting to {0}")]
    Connect(String, #[source] std::io::Error),
    #[error("Opening control listener on {0}")]
    BindTcp(std::net::SocketAddr, #[source] std::io::Error),
    #[error("Opening control socket {0}")]
    BindUnix(std::path::PathBuf, #[source] std::io::Error),
    #[error("Opening abstract control socket {0}")]
    BindAbstract(String, #[source] std::io::Error),
    #[error("Starting control service")]
    StartService(#[source] std::io::Error),
    #[error("Unknown control method {0:?}. Run kakuji control spec for a list.")]
    UnknownMethod(String),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Format(#[from] std::fmt::Error),
    #[error(transparent)]
    Encode(#[from] serde::de::value::Error),
    #[error(transparent)]
    Os(#[from] rustix::io::Errno),
    #[error(transparent)]
    Request(crate::control::wire::RequestError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Diagnostic(#[from] crate::diagnostic::DiagnosticError),
}

impl ControlError {
    pub(crate) fn diagnostic_trace(&self) -> Option<Trace<'_>> {
        match self {
            Self::Diagnostic(e) => Trace::from_diagnostic(e),
            Self::Connect(_, _)
            | Self::BindTcp(_, _)
            | Self::BindUnix(_, _)
            | Self::BindAbstract(_, _)
            | Self::StartService(_)
            | Self::UnknownMethod(_)
            | Self::Json(_)
            | Self::Format(_)
            | Self::Encode(_)
            | Self::Os(_)
            | Self::Request(_)
            | Self::Io(_) => None,
        }
    }
}
