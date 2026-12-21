use crate::diagnostic::Trace;
#[cfg(unix)]
use crate::host::HostError;

pub(crate) type ImageResult<T> = Result<T, ImageError>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum ImageError {
    #[cfg(unix)]
    #[error(transparent)]
    Host(HostError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Range(#[from] std::num::TryFromIntError),
    #[error(transparent)]
    Utf8(#[from] std::str::Utf8Error),
    #[error(transparent)]
    Integer(#[from] std::num::ParseIntError),
    #[cfg(unix)]
    #[error(transparent)]
    Os(#[from] rustix::io::Errno),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Diagnostic(#[from] crate::diagnostic::DiagnosticError),
    #[error(transparent)]
    Anyhow(anyhow::Error),
}

impl ImageError {
    pub(crate) fn diagnostic_trace(&self) -> Option<Trace<'_>> {
        match self {
            Self::Diagnostic(e) => Trace::from_diagnostic(e),
            Self::Anyhow(e) => Trace::from_anyhow(e),
            #[cfg(unix)]
            Self::Host(e) => e.diagnostic_trace(),
            #[cfg(unix)]
            Self::Os(_) => None,
            Self::Json(_) | Self::Range(_) | Self::Utf8(_) | Self::Integer(_) | Self::Io(_) => None,
        }
    }
}
