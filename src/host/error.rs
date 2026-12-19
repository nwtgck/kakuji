#[cfg(unix)]
use crate::control::ControlError;
use crate::diagnostic::Trace;

pub(crate) type HostResult<T> = Result<T, HostError>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum HostError {
    #[cfg(unix)]
    #[error("{context}")]
    Context {
        context: crate::diagnostic::DiagnosticError,
        #[source]
        source: Box<HostError>,
    },
    #[cfg(unix)]
    #[error("Locating the per-user Kakuji data directory")]
    MissingDataDirectory,
    #[cfg(unix)]
    #[error("Incorrect worker descriptor count")]
    DescriptorCount,
    #[cfg(unix)]
    #[error(transparent)]
    Control(ControlError),
    #[cfg(unix)]
    #[error(transparent)]
    Descriptor(#[from] filedescriptor::Error),
    #[error(transparent)]
    Range(#[from] std::num::TryFromIntError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[cfg(unix)]
    #[error(transparent)]
    Os(#[from] rustix::io::Errno),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Diagnostic(#[from] crate::diagnostic::DiagnosticError),
    #[cfg(unix)]
    #[error(transparent)]
    Anyhow(anyhow::Error),
}

impl HostError {
    #[cfg(unix)]
    #[cold]
    #[track_caller]
    pub(crate) fn context(self, message: impl Into<String>) -> Self {
        Self::Context {
            context: crate::diagnostic::DiagnosticError::new(message.into()),
            source: Box::new(self),
        }
    }

    pub(crate) fn diagnostic_trace(&self) -> Option<Trace<'_>> {
        match self {
            #[cfg(unix)]
            Self::Anyhow(e) => Trace::from_anyhow(e),
            Self::Diagnostic(e) => Trace::from_diagnostic(e),
            #[cfg(unix)]
            Self::Control(e) => e.diagnostic_trace(),
            #[cfg(unix)]
            Self::Context { context, source } => source
                .diagnostic_trace()
                .or_else(|| Trace::from_diagnostic(context)),
            #[cfg(unix)]
            Self::Descriptor(_)
            | Self::Os(_)
            | Self::MissingDataDirectory
            | Self::DescriptorCount => None,
            Self::Range(_) | Self::Json(_) | Self::Io(_) => None,
        }
    }
}
