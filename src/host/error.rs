use crate::control::ControlError;
use crate::diagnostic::Trace;

pub(crate) type HostResult<T> = Result<T, HostError>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum HostError {
    #[error("{context}")]
    Context {
        context: crate::diagnostic::DiagnosticError,
        #[source]
        source: Box<HostError>,
    },
    #[error("Locating the per-user Kakuji data directory")]
    MissingDataDirectory,
    #[error("Incorrect worker descriptor count")]
    DescriptorCount,
    #[error(transparent)]
    Control(ControlError),
    #[error("Starting a parallel CPU worker")]
    StartWorker(#[source] std::io::Error),
    #[error(transparent)]
    Descriptor(#[from] filedescriptor::Error),
    #[error(transparent)]
    Range(#[from] std::num::TryFromIntError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Os(#[from] rustix::io::Errno),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Diagnostic(#[from] crate::diagnostic::DiagnosticError),
    #[error(transparent)]
    Anyhow(anyhow::Error),
}

impl HostError {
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
            Self::Anyhow(e) => Trace::from_anyhow(e),
            Self::Diagnostic(e) => Trace::from_diagnostic(e),
            Self::Control(e) => e.diagnostic_trace(),
            Self::Context { context, source } => source
                .diagnostic_trace()
                .or_else(|| Trace::from_diagnostic(context)),
            Self::MissingDataDirectory
            | Self::DescriptorCount
            | Self::StartWorker(_)
            | Self::Descriptor(_)
            | Self::Range(_)
            | Self::Json(_)
            | Self::Os(_)
            | Self::Io(_) => None,
        }
    }
}
