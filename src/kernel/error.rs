use crate::diagnostic::Trace;
use crate::image::ImageError;

pub(crate) type KernelResult<T> = Result<T, KernelError>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum KernelError {
    #[error("Invalid guest init exit report")]
    InitStatus(#[source] std::num::ParseIntError),
    #[error("{context}")]
    Context {
        context: String,
        #[source]
        source: Box<KernelError>,
    },
    #[error(transparent)]
    Boot(crate::guest::memory::EarlyKernelError),
    #[error(transparent)]
    Image(ImageError),
    #[error(transparent)]
    BootData(super::initramfs::BootDataError),
    #[error(transparent)]
    Utf8(std::str::Utf8Error),
    #[error(transparent)]
    Format(std::fmt::Error),
    #[error(transparent)]
    Encode(ciborium::ser::Error<std::io::Error>),
    #[error(transparent)]
    Decode(ciborium::de::Error<std::io::Error>),
    #[error(transparent)]
    Os(rustix::io::Errno),
    #[error(transparent)]
    Memory(#[from] crate::guest::memory::KernelMemoryError),
    #[error(transparent)]
    LauncherClosed(crate::guest::io::LauncherClosed),
    #[error(transparent)]
    Io(std::io::Error),
    #[error("Invalid host thread CPU time")]
    ThreadClock(#[source] std::num::TryFromIntError),
    #[error(transparent)]
    Diagnostic(#[from] crate::diagnostic::DiagnosticError),
    #[error("Unresolved {stage} symbol: {name}")]
    UnresolvedSymbol { stage: &'static str, name: String },
    #[error("Guest page is not mapped at {0:#x}")]
    UnmappedPage(u64),
    #[error("Missing guest rootfs path: {0}")]
    MissingPath(String),
}

impl KernelError {
    #[cold]
    pub(crate) fn context(self, context: impl Into<String>) -> Self {
        Self::Context {
            context: context.into(),
            source: Box::new(self),
        }
    }

    // Only a disconnect on the launcher channel is a hangup. In particular
    // an ordinary I/O reset must still report the original error and context.
    pub(crate) fn is_launcher_closed(&self) -> bool {
        match self {
            Self::LauncherClosed(_) => true,
            Self::Context { source, .. } => source.is_launcher_closed(),
            Self::InitStatus(_)
            | Self::Boot(_)
            | Self::Image(_)
            | Self::BootData(_)
            | Self::Utf8(_)
            | Self::Format(_)
            | Self::Encode(_)
            | Self::Decode(_)
            | Self::Os(_)
            | Self::Memory(_)
            | Self::Io(_)
            | Self::ThreadClock(_)
            | Self::Diagnostic(_)
            | Self::UnresolvedSymbol { .. }
            | Self::UnmappedPage(_)
            | Self::MissingPath(_) => false,
        }
    }

    pub(crate) fn diagnostic_trace(&self) -> Option<Trace<'_>> {
        match self {
            Self::Diagnostic(e) => Trace::from_diagnostic(e),
            Self::Image(e) => e.diagnostic_trace(),
            Self::Context { source, .. } => source.diagnostic_trace(),
            Self::InitStatus(_)
            | Self::Boot(_)
            | Self::BootData(_)
            | Self::Utf8(_)
            | Self::Format(_)
            | Self::Encode(_)
            | Self::Decode(_)
            | Self::Os(_)
            | Self::Memory(_)
            | Self::LauncherClosed(_)
            | Self::Io(_)
            | Self::ThreadClock(_)
            | Self::UnresolvedSymbol { .. }
            | Self::UnmappedPage(_)
            | Self::MissingPath(_) => None,
        }
    }
}
