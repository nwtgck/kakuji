mod error;

pub use error::DiagnosticError;
#[cfg(unix)]
pub(crate) use error::Required;
pub(crate) use error::{bail, ensure};

// Transparent errors skip their wrapper in the source chain. Keep the original trace.
pub(crate) struct Trace<'a> {
    pub(crate) location: Option<&'static std::panic::Location<'static>>,
    pub(crate) frames: &'a std::backtrace::Backtrace,
}

impl<'a> Trace<'a> {
    pub(crate) fn from_anyhow(error: &'a anyhow::Error) -> Option<Self> {
        let frames = error.backtrace();
        (frames.status() == std::backtrace::BacktraceStatus::Captured).then_some(Self {
            location: None,
            frames,
        })
    }

    pub(crate) fn from_diagnostic(error: &'a DiagnosticError) -> Option<Self> {
        Some(Self {
            location: Some(error.location),
            frames: error.trace.as_deref()?,
        })
    }
}
