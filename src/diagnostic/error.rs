use std::backtrace::{Backtrace, BacktraceStatus};
use std::panic::Location;

// Remember the source location even when a worker cannot resolve symbols.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct DiagnosticError {
    message: String,
    pub(crate) location: &'static Location<'static>,
    pub(crate) trace: Option<Box<Backtrace>>,
}

impl DiagnosticError {
    #[cold]
    #[track_caller]
    pub(crate) fn new(message: String) -> Self {
        let trace = Backtrace::capture();
        Self {
            message,
            location: Location::caller(),
            trace: (trace.status() == BacktraceStatus::Captured).then(|| Box::new(trace)),
        }
    }
}

// Only for internal state that must exist by construction. A missing
// guest resource belongs to the guest's normal error path. Accepting
// only Option here prevents erasing the cause of a failed Result.
#[cfg(unix)]
pub(crate) trait Required<T> {
    #[track_caller]
    fn or_invariant(self, message: &'static str) -> Result<T, DiagnosticError>;
}

#[cfg(unix)]
impl<T> Required<T> for Option<T> {
    #[track_caller]
    fn or_invariant(self, message: &'static str) -> Result<T, DiagnosticError> {
        match self {
            Some(value) => Ok(value),
            None => Err(DiagnosticError::new(message.into())),
        }
    }
}

// Only accept literal format strings so typed errors cannot be passed
// through these macros by accident.
macro_rules! bail {
    ($message:literal $($args:tt)*) => {
        return Err($crate::diagnostic::DiagnosticError::new(format!($message $($args)*)).into())
    };
}

macro_rules! ensure {
    ($condition:expr, $message:literal $($args:tt)*) => {
        if !$condition {
            $crate::diagnostic::bail!($message $($args)*);
        }
    };
}

pub(crate) use {bail, ensure};
