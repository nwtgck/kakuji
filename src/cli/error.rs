#[cfg(unix)]
use crate::control::ControlError;
use crate::diagnostic::Trace;
use crate::host::HostError;
use crate::image::ImageError;
use crate::machine::MachineError;

pub(crate) type CliResult<T> = Result<T, CliError>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum CliError {
    #[error(transparent)]
    Host(#[from] HostError),
    #[cfg(unix)]
    #[error(transparent)]
    Control(#[from] ControlError),
    #[error(transparent)]
    Image(#[from] ImageError),
    #[error(transparent)]
    Machine(#[from] MachineError),
    #[error(transparent)]
    Range(#[from] std::num::TryFromIntError),
    #[cfg(unix)]
    #[error(transparent)]
    Os(#[from] rustix::io::Errno),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[cfg(unix)]
    #[error(transparent)]
    InvalidContainerImage(clap::Error),
    #[error("Writing the host access report")]
    PolicyOutput(#[source] std::io::Error),
    #[error(transparent)]
    Diagnostic(#[from] crate::diagnostic::DiagnosticError),
    #[cfg(unix)]
    #[error(transparent)]
    Anyhow(anyhow::Error),
}

impl CliError {
    fn diagnostic_trace(&self) -> Option<Trace<'_>> {
        match self {
            Self::Diagnostic(e) => Trace::from_diagnostic(e),
            #[cfg(unix)]
            Self::Anyhow(e) => Trace::from_anyhow(e),
            Self::Machine(_) => None,
            Self::Host(e) => e.diagnostic_trace(),
            Self::Image(e) => e.diagnostic_trace(),
            #[cfg(unix)]
            Self::Control(e) => e.diagnostic_trace(),
            #[cfg(unix)]
            Self::Os(_) | Self::InvalidContainerImage(_) => None,
            Self::Range(_) | Self::Io(_) | Self::PolicyOutput(_) => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct CliFailure(#[from] pub(crate) CliError);

impl CliFailure {
    pub fn write_report(&self, mut writer: impl std::io::Write) -> std::io::Result<()> {
        use std::error::Error as _;

        write!(writer, "kakuji: {self}")?;
        let mut source = self.source();
        while let Some(cause) = source {
            write!(writer, ": {cause}")?;
            source = cause.source();
        }
        writeln!(writer)?;
        if let Some(trace) = self.0.diagnostic_trace() {
            if let Some(location) = trace.location {
                writeln!(writer, "Failure at {location}")?;
            }
            writeln!(writer, "Stack backtrace:\n{}", trace.frames)?;
        }
        Ok(())
    }
}
