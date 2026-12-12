use std::fs::File;
use std::io;

use rustix::fs::fstat;
use rustix::io::fcntl_dupfd_cloexec;
use rustix::stdio::{dup2_stderr, dup2_stdout};

/// Call once in the CLI before starting any threads or child processes.
/// Only the returned file may carry the binary stream. An accidental print
/// goes to diagnostics, and spawned programs cannot inherit the writer.
pub(super) fn reserve_stdout() -> io::Result<File> {
    let output = File::from(fcntl_dupfd_cloexec(io::stdout(), 3)?);
    let out = fstat(&output)?;
    let err = fstat(io::stderr())?;
    if (out.st_dev, out.st_ino) == (err.st_dev, err.st_ino) {
        // With 2>&1 there is no separate destination for diagnostics.
        dup2_stderr(File::options().write(true).open("/dev/null")?)?;
    }
    dup2_stdout(io::stderr())?;
    Ok(output)
}
