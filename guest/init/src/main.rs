#![forbid(unsafe_code)]

use std::env;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::{self, Command, ExitCode};

fn run_guest() -> io::Result<u8> {
    let mut args = env::args_os().skip(1);
    let program = args
        .next()
        .ok_or_else(|| io::Error::other("Missing guest command"))?;
    let mut control = OpenOptions::new().write(true).open("/dev/hvc1")?;

    let status = match Command::new(program).args(args).status() {
        Ok(status) => status
            .code()
            .or_else(|| status.signal().map(|signal| 128 + signal)),
        Err(error) => {
            eprintln!("Could not start the guest program: {error}");
            Some(127)
        }
    };
    let code = status
        .and_then(|status| u8::try_from(status).ok())
        .ok_or_else(|| io::Error::other("Invalid guest exit status"))?;
    writeln!(control, "{code}")?;
    Ok(code)
}

fn main() -> ExitCode {
    let code = match run_guest() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("Guest init failed: {error}");
            125
        }
    };

    // Linux expects PID 1 to remain alive until the host shuts down the guest.
    if process::id() == 1 {
        loop {
            std::thread::park();
        }
    }
    ExitCode::from(code)
}
