//! A PTY and its controlling session belong to the guest Linux kernel.
use super::protocol::Size;
use rustix::fs::{OFlags, fcntl_setfl};
use rustix::io::{Errno, fcntl_dupfd_cloexec};
use rustix::process::{ioctl_tiocsctty, setsid};
use rustix::pty::{OpenptFlags, grantpt, ioctl_tiocgptpeer, openpt, unlockpt};
use rustix::stdio::{dup2_stderr, stderr, stdin, stdout};
use rustix::termios::{LocalModes, SpecialCodeIndex, Winsize, tcgetattr, tcsetwinsize};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitCode, Stdio};

pub(crate) const HELPER: &str = "exec-terminal";

// Run the fresh helper image as the initial guest user. Taking control of
// the slave requires a new session in the child, before exec of the command.
// Keep an error pipe open until Linux successfully replaces this helper.
pub(crate) fn enter(mut argv: impl Iterator<Item = OsString>) -> ExitCode {
    let error = || -> io::Result<()> {
        let program = argv.next().ok_or_else(super::protocol::invalid)?;
        setsid()?;
        ioctl_tiocsctty(stdin())?;
        dup2_stderr(stdout())?;
        Err(Command::new(program).args(argv).exec())
    };
    let Ok(report) = fcntl_dupfd_cloexec(stderr(), 3) else {
        let _ = rustix::io::write(stderr(), &Errno::MFILE.raw_os_error().to_ne_bytes());
        return ExitCode::from(125);
    };
    if let Err(e) = error() {
        let code = e.raw_os_error().unwrap_or(Errno::IO.raw_os_error());
        let _ = File::from(report).write_all(&code.to_ne_bytes());
    }
    ExitCode::from(125)
}

pub(super) struct Terminal {
    pub(super) master: File,
    // A canonical EOF may need to be retried when the line discipline is full.
    eof: Option<(u8, usize)>,
}

impl Terminal {
    pub(super) fn spawn(command: &mut Command, size: Size) -> io::Result<(Self, Child)> {
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        let master = openpt(flags)?;
        grantpt(&master)?;
        unlockpt(&master)?;
        let slave = ioctl_tiocgptpeer(&master, flags)?;
        fcntl_setfl(&master, OFlags::NONBLOCK)?;
        let terminal = Self {
            master: master.into(),
            eof: None,
        };
        terminal.resize(size)?;
        let mut child = command
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave))
            .stderr(Stdio::piped())
            .spawn()?;
        let mut result = || -> io::Result<()> {
            let mut status = Vec::new();
            child
                .stderr
                .take()
                .ok_or_else(super::protocol::invalid)?
                .take(4)
                .read_to_end(&mut status)?;
            if !status.is_empty() {
                let errno = i32::from_ne_bytes(super::protocol::fixed(&status)?);
                return Err(io::Error::from_raw_os_error(errno));
            }
            Ok(())
        };
        if let Err(error) = result() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok((terminal, child))
    }

    pub(super) fn resize(&self, size: Size) -> io::Result<()> {
        tcsetwinsize(
            &self.master,
            Winsize {
                ws_row: size.rows,
                ws_col: size.cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
        )?;
        Ok(())
    }

    // PTYs have no input half-close. In canonical mode deliver the active
    // EOF character twice to flush any partial line and finish the next read.
    pub(super) fn finish_input(&mut self) -> bool {
        if self.eof.is_none() {
            let Ok(mode) = tcgetattr(&self.master) else {
                return true;
            };
            let eof = mode.special_codes[SpecialCodeIndex::VEOF];
            if !mode.local_modes.contains(LocalModes::ICANON) || eof == 0 {
                return true;
            }
            self.eof = Some((eof, 2));
        }
        let Some((byte, left)) = self.eof else {
            return true;
        };
        match self.master.write(&[byte; 2][..left]) {
            Ok(n) if n < left => {
                self.eof = Some((byte, left - n));
                false
            }
            Err(e) if super::retry(&e) => false,
            _ => true,
        }
    }
}
