use crate::diagnostic::Required as _;
use crate::diagnostic::ensure;
use crate::host::policy::{StdioHostPolicy, TerminalHostPolicy};
use crate::host::process::{self, Startup};
use crate::host::{HostError, HostResult};
use std::fs::File;
use std::io::IsTerminal as _;
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd, RawFd};
use std::process::Command;

use filedescriptor::OwnedHandle;
use portable_pty::{PtySize, native_pty_system};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Mode, OFlags};
use rustix::io::{Errno, retry_on_intr};
use rustix::termios::{self, OptionalActions, Termios};

// The caller must not probe or change a terminal while explaining a command.
pub(crate) fn use_tty(host_policy: &StdioHostPolicy) -> HostResult<bool> {
    match host_policy.terminal {
        TerminalHostPolicy::DetectShared => Ok(process::stdio_shares_terminal()),
        TerminalHostPolicy::Separate => Ok(false),
        TerminalHostPolicy::Pty { require_tty_input } => {
            ensure!(
                !require_tty_input || io::stdin().is_terminal(),
                "The input device is not a TTY"
            );
            Ok(true)
        }
    }
}

pub(super) struct Terminal {
    master: OwnedHandle,
    size: PtySize,
    pub(super) slave: File,
}

struct MasterFd(RawFd);

impl AsRawFd for MasterFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

impl Terminal {
    pub(super) fn open() -> HostResult<Self> {
        let size = window_size().unwrap_or(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        });
        // portable-pty owns allocation and reports failures as anyhow::Error.
        // The relay uses the duplicated descriptor so ioctl errors retain errno.
        let pair = native_pty_system()
            .openpty(size)
            .map_err(HostError::Anyhow)?;
        let master = pair
            .master
            .as_raw_fd()
            .or_invariant("PTY master has no Unix descriptor")?;
        let master = OwnedHandle::dup(&MasterFd(master))?;
        rustix::fs::fcntl_setfl(&master, OFlags::NONBLOCK)?;
        let path = pair
            .master
            .tty_name()
            .or_invariant("PTY slave has no device path")?;
        let slave = File::from(rustix::fs::open(
            path,
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        // Linux in the guest owns echo, editing, newline conversion and signals.
        let mut modes = termios::tcgetattr(&slave)?;
        modes.make_raw();
        termios::tcsetattr(&slave, OptionalActions::Now, &modes)?;
        Ok(Self {
            master,
            size,
            slave,
        })
    }

    pub(super) fn redirect_output(&self, command: &mut Command) -> io::Result<()> {
        command
            .stdout(self.slave.try_clone()?)
            .stderr(self.slave.try_clone()?);
        Ok(())
    }

    pub(super) fn relay(self, attach_input: bool, mut startup: Option<Startup>) -> HostResult<()> {
        let Self {
            master,
            size: mut last_size,
            slave,
        } = self;
        drop(slave);
        let mut input_open = attach_input && startup.is_none();
        let mut _raw_mode = input_open.then(RawInput::start).transpose()?;
        let stdin = io::stdin();
        let mut output = io::stdout().lock();
        let mut to_guest = [0; 4096];
        let mut to_host = [0; 8192];
        let (mut start, mut end) = (0, 0);
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: 100_000_000,
        };
        loop {
            let mut master_events = PollFlags::IN;
            if start != end {
                master_events |= PollFlags::OUT;
            }
            // Keep draining PTY output, including startup diagnostics.
            // Standard input stays untouched until the image is accepted.
            let source = match &startup {
                Some(wait) => PollFd::new(&wait.notice, PollFlags::IN),
                None => PollFd::new(&stdin, PollFlags::IN),
            };
            let mut inputs = [PollFd::new(&master, master_events), source];
            let count = if startup.is_some() || (input_open && start == end) {
                2
            } else {
                1
            };
            match poll(&mut inputs[..count], Some(&timeout)) {
                Err(Errno::INTR) => continue,
                Ok(_) => {}
                Err(error) => return Err(error.into()),
            }
            if let Some(size) = window_size().filter(|size| *size != last_size) {
                let window = termios::Winsize {
                    ws_row: size.rows,
                    ws_col: size.cols,
                    ws_xpixel: size.pixel_width,
                    ws_ypixel: size.pixel_height,
                };
                match termios::tcsetwinsize(&master, window) {
                    Ok(()) => last_size = size,
                    // A closing slave can still have readable output.
                    Err(Errno::INTR | Errno::AGAIN | Errno::IO) => {}
                    Err(error) => {
                        return Err(HostError::Os(error).context("Resizing the guest PTY"));
                    }
                }
            }
            let [master_ready, input_ready] = inputs.map(|fd| fd.revents());
            let readable = PollFlags::IN | PollFlags::HUP | PollFlags::ERR;
            if count == 2
                && input_ready.intersects(readable)
                && let Some(wait) = startup.take()
            {
                input_open = wait.validated()? && attach_input;
                _raw_mode = input_open.then(RawInput::start).transpose()?;
                continue;
            }
            if master_ready.intersects(readable) {
                match rustix::io::read(&master, &mut to_host) {
                    Ok(0) | Err(Errno::IO) => return Ok(()),
                    Ok(len) => {
                        output.write_all(&to_host[..len])?;
                        output.flush()?;
                    }
                    Err(Errno::AGAIN | Errno::INTR) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            if count == 2 && input_ready.intersects(readable) {
                let len = match rustix::io::read(&stdin, &mut to_guest) {
                    Ok(len) => len,
                    Err(Errno::AGAIN | Errno::INTR) => continue,
                    Err(error) => return Err(error.into()),
                };
                start = 0;
                end = len;
                if len == 0 {
                    input_open = false;
                    // A PTY cannot half-close. Send the default Linux EOF
                    // twice so a partial canonical input line is flushed first.
                    to_guest[..2].fill(4);
                    end = 2;
                }
            }
            if start != end && master_ready.contains(PollFlags::OUT) {
                match rustix::io::write(&master, &to_guest[start..end]) {
                    Ok(written) => start += written,
                    Err(Errno::AGAIN | Errno::INTR) => {}
                    Err(Errno::IO) => {
                        input_open = false;
                        start = end;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }
}

pub(crate) fn window_size() -> Option<PtySize> {
    let size = termios::tcgetwinsize(io::stdout())
        .or_else(|_| termios::tcgetwinsize(io::stdin()))
        .ok()?;
    if size.ws_row == 0 || size.ws_col == 0 {
        return None;
    }
    Some(PtySize {
        rows: size.ws_row,
        cols: size.ws_col,
        pixel_width: size.ws_xpixel,
        pixel_height: size.ws_ypixel,
    })
}

pub(crate) struct RawInput(Option<Termios>);

impl RawInput {
    pub(crate) fn start() -> io::Result<Self> {
        let stdin = io::stdin();
        let original = match retry_on_intr(|| termios::tcgetattr(&stdin)) {
            Ok(termios) => termios,
            Err(Errno::NOTTY) => return Ok(Self(None)),
            Err(error) => return Err(error.into()),
        };
        let mut raw = original.clone();
        raw.make_raw();
        retry_on_intr(|| termios::tcsetattr(&stdin, OptionalActions::Now, &raw))?;
        Ok(Self(Some(original)))
    }
}

impl Drop for RawInput {
    fn drop(&mut self) {
        if let Some(original) = &self.0 {
            let _ =
                retry_on_intr(|| termios::tcsetattr(io::stdin(), OptionalActions::Now, original));
        }
    }
}
