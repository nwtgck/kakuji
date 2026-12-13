use crate::diagnostic::Required as _;
use crate::host::{HostError, HostResult};
use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::Command;

use filedescriptor::OwnedHandle;
use portable_pty::{PtySize, native_pty_system};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Mode, OFlags};
use rustix::io::{Errno, retry_on_intr};
use rustix::termios::{self, LocalModes, OptionalActions, SpecialCodeIndex, Termios};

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

    pub(super) fn relay(self, control: &mut UnixStream, attach_input: bool) -> HostResult<()> {
        let Self {
            master,
            size: mut last_size,
            slave,
        } = self;
        drop(slave);
        let _raw_mode = attach_input.then(RawInput::start).transpose()?;
        let stdin = io::stdin();
        let mut output = io::stdout().lock();
        let mut to_guest = [0; 4096];
        let mut to_host = [0; 8192];
        let (mut start, mut end) = (0, 0);
        let mut input_open = attach_input;
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: 100_000_000,
        };
        loop {
            let mut master_events = PollFlags::IN;
            if start != end {
                master_events |= PollFlags::OUT;
            }
            let mut inputs = [
                PollFd::new(&master, master_events),
                PollFd::new(&stdin, PollFlags::IN),
            ];
            let count = if input_open && start == end { 2 } else { 1 };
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
            if inputs[0]
                .revents()
                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
            {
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
            if count == 2
                && inputs[1]
                    .revents()
                    .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
            {
                let len = match rustix::io::read(&stdin, &mut to_guest) {
                    Ok(len) => len,
                    Err(Errno::AGAIN | Errno::INTR) => continue,
                    Err(error) => return Err(error.into()),
                };
                let modes = match retry_on_intr(|| termios::tcgetattr(&master)) {
                    Ok(modes) => modes,
                    Err(Errno::IO) => {
                        input_open = false;
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                start = 0;
                end = len;
                if len == 0 {
                    input_open = false;
                    if modes.local_modes.contains(LocalModes::ICANON) {
                        to_guest[..2].fill(modes.special_codes[SpecialCodeIndex::VEOF]);
                        end = 2;
                    }
                } else if modes.local_modes.contains(LocalModes::ISIG) {
                    match forward_signals(control, &modes, &to_guest[..len]) {
                        Ok(()) => {}
                        Err(error) => match error.kind() {
                            // Guest input is gone. Drain any remaining PTY output.
                            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => {
                                input_open = false;
                                end = 0;
                            }
                            _ => return Err(error.into()),
                        },
                    }
                }
            }
            if start != end && inputs[0].revents().contains(PollFlags::OUT) {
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

fn forward_signals(control: &mut UnixStream, modes: &Termios, input: &[u8]) -> io::Result<()> {
    let signal_keys = [
        (SpecialCodeIndex::VINTR, 2),
        (SpecialCodeIndex::VQUIT, 3),
        (SpecialCodeIndex::VSUSP, 20),
    ];
    for &byte in input {
        if let Some((_, signal)) = signal_keys
            .iter()
            .find(|(key, _)| byte != 0 && byte == modes.special_codes[*key])
        {
            control.write_all(&[*signal])?;
        }
    }
    Ok(())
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
