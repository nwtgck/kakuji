use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::Command;

use anyhow::Context as _;
use filedescriptor::OwnedHandle;
use portable_pty::{MasterPty, PtySize, native_pty_system};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::termios::{self, LocalModes, OptionalActions, SpecialCodeIndex, Termios};

pub(super) struct Terminal {
    master: OwnedHandle,
    pty: Box<dyn MasterPty + Send>,
    pub(super) slave: File,
}

struct MasterFd(RawFd);

impl AsRawFd for MasterFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

impl Terminal {
    pub(super) fn open() -> anyhow::Result<Self> {
        let size = window_size().unwrap_or(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        });
        let pair = native_pty_system().openpty(size)?;
        let master = pair
            .master
            .as_raw_fd()
            .context("PTY master has no Unix descriptor")?;
        let master = OwnedHandle::dup(&MasterFd(master))?;
        rustix::fs::fcntl_setfl(&master, OFlags::NONBLOCK)?;
        let path = pair
            .master
            .tty_name()
            .context("PTY slave has no device path")?;
        let slave = File::from(rustix::fs::open(
            path,
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        Ok(Self {
            master,
            pty: pair.master,
            slave,
        })
    }

    pub(super) fn redirect_output(&self, command: &mut Command) -> io::Result<()> {
        command
            .stdout(self.slave.try_clone()?)
            .stderr(self.slave.try_clone()?);
        Ok(())
    }

    pub(super) fn relay(self, control: &mut UnixStream, attach_input: bool) -> anyhow::Result<()> {
        let Self { master, pty, slave } = self;
        drop(slave);
        let _raw_mode = attach_input.then(RawInput::start).transpose()?;
        let stdin = io::stdin();
        let mut output = io::stdout().lock();
        let mut to_guest = [0; 4096];
        let mut to_host = [0; 8192];
        let (mut start, mut end) = (0, 0);
        let mut input_open = attach_input;
        let mut last_size = pty.get_size()?;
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
                result => {
                    result?;
                }
            }
            if let Some(size) = window_size().filter(|size| *size != last_size) {
                pty.resize(size)?;
                last_size = size;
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
                start = 0;
                end = match rustix::io::read(&stdin, &mut to_guest) {
                    Ok(0) => {
                        input_open = false;
                        let modes = termios::tcgetattr(&master)?;
                        if modes.local_modes.contains(LocalModes::ICANON) {
                            to_guest[..2].fill(modes.special_codes[SpecialCodeIndex::VEOF]);
                            2
                        } else {
                            0
                        }
                    }
                    Ok(len) => {
                        let modes = termios::tcgetattr(&master)?;
                        if modes.local_modes.contains(LocalModes::ISIG) {
                            let signal_keys = [
                                (SpecialCodeIndex::VINTR, 2),
                                (SpecialCodeIndex::VQUIT, 3),
                                (SpecialCodeIndex::VSUSP, 20),
                            ];
                            for &byte in &to_guest[..len] {
                                if let Some((_, signal)) = signal_keys
                                    .iter()
                                    .find(|(key, _)| byte != 0 && byte == modes.special_codes[*key])
                                {
                                    match control.write_all(&[*signal]) {
                                        Ok(()) => {}
                                        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                                            return Ok(());
                                        }
                                        Err(error) => return Err(error.into()),
                                    }
                                }
                            }
                        }
                        len
                    }
                    Err(Errno::AGAIN | Errno::INTR) => 0,
                    Err(error) => return Err(error.into()),
                };
            }
            if start != end && inputs[0].revents().contains(PollFlags::OUT) {
                match rustix::io::write(&master, &to_guest[start..end]) {
                    Ok(written) => start += written,
                    Err(Errno::AGAIN | Errno::INTR) => {}
                    Err(Errno::IO) => return Ok(()),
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
        let original = match termios::tcgetattr(&stdin) {
            Ok(termios) => termios,
            Err(Errno::NOTTY) => return Ok(Self(None)),
            Err(error) => return Err(error.into()),
        };
        let mut raw = original.clone();
        raw.make_raw();
        termios::tcsetattr(&stdin, OptionalActions::Now, &raw)?;
        Ok(Self(Some(original)))
    }
}

impl Drop for RawInput {
    fn drop(&mut self) {
        if let Some(original) = &self.0 {
            let _ = termios::tcsetattr(io::stdin(), OptionalActions::Now, original);
        }
    }
}
