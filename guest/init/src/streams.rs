//! Keep single-open virtio ports in PID 1. Applications can reopen ordinary
//! Linux pipes via /dev/stdin, /dev/stdout and /dev/stderr.
use super::{device, stream_modes as mode};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{OFlags, fcntl_setfl};
use rustix::io::{Errno, ioctl_fionread};
use rustix::process::{Pid, PidfdFlags, WaitOptions, pidfd_open};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;

// Open the synthetic stdin entry before devtmpfs covers it. The child's
// root has its own /dev/stdin symlink to the Linux file descriptor.
pub(super) fn regular_input() -> io::Result<Option<File>> {
    use rustix::mount::{MountFlags as Flags, mount};
    let data = match fs::read("/stdin") {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let [readable @ 0..=1, position @ ..] = &data[..] else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    let position = u64::from_le_bytes(
        position
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?,
    );
    mount(
        "shares",
        "/dev",
        "virtiofs",
        Flags::NODEV | Flags::NOSUID,
        None,
    )?;
    let mut file = OpenOptions::new()
        .read(*readable == 1)
        .write(*readable == 0)
        .open("/dev/stdin")?;
    file.seek(SeekFrom::Start(position))?;
    Ok(Some(file))
}

// Linux performs access checks and generates SIGPIPE on the actual guest
// descriptors. These endpoints grant no access to host devices.
fn output(kind: u8) -> io::Result<Stdio> {
    match kind {
        mode::PIPE => Ok(Stdio::piped()),
        mode::READ_ONLY => Ok(File::open("/dev/null")?.into()),
        mode::FULL => Ok(OpenOptions::new().write(true).open("/dev/full")?.into()),
        mode::CLOSED => {
            let (reader, writer) = io::pipe()?;
            drop(reader);
            Ok(writer.into())
        }
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

pub(super) fn launch(input: Option<&File>, gui: bool) -> io::Result<Child> {
    let mut launch = Command::new("/init");
    launch.arg("launch").env_clear();
    if gui {
        launch.arg("display");
    }
    let mut streams = [0; 3];
    File::open("/launch")?.read_exact(&mut streams)?;
    if streams != mode::TTY {
        // PID 1 keeps the same open file description so it can report the
        // final Linux offset even if the application closes or replaces fd 0.
        let stdin = match (streams[0], input) {
            (mode::PIPE, Some(file)) => Stdio::from(file.try_clone()?),
            (mode::PIPE, None) => Stdio::piped(),
            (mode::WRITE_ONLY, None) => OpenOptions::new().write(true).open("/dev/null")?.into(),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        launch
            .stdin(stdin)
            .stdout(output(streams[1])?)
            .stderr(output(streams[2])?);
    }
    launch.spawn()
}

// PID 1 reaps the launcher, any display process and orphaned descendants.
// Only the launcher's status determines the guest result.
// Control commands have their own parent and waiter in the launcher.
fn reap_until_exit(launcher: Pid) -> io::Result<ExitStatus> {
    loop {
        match rustix::process::wait(WaitOptions::empty()) {
            Ok(Some((pid, status))) => {
                if pid == launcher && (status.exited() || status.signaled()) {
                    return Ok(ExitStatus::from_raw(status.as_raw()));
                }
            }
            Ok(None) | Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

pub(super) fn wait(mut app: Child, build: bool) -> io::Result<ExitStatus> {
    let launcher = Pid::from_child(&app);
    if app.stdin.is_none() && app.stdout.is_none() && app.stderr.is_none() {
        return reap_until_exit(launcher);
    }
    let exit = pidfd_open(launcher, PidfdFlags::empty())?;
    // A guest can exit without consuming stdin or waiting for EOF.
    if let Some(mut input) = app.stdin.take() {
        let mut source = device("/dev/vport0p0", true, false)?;
        thread::Builder::new().name("stdin".into()).spawn(move || {
            let _ = io::copy(&mut source, &mut input);
        })?;
    }

    // Either pipe can block independently. Keep the waiter available even
    // if a descendant keeps both pipes open without writing to them.
    thread::scope(|scope| {
        let errors = if let Some(pipe) = app.stderr.take() {
            let stderr = File::from(rustix::io::dup(rustix::stdio::stderr())?);
            Some(
                thread::Builder::new()
                    .name("stderr".into())
                    .spawn_scoped(scope, || forward(pipe, stderr, &exit))?,
            )
        } else {
            None
        };
        let output = if let Some(pipe) = app.stdout.take() {
            // The builder reserves the stdout port for a binary layer. RUN
            // still sees independent stdout/stderr pipes, both sent to logs.
            let stdout = if build {
                File::from(rustix::io::dup(rustix::stdio::stderr())?)
            } else {
                device("/dev/vport0p1", false, true)?
            };
            Some(
                thread::Builder::new()
                    .name("stdout".into())
                    .spawn_scoped(scope, || forward(pipe, stdout, &exit))?,
            )
        } else {
            None
        };
        let status = reap_until_exit(launcher);
        for relay in [output, errors].into_iter().flatten() {
            relay
                .join()
                .map_err(|_| io::Error::other("Guest output relay panicked"))??;
        }
        status
    })
}

fn forward(mut pipe: impl Read + AsFd, mut port: File, exit: &impl AsFd) -> io::Result<()> {
    fcntl_setfl(&pipe, OFlags::NONBLOCK)?;
    // A blocking virtio-console write waits for the host to reconnect.
    // An inherited pipe is gone permanently when its reader exits.
    fcntl_setfl(&port, OFlags::NONBLOCK)?;
    let mut buffer = [0; 16384];
    loop {
        let mut fds = [
            PollFd::new(&pipe, PollFlags::IN),
            PollFd::new(exit, PollFlags::IN),
            PollFd::new(&port, PollFlags::empty()),
        ];
        match poll(&mut fds, None) {
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        if fds[2].revents().intersects(PollFlags::HUP | PollFlags::ERR) {
            return Ok(());
        }
        // Descendants may still have the pipe open. At exit, drain just the
        // bytes already buffered, even if a background process keeps writing.
        let exiting = !fds[1].revents().is_empty();
        let mut remaining = if exiting {
            ioctl_fionread(&pipe)? as usize
        } else {
            buffer.len()
        };
        while remaining > 0 {
            let limit = remaining.min(buffer.len());
            match pipe.read(&mut buffer[..limit]) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    if !deliver(&mut port, &buffer[..n])? {
                        return Ok(());
                    }
                    if !exiting {
                        break;
                    }
                    remaining -= n;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        if exiting {
            return Ok(());
        }
    }
}

fn deliver(port: &mut File, mut bytes: &[u8]) -> io::Result<bool> {
    while !bytes.is_empty() {
        match port.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let mut fds = [PollFd::new(&*port, PollFlags::OUT)];
                match poll(&mut fds, None) {
                    Err(Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                    Ok(_) if fds[0].revents().intersects(PollFlags::HUP | PollFlags::ERR) => {
                        return Ok(false);
                    }
                    Ok(_) => {}
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}
