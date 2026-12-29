//! Supply a guest-local Wayland display without installing anything into
//! the image. PID 1 keeps the compositor outside the application's root.
mod viewer;

use crate::bridge::GuiChannel;
use crate::display_env;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{UCred, sockopt::socket_peercred};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, chown};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

const COMPOSITOR: &str = "/wlandr";
const LINK_TIMEOUT: Timespec = Timespec {
    tv_sec: 10,
    tv_nsec: 0,
};

pub(super) struct Display {
    launcher: UnixListener,
    channel: GuiChannel,
}

// The launcher resolves the image's USER after switching roots. This socket
// lives in the guest network namespace and works on both sides of the switch.
fn rendezvous() -> io::Result<SocketAddr> {
    SocketAddr::from_abstract_name(b"kakuji-display-init")
}

pub(super) fn prepare() -> io::Result<Option<Display>> {
    if !Path::new(COMPOSITOR).try_exists()? {
        return Ok(None);
    }
    let stream = crate::device("/dev/vport0p4", true, true)?;
    rustix::fs::fcntl_setfl(&stream, rustix::fs::OFlags::NONBLOCK)?;
    Ok(Some(Display {
        launcher: UnixListener::bind_addr(&rendezvous()?)?,
        channel: stream.into(),
    }))
}

// Called by the launcher after applying the application's UID and GID.
// The parent sends the acknowledgement only after Wayland is listening.
pub(super) fn wait_ready() -> io::Result<()> {
    let mut socket = UnixStream::connect_addr(&rendezvous()?)?;
    let mut ready = [0];
    socket.read_exact(&mut ready)?;
    if ready != [1] {
        return Err(io::Error::other("Guest display did not start"));
    }
    Ok(())
}

impl Display {
    pub(super) fn serve(self, launcher: Pid) -> io::Result<()> {
        let startup = ChildLink::new(self.launcher, launcher)?;
        let Some((mut ack, user)) = startup.accept(None)? else {
            // The launcher already reported its own setup failure.
            return Ok(());
        };
        drop(startup);
        let compositor = start_compositor(user)?;
        // In session mode the compositor creates its Wayland socket, then
        // connects the viewer link, even if no browser has connected yet.
        let mut initial = Some(compositor.viewer()?);
        if !fs::symlink_metadata(display_env::socket_path())?
            .file_type()
            .is_socket()
        {
            return Err(io::Error::other("Missing guest Wayland socket"));
        }
        ack.write_all(&[1])?;
        drop(ack);
        viewer::serve(self.channel, || match initial.take() {
            Some(stream) => Ok(stream),
            None => compositor.viewer(),
        })
    }
}

fn start_compositor(user: UCred) -> io::Result<ChildLink> {
    let uid = user.uid.as_raw();
    let gid = user.gid.as_raw();
    grant_playback(uid, gid)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(display_env::RUNTIME_DIR)?;
    chown(display_env::RUNTIME_DIR, Some(uid), Some(gid))?;
    // Only the public Wayland socket lives on the guest devtmpfs. The
    // viewer transport stays in the initramfs and consumes no guest port.
    let link = UnixListener::bind("/viewer")?;
    chown("/viewer", Some(uid), Some(gid))?;
    // PID 1 reaps this child along with orphaned guest processes.
    let child = Command::new(COMPOSITOR)
        .args(["--profile", "session", "--display", display_env::NAME])
        .args([
            "--link",
            "unix:/viewer",
            "--buffers",
            "copy",
            "--xwayland",
            "off",
        ])
        .env_clear()
        .env("XDG_RUNTIME_DIR", display_env::RUNTIME_DIR)
        .uid(uid)
        .gid(gid)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    ChildLink::new(link, Pid::from_child(&child))
}

fn grant_playback(uid: u32, gid: u32) -> io::Result<()> {
    // The guest's devtmpfs creates ALSA nodes with mode 0600. Hand only the
    // playback device and its card control to the session owner before any
    // application runs. A guest without a sound card can still display apps.
    for path in ["/dev/snd/pcmC0D0p", "/dev/snd/controlC0"] {
        match std::os::unix::fs::lchown(path, Some(uid), Some(gid)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

struct ChildLink {
    listener: UnixListener,
    pid: Pid,
    exit: OwnedFd,
}

impl ChildLink {
    fn new(listener: UnixListener, pid: Pid) -> io::Result<Self> {
        let exit = pidfd_open(pid, PidfdFlags::empty())?;
        Ok(Self {
            listener,
            pid,
            exit,
        })
    }

    fn viewer(&self) -> io::Result<UnixStream> {
        match self.accept(Some(&LINK_TIMEOUT))? {
            Some((stream, _)) => Ok(stream),
            None => Err(io::Error::other("Guest compositor exited")),
        }
    }

    // Keep the pidfd for all reconnects. A different process cannot take
    // over the link by obtaining the same PID after the child is reaped.
    fn accept(&self, timeout: Option<&Timespec>) -> io::Result<Option<(UnixStream, UCred)>> {
        let mut fds = [
            PollFd::new(&self.listener, PollFlags::IN),
            PollFd::new(&self.exit, PollFlags::IN),
        ];
        loop {
            match poll(&mut fds, timeout) {
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(_) if !fds[1].revents().is_empty() => return Ok(None),
                Ok(_) => break,
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        let (socket, _) = self.listener.accept()?;
        let user = socket_peercred(&socket)?;
        if user.pid != self.pid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Some((socket, user)))
    }
}
