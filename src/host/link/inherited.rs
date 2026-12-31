//! Take ownership of dedicated inherited descriptors in the single-threaded
//! launcher before opening any other resources or starting helpers. The guest
//! receives only its own NIC channels.
use crate::host::policy::links::{
    LinkHostPolicy, LinkSocketHostPolicy, LinksHostPolicy, PipeHostPolicy,
};
use nix::fcntl::{FcntlArg, FdFlag, fcntl};
use rustix::fs::{FileType, OFlags, fcntl_getfl, fstat};
use rustix::net::{AddressFamily, SocketType, getpeername, sockopt::socket_type};
use std::fs::File;
use std::io;
use std::os::fd::AsFd;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

pub(crate) struct ReservedLinks {
    pub(super) from: Option<ReservedLink>,
    pub(super) provide: Option<ReservedLink>,
}

pub(super) enum ReservedLink {
    Socket(LinkSocketHostPolicy),
    Direct(Inherited),
}

pub(super) enum Inherited {
    Stream(File),
    Seqpacket(File),
    Datagram { socket: File, udp: bool },
    Pair { input: File, output: File },
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(crate) fn reserve(
    host_policy: LinksHostPolicy,
    mut stdio: Option<(File, File)>,
    control_stdio: Option<[&File; 2]>,
) -> io::Result<ReservedLinks> {
    // Check all numbers before duplicating any. A duplicate could occupy a
    // missing number. Already private descriptors are never valid input.
    let originals = host_policy.inherited_numbers();
    for fd in originals.into_iter().flatten() {
        let flags = fcntl(fd, FcntlArg::F_GETFD)?;
        if flags & FdFlag::FD_CLOEXEC.bits() != 0 {
            return Err(invalid("Expected an inherited network descriptor"));
        }
    }
    for fd in originals.into_iter().flatten() {
        fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    }

    let end = Instant::now() + Duration::from_secs(10);
    let mut take = |host_policy| {
        let inherited = match host_policy {
            LinkHostPolicy::Socket(socket_host_policy) => {
                return Ok(ReservedLink::Socket(socket_host_policy));
            }
            LinkHostPolicy::Fd(n) => connected(duplicate(n)?)?,
            LinkHostPolicy::Stdio => {
                let (input, output) = stdio
                    .take()
                    .ok_or_else(|| invalid("Network stdio already claimed"))?;
                check_pipe(&input, OFlags::RDONLY)?;
                check_pipe(&output, OFlags::WRONLY)?;
                Inherited::Pair { input, output }
            }
            LinkHostPolicy::RwPair { read, write } => {
                let input = pipe(read, OFlags::RDONLY, end)?;
                let output = pipe(write, OFlags::WRONLY, end)?;
                Inherited::Pair { input, output }
            }
        };
        Ok::<_, io::Error>(ReservedLink::Direct(inherited))
    };
    let (from, provide) = host_policy.into_parts();
    let links = ReservedLinks {
        from: from.map(&mut take).transpose()?,
        provide: provide.map(take).transpose()?,
    };
    check_distinct(&links, control_stdio)?;
    // These original numbers are dedicated, verified sockets or pipes.
    // Release them before launching any children, so an original cannot
    // keep the peer alive after the relay drops its last owned copy.
    for fd in originals.into_iter().flatten() {
        nix::unistd::close(fd)?;
    }
    Ok(links)
}

fn duplicate(fd: i32) -> io::Result<File> {
    // The caller has checked all numbers as inherited, dedicated, and
    // mutually distinct. Never manufacture an OwnedFd from a CLI number.
    let file = filedescriptor::FileDescriptor::dup(&fd)
        .and_then(|descriptor| descriptor.as_file())
        .map_err(io::Error::other)?;
    rustix::io::fcntl_setfd(&file, rustix::io::FdFlags::CLOEXEC)?;
    Ok(file)
}

fn connected(file: File) -> io::Result<Inherited> {
    let kind = socket_type(&file)?;
    let peer = getpeername(&file)?.ok_or_else(|| invalid("Expected a connected network socket"))?;
    match (peer.address_family(), kind) {
        (AddressFamily::UNIX, SocketType::STREAM) => Ok(Inherited::Stream(file)),
        (AddressFamily::UNIX, SocketType::DGRAM) => Ok(Inherited::Datagram {
            socket: file,
            udp: false,
        }),
        #[cfg(target_os = "linux")]
        (AddressFamily::INET | AddressFamily::INET6, SocketType::DGRAM)
            if rustix::net::sockopt::socket_protocol(&file)? == Some(rustix::net::ipproto::UDP) =>
        {
            Ok(Inherited::Datagram {
                socket: file,
                udp: true,
            })
        }
        (AddressFamily::UNIX, SocketType::SEQPACKET) if cfg!(target_os = "linux") => {
            Ok(Inherited::Seqpacket(file))
        }
        #[cfg(target_os = "linux")]
        (AddressFamily::INET | AddressFamily::INET6, SocketType::STREAM)
            if rustix::net::sockopt::socket_protocol(&file)? == Some(rustix::net::ipproto::TCP) =>
        {
            Ok(Inherited::Stream(file))
        }
        _ => Err(invalid("Unsupported network socket transport")),
    }
}

fn check_pipe(file: &File, mode: OFlags) -> io::Result<()> {
    let flags = fcntl_getfl(file)?;
    if FileType::from_raw_mode(fstat(file)?.st_mode) != FileType::Fifo
        || flags & OFlags::ACCMODE != mode
    {
        return Err(invalid("Expected a read pipe followed by a write pipe"));
    }
    #[cfg(target_os = "linux")]
    if flags.intersects(OFlags::DIRECT | OFlags::PATH) {
        return Err(invalid("Expected a byte-stream pipe open for I/O"));
    }
    Ok(())
}

fn pipe(host_policy: PipeHostPolicy, mode: OFlags, end: Instant) -> io::Result<File> {
    let file = match host_policy {
        PipeHostPolicy::Path(path) => open_fifo(&path, mode, end)?,
        PipeHostPolicy::Fd(n) => duplicate(n)?,
    };
    check_pipe(&file, mode)?;
    Ok(file)
}

fn open_fifo(path: &Path, mode: OFlags, end: Instant) -> io::Result<File> {
    use rustix::fs::{Mode, open};
    use rustix::io::Errno;
    // Opening even a device for inspection can have side effects. Pin a
    // path-only handle on Linux before opening this exact FIFO for I/O.
    #[cfg(target_os = "linux")]
    let pinned = open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    #[cfg(target_os = "linux")]
    let (before, path, extra) = (
        fstat(&pinned)?,
        std::path::PathBuf::from(format!("/proc/self/fd/{}", pinned.as_raw_fd())),
        OFlags::empty(),
    );
    #[cfg(not(target_os = "linux"))]
    let (before, path, extra) = (rustix::fs::lstat(path)?, path.to_owned(), OFlags::NOFOLLOW);
    if FileType::from_raw_mode(before.st_mode) != FileType::Fifo {
        return Err(invalid("Expected an existing FIFO for a network pipe"));
    }
    let flags = mode | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY | extra;
    loop {
        match open(&path, flags, Mode::empty()) {
            Ok(fd) => {
                let after = fstat(&fd)?;
                if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino) {
                    return Err(invalid("Network FIFO changed during setup"));
                }
                return Ok(fd.into());
            }
            Err(Errno::NXIO) if mode == OFlags::WRONLY => {
                if Instant::now() >= end {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Waiting for the network FIFO reader",
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn check_distinct(links: &ReservedLinks, control_stdio: Option<[&File; 2]>) -> io::Result<()> {
    let mut seen = [None; 4];
    let mut count = 0;
    let mut check = |file: std::os::fd::BorrowedFd<'_>| {
        let stat = fstat(file)?;
        if stat.st_ino != 0
            && matches!(
                FileType::from_raw_mode(stat.st_mode),
                FileType::Socket | FileType::Fifo
            )
        {
            let identity = Some((stat.st_dev, stat.st_ino));
            if seen[..count].contains(&identity) {
                return Err(invalid("A network endpoint aliases another stream"));
            }
            seen[count] = identity;
            count += 1;
        }
        Ok::<_, io::Error>(())
    };
    // Standard streams commonly alias each other, so compare against them
    // only after all link resources have been checked.
    for link in [&links.from, &links.provide].into_iter().flatten() {
        match link {
            ReservedLink::Direct(Inherited::Pair { input, output }) => {
                check(input.as_fd())?;
                check(output.as_fd())?;
            }
            ReservedLink::Direct(
                Inherited::Stream(file)
                | Inherited::Seqpacket(file)
                | Inherited::Datagram { socket: file, .. },
            ) => check(file.as_fd())?,
            ReservedLink::Socket(_) => {}
        }
    }
    if count != 0 {
        for file in [
            rustix::stdio::stdin(),
            rustix::stdio::stdout(),
            rustix::stdio::stderr(),
        ]
        .into_iter()
        .chain(control_stdio.into_iter().flatten().map(AsFd::as_fd))
        {
            let stat = fstat(file)?;
            if seen[..count].contains(&Some((stat.st_dev, stat.st_ino))) {
                return Err(invalid("A network endpoint aliases a standard stream"));
            }
        }
    }
    Ok(())
}
