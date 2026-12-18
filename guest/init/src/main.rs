#![forbid(unsafe_code)]

//! PID 1 in the guest initramfs. Mount and execute entirely inside Linux.
//! The application never has to provide a shell or an init program.
use rustix::mount::{MountFlags as Flags, UnmountFlags, mount, unmount};
use rustix::system::{RebootCommand, reboot};
use rustix::time::{ClockId, Timespec, clock_settime};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{self, Command, ExitCode};
use std::time::Duration;

// Both endpoints use the same framing and packet validation.
#[path = "../../../src/host/gui/bridge.rs"]
mod bridge;
mod control;
#[path = "../../../src/control/bridge/decode.rs"]
mod decode;
mod display;
#[path = "../../../src/framed.rs"]
mod framed;
mod outbound;
mod ports;
#[path = "../../../src/control/bridge/protocol.rs"]
mod protocol;
#[path = "../../../src/host/egress/relay.rs"]
mod relay;
mod shares;
#[path = "../../../src/control/bridge/socket.rs"]
mod socket_frame;
#[path = "../../../src/guest/streams.rs"]
mod stream_modes;
mod streams;
#[path = "../../../src/host/tcp.rs"]
mod tcp;

fn device(name: &str, read: bool, write: bool) -> io::Result<File> {
    for _ in 0..100 {
        match OpenOptions::new().read(read).write(write).open(name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::thread::sleep(Duration::from_millis(5))
            }
            result => return result,
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("Missing guest device {name}"),
    ))
}

// no_prefetch_block_bitmaps controls lazy init. Limit allocator prefetch
// until OverlayFS creates its own directories too. This hint is optional.
// Keep the attribute open to restore Linux's value before launching the app.
fn limit_ext4_prefetch(disk: &str) -> Option<(File, String)> {
    let mut setting = OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("/sys/fs/ext4/{disk}/mb_prefetch"))
        .ok()?;
    let mut original = String::new();
    setting.read_to_string(&mut original).ok()?;
    if original.trim().parse::<u32>().ok()? <= 1 {
        return None;
    }
    setting.write_all_at(b"1", 0).ok()?;
    Some((setting, original))
}

fn mount_disks() -> io::Result<()> {
    // Probe order is not part of the virtio ABI. Ask Linux which disk
    // holds the read-only image and whether the other supports discard.
    mount("sysfs", "/sys", "sysfs", Flags::empty(), None)?;
    for name in ["/dev/vda", "/dev/vdb"] {
        device(name, true, false)?;
    }
    let (image, scratch) = match fs::read_to_string("/sys/block/vda/ro")?.trim() {
        "1" => ("vda", "vdb"),
        "0" => ("vdb", "vda"),
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let discard = fs::read_to_string(format!("/sys/block/{scratch}/queue/discard_max_bytes"))?;
    mount(
        format!("/dev/{image}"),
        "/lower",
        "erofs",
        Flags::RDONLY,
        None,
    )?;
    let filesystem = fs::read_to_string("/disk-fs")?;
    let options = match (filesystem.as_str(), discard.trim() != "0") {
        // The empty disk can have thousands of unused groups. Let Linux
        // load their allocation bitmaps on demand, even on an idle guest.
        ("ext4", true) => c"discard,no_prefetch_block_bitmaps",
        ("ext4", false) => c"no_prefetch_block_bitmaps",
        ("btrfs", true) => c"discard=sync",
        ("btrfs", false) => c"nodiscard",
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    mount(
        format!("/dev/{scratch}"),
        "/changes",
        filesystem.as_str(),
        Flags::empty(),
        options,
    )?;
    let prefetch = if filesystem == "ext4" {
        limit_ext4_prefetch(scratch)
    } else {
        None
    };
    let mounted = mount_overlay();
    if let Some((setting, original)) = prefetch {
        setting.write_all_at(original.as_bytes(), 0)?;
    }
    mounted?;
    unmount("/sys", UnmountFlags::empty())?;
    Ok(())
}

fn mount_overlay() -> io::Result<()> {
    fs::create_dir("/changes/upper")?;
    fs::create_dir("/changes/work")?;
    // Preserve hard links when copying image files to the upper layer. Without a
    // common device and inode identity, copying a file onto another name
    // for itself can silently truncate both names. Directory redirects let
    // Linux rename image directories without copying entire trees.
    mount(
        "overlay",
        "/merged",
        "overlay",
        Flags::empty(),
        c"lowerdir=/lower,upperdir=/changes/upper,workdir=/changes/work,index=on,redirect_dir=on",
    )?;
    Ok(())
}

fn prepare(status: &mut File, input: Option<&File>) -> io::Result<u8> {
    // Seed CLOCK_REALTIME once, before creating the writable filesystem.
    // Linux maintains both clocks independently from here on.
    let mut bytes = [0; 8];
    status.write_all(b"rtc")?;
    status.read_exact(&mut bytes)?;
    let now = Duration::from_nanos(u64::from_le_bytes(bytes));
    let time = Timespec::try_from(now).map_err(|_| io::ErrorKind::InvalidData)?;
    clock_settime(ClockId::Realtime, time)?;
    rustix::system::sethostname(b"kakuji")?;
    loopback::bring_up()?;
    for dir in ["/lower", "/changes", "/merged", "/sys"] {
        fs::create_dir(dir)?;
    }
    mount_disks()?;
    let display = if std::path::Path::new("/gui").try_exists()? {
        let stream = device("/dev/vport0p4", true, true)?;
        rustix::fs::fcntl_setfl(&stream, rustix::fs::OFlags::NONBLOCK)?;
        Some(stream)
    } else {
        None
    };
    let ports = if std::path::Path::new("/ports").try_exists()? {
        let stream = device("/dev/vport0p6", true, true)?;
        rustix::fs::fcntl_setfl(&stream, rustix::fs::OFlags::NONBLOCK)?;
        Some((ports::configure(&fs::read("/ports")?)?, stream))
    } else {
        None
    };
    let app = streams::launch(input)?;
    if let Some((relay, stream)) = ports {
        std::thread::Builder::new()
            .name("ports".into())
            .spawn(move || {
                if let Err(error) = relay.serve(stream.into()) {
                    eprintln!("kakuji: Guest port relay disconnected: {error}");
                }
            })?;
    }
    if let Some(stream) = display {
        // Only PID 1 owns the serial endpoint. It disappears at poweroff.
        std::thread::Builder::new()
            .name("display".into())
            .spawn(move || {
                if let Err(error) = display::serve(stream.into()) {
                    eprintln!("kakuji: Guest display disconnected: {error}");
                }
            })?;
    }
    let status = streams::wait(app)?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)) as u8)
}

fn run_init() -> io::Result<()> {
    let input = streams::regular_input();
    mount("devtmpfs", "/dev", "devtmpfs", Flags::empty(), None)?;
    let mut done = device("/dev/vport0p3", true, true)?;
    let err = device("/dev/vport0p2", false, true)?;
    rustix::stdio::dup2_stderr(&err)?;
    let (status, input) = match input {
        Ok(file) => (prepare(&mut done, file.as_ref()), file),
        Err(error) => (Err(error), None),
    };
    let status = match status {
        Ok(status) => status,
        Err(error) => {
            eprintln!("kakuji: Could not prepare guest: {error}");
            125
        }
    };
    if let Some(mut file) = input {
        let mut message = [status; 9];
        message[1..].copy_from_slice(&file.stream_position()?.to_le_bytes());
        done.write_all(&message)
    } else {
        done.write_all(&[status])
    }
}

fn enter_root() -> io::Result<()> {
    std::env::set_current_dir("/merged")?;
    // Make the image the root of the mount namespace too. Linux rejects
    // user namespace creation from a chroot below that root.
    rustix::mount::mount_move(".", "/")?;
    std::os::unix::fs::chroot(".")?;
    for (name, path) in [("devtmpfs", "/dev"), ("proc", "/proc"), ("sysfs", "/sys")] {
        fs::create_dir_all(path)?;
        mount(name, path, name, Flags::empty(), None)?;
    }
    mount(
        "cgroup2",
        "/sys/fs/cgroup",
        "cgroup2",
        Flags::NOSUID | Flags::NODEV | Flags::NOEXEC,
        None,
    )?;
    // devtmpfs supplies the devices, but userspace provides the per-process
    // links used by shells for redirection and process substitution.
    for (path, target) in [
        ("/dev/fd", "/proc/self/fd"),
        ("/dev/stdin", "/proc/self/fd/0"),
        ("/dev/stdout", "/proc/self/fd/1"),
        ("/dev/stderr", "/proc/self/fd/2"),
    ] {
        std::os::unix::fs::symlink(target, path)?;
    }
    fs::create_dir_all("/dev/pts")?;
    mount(
        "devpts",
        "/dev/pts",
        "devpts",
        Flags::empty(),
        c"mode=0620,ptmxmode=0666",
    )?;
    fs::create_dir_all("/dev/shm")?;
    mount(
        "tmpfs",
        "/dev/shm",
        "tmpfs",
        Flags::NOSUID | Flags::NODEV,
        c"mode=1777",
    )?;
    fs::create_dir_all("/dev/mqueue")?;
    mount(
        "mqueue",
        "/dev/mqueue",
        "mqueue",
        Flags::NOSUID | Flags::NODEV | Flags::NOEXEC,
        None,
    )?;
    Ok(())
}

fn launch() -> io::Result<u8> {
    let data = fs::read("/launch")?;
    let mut fields = data.split(|b| *b == 0);
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid launch configuration");
    let tty = fields.next().ok_or_else(invalid)? == stream_modes::TTY;
    let dir = fields.next().ok_or_else(invalid)?;
    let user = fields.next().ok_or_else(invalid)?;
    let count = std::str::from_utf8(fields.next().ok_or_else(invalid)?)
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .ok_or_else(invalid)?;
    let argv: Vec<_> = fields.by_ref().take(count).map(OsStr::from_bytes).collect();
    if argv.len() != count || (count == 0 && tty) {
        return Err(invalid());
    }
    rustix::process::setsid()?;
    if tty {
        // Opening the terminal as session leader attaches the controlling TTY.
        let console = device("/dev/hvc0", true, true)?;
        rustix::stdio::dup2_stdin(&console)?;
        rustix::stdio::dup2_stdout(&console)?;
        rustix::stdio::dup2_stderr(&console)?;
    }
    // Open the port before entering the image. File descriptors created by
    // OpenOptions are close-on-exec, so children never inherit the transport.
    let control = match fs::read("/control") {
        Ok(settings) => {
            let file = device("/dev/vport0p5", true, true)?;
            rustix::fs::fcntl_setfl(&file, rustix::fs::OFlags::NONBLOCK)?;
            let (stdio, default_term) = match settings.as_slice() {
                b"" => (false, false),
                b"default-term" => (false, true),
                b"stdio" => (true, false),
                b"stdio-default-term" => (true, true),
                _ => return Err(invalid()),
            };
            Some((file, stdio, default_term))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let shares = match fs::read("/shares") {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let outbound = std::path::Path::new("/resolver").try_exists()?;
    enter_root()?;
    if outbound {
        outbound::install_resolver()?;
    }
    // Anchor later inspection in the kernel's own procfs before mounting
    // shares. Only inspect requests read from it, under the guest identity.
    let control = control
        .map(|(port, stdio, default_term)| {
            File::open("/proc").map(|proc| (port, stdio, default_term, proc))
        })
        .transpose()?;
    // Resolve accounts from the image even when a share covers /etc/passwd.
    let account = identity::resolve(user)?;
    shares::install(&shares)?;
    let home = account.apply()?;
    std::env::set_current_dir(OsStr::from_bytes(dir))?;
    // An idle supervisor only needs the environment template. It never
    // spawns a main command or opens a terminal on its behalf.
    let mut command = match argv.split_first() {
        Some((program, args)) => {
            let mut command = Command::new(program);
            command.args(args);
            command
        }
        None if control.is_some() => Command::new("/proc/self/exe"),
        None => return Err(invalid()),
    };
    command.env_clear();
    for entry in fields {
        if entry.is_empty() {
            continue;
        }
        if entry == b"HOME" {
            command.env("HOME", OsStr::from_bytes(&home));
            continue;
        }
        let separator = entry.iter().position(|b| *b == b'=').ok_or_else(invalid)?;
        let name = &entry[..separator];
        let value = &entry[separator + 1..];
        command.env(OsStr::from_bytes(name), OsStr::from_bytes(value));
    }
    let error = match control {
        Some((port, _, default_term, proc)) if argv.is_empty() => {
            return control::serve_idle(port, &command, default_term, proc);
        }
        Some((port, true, default_term, proc)) => {
            return Ok(control::serve_stdio(port, &mut command, default_term, proc));
        }
        Some((port, false, default_term, proc)) => match command.spawn() {
            Ok(mut app) => {
                if let Err(error) = control::serve(port, &command, default_term, &mut app, proc) {
                    eprintln!("kakuji: Guest control disconnected: {error}");
                }
                let status = app.wait()?;
                return Ok(status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
                    as u8);
            }
            Err(error) => error,
        },
        None => command.exec(),
    };
    eprintln!("kakuji: Could not execute {:?}: {error}", argv[0]);
    Ok(if error.kind() == io::ErrorKind::NotFound {
        127
    } else {
        126
    })
}

mod identity;
mod loopback;

fn main() -> ExitCode {
    if process::id() != 1 {
        let mut argv = std::env::args_os().skip(1);
        let action = argv.next();
        if action.as_deref() == Some(OsStr::new(socket_frame::HELPER)) {
            return control::socket::enter(argv);
        }
        if action.as_deref() == Some(OsStr::new(protocol::FILE_HELPER)) {
            return control::file::enter(argv);
        }
        if action.as_deref() == Some(OsStr::new(control::terminal::HELPER)) {
            return control::terminal::enter(argv);
        }
        if action.as_deref() != Some(OsStr::new("launch")) {
            return ExitCode::from(125);
        }
        return match launch() {
            Ok(code) => ExitCode::from(code),
            Err(e) => {
                eprintln!("kakuji: Could not launch guest: {e}");
                ExitCode::from(125)
            }
        };
    }
    if let Err(e) = run_init() {
        eprintln!("kakuji: Could not initialize guest: {e}");
    }
    let _ = reboot(RebootCommand::PowerOff);
    ExitCode::from(125)
}
