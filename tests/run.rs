#![cfg(unix)]

use std::ffi::OsString;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use anyhow::Context as _;
use rustix::event::{PollFd, PollFlags, Timespec, poll};

#[path = "run/container_build.rs"]
mod container_build;
#[path = "run/container_cp.rs"]
mod container_cp;
#[path = "run/container_sessions.rs"]
mod container_sessions;
#[path = "run/control.rs"]
mod control;
#[path = "run/environment.rs"]
mod environment;
#[path = "run/epoll.rs"]
mod epoll;
#[path = "run/event_log.rs"]
mod event_log;
#[path = "run/fd_links.rs"]
mod fd_links;
#[path = "run/fd_tables.rs"]
mod fd_tables;
#[path = "run/futex.rs"]
mod futex;
#[path = "run/guest_network.rs"]
mod guest_network;
#[path = "run/guest_pty.rs"]
mod guest_pty;
#[path = "run/guest_runc.rs"]
mod guest_runc;
#[path = "run/guest_systemd.rs"]
mod guest_systemd;
#[path = "run/guest_tracing.rs"]
mod guest_tracing;
#[cfg(target_os = "linux")]
#[path = "run/host_memory.rs"]
mod host_memory;
#[path = "run/image_filesystems.rs"]
mod image_filesystems;
#[path = "run/image_transfer.rs"]
mod image_transfer;
#[path = "run/inet_options.rs"]
mod inet_options;
#[path = "run/ipv6.rs"]
mod ipv6;
#[path = "run/limits.rs"]
mod limits;
#[path = "run/links.rs"]
mod links;
#[path = "run/linux_abi.rs"]
mod linux_abi;
#[path = "run/memory.rs"]
mod memory;
#[path = "run/mounts.rs"]
mod mounts;
#[path = "run/namespaces.rs"]
mod namespaces;
#[path = "run/pidfd.rs"]
mod pidfd;
#[path = "run/pipe.rs"]
mod pipe;
#[path = "run/prepare.rs"]
mod prepare;
#[path = "run/procfs.rs"]
mod procfs;
#[path = "run/profile.rs"]
mod profile;
#[path = "run/record_locks.rs"]
mod record_locks;
#[path = "run/rootfs.rs"]
mod rootfs;
#[path = "run/signals.rs"]
mod signals;
#[path = "run/stream_flags.rs"]
mod stream_flags;
#[path = "run/sysv_ipc.rs"]
mod sysv_ipc;
#[path = "run/timers.rs"]
mod timers;
#[path = "run/transfer.rs"]
mod transfer;
#[path = "run/tun.rs"]
mod tun;
#[path = "run/udp.rs"]
mod udp;
#[path = "run/vectored_io.rs"]
mod vectored_io;

const KAKUJI_BIN: &str = env!("CARGO_BIN_EXE_kakuji");

fn runner() -> Command {
    let mut command = Command::new(KAKUJI_BIN);
    command.arg("run");
    command
}

fn run(image: &Path, args: &[&str], stdin: &[u8]) -> anyhow::Result<Output> {
    let mut child = runner()
        .arg(image)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .context("Missing Kakuji stdin")?
        .write_all(stdin)?;
    Ok(child.wait_with_output()?)
}

// Guest root can inspect otherwise non-dumpable peers. Drop credentials before
// exec so the script starts dumpable without CAP_SYS_PTRACE.
fn run_unprivileged_python(script: &str) -> anyhow::Result<()> {
    let launcher = r#"
import os, sys
os.setgroups([])
os.setgid(1000)
os.setuid(1000)
assert os.getresuid() == os.getresgid() == (1000, 1000, 1000)
os.execv(sys.executable, [sys.executable, '-S', '-c', sys.argv[1]])
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", launcher, script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

fn image() -> anyhow::Result<OsString> {
    std::env::var_os("KAKUJI_TEST_IMAGE").context(
        "Set KAKUJI_TEST_IMAGE to a linux/arm64 image with the tools required by this test",
    )
}

fn exfat_module() -> anyhow::Result<OsString> {
    std::env::var_os("KAKUJI_TEST_EXFAT_MODULE")
        .context("Set KAKUJI_TEST_EXFAT_MODULE to exfat.ko built for the guest kernel")
}

#[test]
fn invalid_run_options_fail_before_image_lookup() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    for (options, message) in [
        (&["--memory", "63M"][..], "64 MiB"),
        (&["--disk", "1025G"][..], "1 TiB"),
        (
            &[
                "--port",
                "guest:9000=host:1000",
                "--port",
                "guest:9000=host:2000",
            ][..],
            "Duplicate guest port",
        ),
        (
            &["--event-log", "same", "--profile", "same"][..],
            "Use separate paths",
        ),
        (
            &["--event-log", "same", "--disk-file", "./same"][..],
            "Use separate paths",
        ),
    ] {
        let output = runner()
            .current_dir(dir.path())
            .env("XDG_DATA_HOME", dir.path())
            .env("HOME", dir.path())
            .args(options)
            .args(["--image", "--pull", "never", "missing-image"])
            .output()?;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr)?;
        assert!(error.contains(message), "{error}");
    }
    assert!(dir.path().read_dir()?.next().is_none());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn linux_realtime_is_seeded_at_launch_without_a_port_relay() -> anyhow::Result<()> {
    use std::time::SystemTime;
    let before = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
    let output = run(
        Path::new(&image()?),
        &[
            "python3",
            "-c",
            "import os, time; assert not os.path.exists('/dev/vport0p6'); print(time.time_ns(), time.monotonic_ns())",
        ],
        b"",
    )?;
    anyhow::ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::str::from_utf8(&output.stdout)?;
    let (realtime, monotonic) = text.trim().split_once(' ').context("Missing clocks")?;
    let wall = realtime.parse::<u128>()?;
    let uptime = monotonic.parse::<u128>()?;
    let after = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
    // The initial wall clock is sampled after boot. CPU work must never
    // advance it faster than the host monotonic clock.
    assert!(wall >= before.as_nanos());
    assert!(uptime < Duration::from_secs(3600).as_nanos());
    assert!(wall <= after.as_nanos());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar and host loopback sockets"]
fn forwards_tcp_and_udp_in_both_directions() -> anyhow::Result<()> {
    let timeout = Duration::from_secs(15);
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    udp.set_read_timeout(Some(timeout))?;
    let script = r#"
import socket
def read_all(peer):
    return b''.join(iter(lambda: peer.recv(65536), b''))
with socket.socket() as server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
    server.bind(('0.0.0.0', 8080))
    server.listen()
    datagram.bind(('0.0.0.0', 5353))
    print('ready', flush=True)
    peer, address = server.accept()
    second, address = server.accept()
    with peer:
        with second:
            second.sendall(read_all(second))
        peer.sendall(read_all(peer))
    for _ in range(3):
        data, address = datagram.recvfrom(65535)
        datagram.sendto(data, address)
    with socket.create_connection(('127.0.0.1', 5432), timeout=10) as client:
        client.sendall(b'guest tcp')
        client.shutdown(socket.SHUT_WR)
        assert read_all(client) == b'guest tcp'
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.connect(('127.0.0.1', 5053))
        client.send(b'guest udp')
        assert client.recv(65535) == b'guest udp'
        # The relay listens on 127.0.0.1 only. Another loopback address
        # must remain a regular guest socket, even at the same port.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as local:
            local.settimeout(5)
            local.bind(('127.0.0.2', 5053))
            client.sendto(b'guest only', local.getsockname())
            assert local.recv(65535) == b'guest only'
        client.send(b'last')
        assert client.recv(65535) == b'last'
"#;
    let mut child = runner()
        .args([
            "--port",
            "0=8080",
            "--port",
            "host:0.0.0.0:0=guest:5353/udp",
        ])
        .arg("--port")
        .arg(format!("guest:5432=host:{}", tcp.local_addr()?))
        .arg("--port")
        .arg(format!("guest:5053=host:{}/udp", udp.local_addr()?.port()))
        .arg(image()?)
        .args(["--", "python3", "-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stderr = BufReader::new(child.stderr.take().context("Missing Kakuji stderr")?);
    let mut stdout = BufReader::new(child.stdout.take().context("Missing Kakuji stdout")?);
    let exchange = (|| -> anyhow::Result<()> {
        let mut line = String::new();
        let mut publication = || -> anyhow::Result<SocketAddr> {
            line.clear();
            stderr.read_line(&mut line)?;
            Ok(line
                .strip_prefix("Published ")
                .context("Expected a published address")?
                .split_whitespace()
                .next()
                .context("Missing published address")?
                .parse()?)
        };
        let published_tcp = publication()?;
        let published_udp = publication()?;
        anyhow::ensure!(published_udp.is_ipv4() && published_udp.ip().is_unspecified());
        let mut ready = [PollFd::new(stdout.get_ref(), PollFlags::IN)];
        anyhow::ensure!(
            poll(
                &mut ready,
                Some(&Timespec {
                    tv_sec: 30,
                    tv_nsec: 0
                })
            )? != 0,
            "Guest did not start"
        );
        line.clear();
        stdout.read_line(&mut line)?;
        anyhow::ensure!(line.trim_end() == "ready", "Guest did not listen");

        let mut peer = TcpStream::connect_timeout(&published_tcp, timeout)?;
        peer.set_read_timeout(Some(timeout))?;
        peer.set_write_timeout(Some(timeout))?;
        let mut second = TcpStream::connect_timeout(&published_tcp, timeout)?;
        second.set_read_timeout(Some(timeout))?;
        second.set_write_timeout(Some(timeout))?;
        second.write_all(b"second")?;
        second.shutdown(Shutdown::Write)?;
        let mut other = Vec::new();
        second.read_to_end(&mut other)?;
        anyhow::ensure!(
            other == b"second",
            "Second TCP stream stalled or data crossed"
        );
        let payload = b"forwarded TCP".repeat(20_000);
        peer.write_all(&payload)?;
        peer.shutdown(Shutdown::Write)?;
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply)?;
        anyhow::ensure!(reply == payload, "TCP data changed");

        let mut datagram = vec![0; 65535];
        for payload in [b"one".to_vec(), vec![23; 60_000], Vec::new()] {
            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
            client.set_read_timeout(Some(timeout))?;
            client.send_to(&payload, (Ipv4Addr::LOCALHOST, published_udp.port()))?;
            let (length, _) = client.recv_from(&mut datagram)?;
            anyhow::ensure!(&datagram[..length] == payload, "UDP payload changed");
        }
        let mut ready = [PollFd::new(&tcp, PollFlags::IN)];
        anyhow::ensure!(
            poll(
                &mut ready,
                Some(&Timespec {
                    tv_sec: 15,
                    tv_nsec: 0
                })
            )? != 0,
            "No guest TCP connection"
        );
        let (mut peer, _) = tcp.accept()?;
        peer.set_read_timeout(Some(timeout))?;
        peer.set_write_timeout(Some(timeout))?;
        reply.clear();
        peer.read_to_end(&mut reply)?;
        anyhow::ensure!(reply == b"guest tcp");
        peer.write_all(&reply)?;
        drop(peer);

        let (length, source) = udp.recv_from(&mut datagram)?;
        anyhow::ensure!(&datagram[..length] == b"guest udp");
        udp.send_to(&datagram[..length], source)?;
        let (length, peer) = udp.recv_from(&mut datagram)?;
        anyhow::ensure!(
            peer == source && &datagram[..length] == b"last",
            "Unexpected UDP delivery"
        );
        udp.send_to(b"last", peer)?;
        Ok(())
    })();
    if exchange.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let mut errors = String::new();
    stderr.read_to_string(&mut errors)?;
    exchange.with_context(|| format!("Guest errors: {errors}"))?;
    anyhow::ensure!(status.success(), "{errors}");
    udp.set_nonblocking(true)?;
    assert_eq!(
        udp.recv_from(&mut [0; 64]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar and host loopback sockets"]
fn guest_tcp_uses_only_allowed_destinations() -> anyhow::Result<()> {
    let image = image()?;
    let host_name = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = host_name.local_addr()?.port();
    let denied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let denied_port = denied.local_addr()?.port();
    denied.set_nonblocking(true)?;
    let server = |listener: TcpListener, connections| {
        std::thread::spawn(move || -> anyhow::Result<()> {
            for _ in 0..connections {
                let mut fds = [PollFd::new(&listener, PollFlags::IN)];
                anyhow::ensure!(
                    poll(
                        &mut fds,
                        Some(&Timespec {
                            tv_sec: 30,
                            tv_nsec: 0
                        })
                    )? != 0,
                    "Expected an outbound TCP connection"
                );
                let (mut peer, _) = listener.accept()?;
                peer.set_read_timeout(Some(Duration::from_secs(10)))?;
                peer.set_write_timeout(Some(Duration::from_secs(10)))?;
                let mut data = Vec::new();
                peer.write_all(b"!")?;
                peer.read_to_end(&mut data)?;
                anyhow::ensure!(data == b"test data".repeat(40_000));
                peer.write_all(&data)?;
            }
            Ok(())
        })
    };
    let named = server(host_name, 3);
    let common = r#"
import errno, socket, sys

def rejected(address, port, expected):
    with socket.socket() as client:
        client.settimeout(5)
        assert client.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
        try:
            client.connect((address, port))
        except OSError as error:
            assert error.errno == expected, error
        else:
            raise AssertionError((address, port))

def echo(address, port):
    data = b'test data' * 40_000
    with socket.socket() as client:
        client.settimeout(5)
        client.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for option, value in ((socket.TCP_KEEPIDLE, 5), (socket.TCP_KEEPINTVL, 2), (socket.TCP_KEEPCNT, 3)):
            client.setsockopt(socket.IPPROTO_TCP, option, value)
            assert client.getsockopt(socket.IPPROTO_TCP, option) == value
        client.connect((address, port))
        assert client.recv(1) == b'!'
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 4)
        assert client.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL) == 4
        client.sendall(data)
        client.shutdown(socket.SHUT_WR)
        reply = bytearray()
        while block := client.recv(32768):
            reply.extend(block)
        assert reply == data, len(reply)
"#;
    let run = |options: &[&str], code: &str| -> anyhow::Result<()> {
        let output = runner()
            .args(options)
            .arg(&image)
            .args(["--", "python3", "-c", &format!("{common}\n{code}")])
            .stdin(Stdio::null())
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    };
    run(
        &[],
        &format!("rejected('198.18.0.254', {port}, errno.ENETUNREACH)"),
    )?;
    run(
        &[
            "--allow-net",
            &format!("LOCALHOST.:{port}"),
            "--allow-net",
            "198.18.0.0/15",
            "--allow-net",
            &format!("*.demo.test:{port}"),
            "--port",
            &format!("guest:22134=host:{port}"),
        ],
        &format!(
            r#"
def resolve(name):
    return socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]

assert resolve('localhost') == resolve('LOCALHOST.') == '198.18.0.3'
assert resolve('foo.demo.test') == '198.18.0.4'
assert resolve('deep.foo.demo.test') == '198.18.0.5'
# Repeated lookups must not use up all forwarding slots.
for _ in range(80):
    assert resolve('foo.demo.test') == '198.18.0.4'
for name in ('demo.test', 'onedemo.test', 'demo.test.invalid'):
    try:
        resolve(name)
    except socket.gaierror:
        pass
    else:
        raise AssertionError(name)
rejected('198.18.0.3', {denied_port}, errno.ECONNREFUSED)
rejected('198.18.0.254', {port}, errno.ECONNREFUSED)
echo('localhost', {port})
echo('127.0.0.1', 22134)
"#
        ),
    )?;
    assert_eq!(
        denied.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    run(
        &["--allow-net-all"],
        &format!(
            r#"
rejected('127.0.0.1', {denied_port}, errno.ECONNREFUSED)
echo('localhost', {port})
# The launcher has closed its listener. Failure must reach connect itself.
rejected('localhost', {port}, errno.ECONNREFUSED)
"#
        ),
    )?;
    assert_eq!(
        denied.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    named
        .join()
        .map_err(|_| anyhow::anyhow!("TCP fixture panicked"))??;
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn isolated_image_default_command_uses_stdio_and_returns_its_status() -> anyhow::Result<()> {
    let image = image()?;
    let mut host_file = tempfile::NamedTempFile::new()?;
    host_file.write_all(b"host-only\n")?;
    let host_path = serde_json::to_string(&host_file.path().to_string_lossy())?;
    let script = format!(
        r#"import ctypes, errno, fcntl, mmap, os, socket, stat, struct, subprocess, sys, termios
assert os.uname().sysname == 'Linux' and os.uname().machine == 'aarch64'
assert 0 < os.sysconf('SC_AVPHYS_PAGES') < os.sysconf('SC_PHYS_PAGES')
assert os.cpu_count() == os.process_cpu_count() == 1
assert os.sysconf('SC_NPROCESSORS_CONF') == os.sysconf('SC_NPROCESSORS_ONLN') == 1
assert os.sched_getaffinity(0) == {{0}}
os.sched_setaffinity(0, {{0, 1}})
assert os.sched_getaffinity(0) == {{0}}
try:
    os.sched_setaffinity(0, {{1}})
except OSError as error:
    assert error.errno == errno.EINVAL
else:
    raise AssertionError('affinity excluded the only guest CPU')
cpu_dir = '/sys/devices/system/cpu'
for name in ('online', 'possible', 'present'):
    assert open(f'{{cpu_dir}}/{{name}}').read().strip() == '0'
assert not open(f'{{cpu_dir}}/offline').read().strip()
for name in ('thread_siblings', 'core_cpus', 'package_cpus'):
    assert int(open(f'{{cpu_dir}}/cpu0/topology/{{name}}').read(), 16) == 1
assert open('/proc/cpuinfo').read().splitlines()[0].split(':')[1].strip() == '0'
cpu_stats = [line.split() for line in open('/proc/stat') if line.startswith('cpu')]
assert [name for name, *_ in cpu_stats] == ['cpu', 'cpu0']
assert cpu_stats[0][1:] == cpu_stats[1][1:] and len(cpu_stats[1]) == 11
libc = ctypes.CDLL(None, use_errno=True)
cpu, node = ctypes.c_uint(1), ctypes.c_uint(1)
assert libc.getcpu(ctypes.byref(cpu), ctypes.byref(node)) == 0
assert cpu.value == node.value == 0
timeval = (ctypes.c_long * 2)()
timezone = (ctypes.c_int * 2)(1, 1)
assert libc.gettimeofday(timeval, timezone) == 0
assert timeval[0] > 0 and 0 <= timeval[1] < 1000000
assert tuple(timezone) == (0, 0)
stdout = os.dup(1)
fcntl.ioctl(stdout, termios.FIONBIO, struct.pack('i', 1))
assert not os.get_blocking(1)
fcntl.ioctl(1, termios.FIONBIO, struct.pack('i', 0))
assert os.get_blocking(stdout)
os.close(stdout)
reader, writer = os.pipe()
fcntl.ioctl(reader, termios.FIONBIO, struct.pack('i', 1))
try:
    os.read(reader, 1)
except BlockingIOError as error:
    assert error.errno == errno.EAGAIN
else:
    raise AssertionError("reading an empty nonblocking pipe succeeded")
os.close(reader)
os.close(writer)
version = (ctypes.c_uint * 2)(0, os.getpid())
assert libc.syscall(90, version, None) == 0 and version[0] == 0x20080522
caps = (ctypes.c_uint * 6)(1, 1, 1, 1, 1, 1)
assert libc.syscall(90, version, caps) == 0
# Guest root can have capabilities in its own Linux instance.
status = dict(line.split(':', 1) for line in open('/proc/self/status') if line.startswith('Cap'))
for i, name in enumerate(('CapEff', 'CapPrm', 'CapInh')):
    assert (caps[i] | (caps[i + 3] << 32)) == int(status[name], 16)
null = os.open('/dev/null', os.O_RDWR)
assert stat.S_ISCHR(os.fstat(null).st_mode)
assert os.fstat(null).st_rdev == os.makedev(1, 3)
assert os.write(null, b'discarded') == 9 and os.read(null, 16) == b''
os.close(null)
with open('/dev/zero', 'r+b', buffering=0) as zero:
    assert stat.S_ISCHR(os.fstat(zero.fileno()).st_mode)
    assert os.fstat(zero.fileno()).st_rdev == os.makedev(1, 5)
    assert zero.read(8193) == bytes(8193)
    assert zero.write(b'discarded') == 9
    with mmap.mmap(zero.fileno(), 4096, flags=mmap.MAP_PRIVATE) as mapping:
        assert mapping[:] == bytes(4096)
        mapping[1:3] = b'AB'
        assert mapping[:4] == bytes((0, 65, 66, 0))
    fd = zero.fileno()
    mmap_child = 'import mmap,sys; assert mmap.mmap(int(sys.argv[1]), 4096)[:] == bytes(4096)'
    subprocess.run([sys.executable, '-c', mmap_child, str(fd)], pass_fds=(fd,), check=True)
with open('/dev/full', 'r+b', buffering=0) as full:
    assert stat.S_ISCHR(os.fstat(full.fileno()).st_mode)
    assert os.fstat(full.fileno()).st_rdev == os.makedev(1, 7)
    assert full.read(17) == bytes(17)
    try:
        full.write(b'x')
    except OSError as error:
        assert error.errno == errno.ENOSPC
    else:
        raise AssertionError('writing /dev/full succeeded')
for device, minor in (('random', 8), ('urandom', 9)):
    with open('/dev/' + device, 'rb', buffering=0) as random:
        assert stat.S_ISCHR(os.fstat(random.fileno()).st_mode)
        assert os.fstat(random.fileno()).st_rdev == os.makedev(1, minor)
        data = random.read(8193)
        assert len(data) == 8193 and any(data)
assert 'shm' in os.listdir('/dev') and os.stat('/dev/shm').st_mode & 0o7777 == 0o1777
shm = os.open('/dev/shm/test', os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
assert os.write(shm, b'shared namespace') == 16
assert 'test' not in os.listdir('/tmp')
os.unlink('/dev/shm/test')
os.close(shm)
prctl = ctypes.CDLL(None).prctl
assert prctl(39, 0, 0, 0, 0) == 0
assert prctl(38, 1, 0, 0, 0) == 0 and prctl(39, 0, 0, 0, 0) == 1
assert prctl(38, 0, 0, 0, 0) == -1 and prctl(39, 0, 0, 0, 0) == 1
assert os.getenv("KAKUJI_PARENT_PID") is None
try:
    open({host_path}, "rb")
except FileNotFoundError:
    pass
else:
    raise AssertionError("opened a host-only file")
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    # RFC 5737 reserves this subnet for documentation.
    sock.setblocking(False)
    assert sock.connect_ex(("198.51.100.1", 12345)) == errno.ENETUNREACH
# Test isolation with the original guest credentials before dropping capabilities.
assert libc.syscall(91, version, (ctypes.c_uint * 6)()) == 0
assert libc.syscall(90, version, caps) == 0 and not any(caps)
caps[1] = 1
assert libc.syscall(91, version, caps) == -1 and ctypes.get_errno() == errno.EPERM
sys.stdout.buffer.write(b"x" * 1081344)
sys.stderr.write("guest stderr\n")
raise SystemExit(7)
"#
    );
    let output = run(Path::new(&image), &[], script.as_bytes())?;
    assert_eq!(
        output.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.len(), 1_081_344);
    assert!(output.stdout.iter().all(|&byte| byte == b'x'));
    assert_eq!(output.stderr, b"guest stderr\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn image_commands_use_the_guest_path() -> anyhow::Result<()> {
    let image = image()?;
    let image = Path::new(&image);
    for args in [&["ls"][..], &["--", "ls", "-la"][..]] {
        let output = run(image, args, b"")?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("usr"));
        assert!(output.stderr.is_empty());
    }
    let output = run(
        image,
        &["python3"],
        b"print('explicit Python'); raise SystemExit(9)\n",
    )?;
    assert_eq!(
        output.status.code(),
        Some(9),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"explicit Python\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn prepared_images_run_from_named_and_piped_inputs() -> anyhow::Result<()> {
    let image = image()?;
    let directory = tempfile::tempdir()?;
    let binary = KAKUJI_BIN;
    let named = directory.path().join("prepared-without-extension");
    let output = Command::new(binary)
        .arg("prepare")
        .arg(&image)
        .arg("-o")
        .arg(&named)
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
    let output = run(&named, &[], b"print('default command')\n")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"default command\n");

    let redirected = directory.path().join("prepared.tar");
    let output = Command::new(binary)
        .arg("prepare")
        .arg(&image)
        .stdout(std::fs::File::create(&redirected)?)
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let output = run(
        &redirected,
        &["--", "python3", "-c", "print('overridden command')"],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"overridden command\n");

    let piped = directory.path().join("piped.kakuji");
    let mut child = Command::new(binary)
        .arg("prepare")
        .stdin(Stdio::piped())
        .stdout(std::fs::File::create(&piped)?)
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().context("Missing prepare stdin")?;
    std::io::copy(&mut std::fs::File::open(&image)?, &mut input)?;
    drop(input);
    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let output = run(&piped, &[], b"print('piped image')\n")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"piped image\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn shell_runs_concurrent_pipeline_stages_and_waits_for_their_status() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
set -e
python3 -S -c 'import sys; sys.stdout.buffer.write(bytes(131073))' | cat | wc -c
printf 'hello\n' | (wc -c; exit 17)
"#;
    let output = run(Path::new(&image), &["--", "sh", "-c", script], b"")?;
    assert_eq!(
        output.status.code(),
        Some(17),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"131073\n6\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar with Bash"]
fn bash_can_wait_for_a_background_job_across_input_lines() -> anyhow::Result<()> {
    let image = image()?;
    let output = run(
        Path::new(&image),
        &["--", "bash", "-s"],
        b"(exit 17) &\nwait \"$!\"\nprintf 'status=%s\\n' \"$?\"\n",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"status=17\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_times_tracks_elapsed_cpu_and_reaped_children() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, resource, time
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
SYS_times = 153
assert libc.syscall(SYS_times, None) >= 0
assert libc.syscall(SYS_times, ctypes.c_void_p(1)) == -1
assert ctypes.get_errno() == errno.EFAULT
tick = 1 / os.sysconf('SC_CLK_TCK')
def burn():
    end = time.process_time() + 4 * tick
    for _ in range(10000):
        if time.process_time() >= end:
            return
        sum(range(1000))
    raise AssertionError("process clock did not advance")
before = os.times()
time.sleep(0.05)
start = os.times()
assert start.elapsed - before.elapsed >= 0.03, (start, before)
burn()
parent = os.times()
assert (parent.user + parent.system) - (start.user + start.system) >= 2 * tick, (parent, start)
pid = os.fork()
if not pid:
    burn()
    os._exit(0)
os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
assert os.times()[2:4] == parent[2:4]
assert os.waitpid(pid, 0) == (pid, 0)
end = os.times()
usage = resource.getrusage(resource.RUSAGE_CHILDREN)
assert end.children_user + end.children_system >= 2 * tick, end
assert abs(end.children_user - usage.ru_utime) < tick, (end, usage)
assert abs(end.children_system - usage.ru_stime) < tick, (end, usage)
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_getrusage_accounts_for_threads_and_reaped_children() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes, errno, os, resource, signal, sys, threading

libc = ctypes.CDLL(None, use_errno=True)
for who, expected in ((-2, errno.EINVAL), (2, errno.EINVAL), (0, errno.EFAULT)):
    assert libc.getrusage(who, None) == -1
    assert ctypes.get_errno() == expected

def work():
    return sum(i * i for i in range(30000))

get = resource.getrusage
before = get(resource.RUSAGE_SELF)
work()
after = get(resource.RUSAGE_SELF)
assert after.ru_utime > before.ru_utime
assert after.ru_maxrss >= before.ru_maxrss > 0
samples = []
def thread():
    start = get(resource.RUSAGE_THREAD)
    work()
    samples.extend([start.ru_utime, get(resource.RUSAGE_THREAD).ru_utime,
                    get(resource.RUSAGE_SELF).ru_utime])
runner = threading.Thread(target=thread)
runner.start()
runner.join()
assert samples[0] < samples[1] < samples[2], samples

initial = get(resource.RUSAGE_CHILDREN)
pid = os.fork()
if pid == 0:
    work()
    os.kill(os.getpid(), signal.SIGSTOP)
    os.execl(sys.executable, sys.executable, '-S', '-c', 'sum(range(1000))')
child, status, stopped = os.wait4(pid, os.WUNTRACED)
assert child == pid and os.WIFSTOPPED(status)
assert get(resource.RUSAGE_CHILDREN).ru_utime == initial.ru_utime
os.kill(pid, signal.SIGCONT)
child, status, usage = os.wait4(pid, 0)
assert child == pid and status == 0
assert usage.ru_utime >= stopped.ru_utime > 0
assert usage.ru_maxrss >= stopped.ru_maxrss > 0
reaped = get(resource.RUSAGE_CHILDREN)
assert abs(reaped.ru_utime - initial.ru_utime - usage.ru_utime) < 0.000002
assert reaped.ru_maxrss == max(initial.ru_maxrss, usage.ru_maxrss)
print('getrusage ok')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"getrusage ok\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_process_group_waits_report_stop_continue_and_signal_exit() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import errno
import os
import signal

ready_read, ready_write = os.pipe()
command_read, command_write = os.pipe()
session = os.getsid(0)
group = os.getpgrp()
child = os.fork()
if child == 0:
    os.close(ready_read)
    os.close(command_write)
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    assert os.getsid(0) == session and os.getpgrp() == group
    os.setpgid(0, 0)
    try:
        os.setsid()
    except OSError as error:
        assert error.errno == errno.EPERM
    else:
        raise AssertionError('a process group leader created a new session')
    os.write(ready_write, b'1')
    os.kill(os.getpid(), signal.SIGSTOP)
    os.read(command_read, 1)
    os._exit(23)

os.close(ready_write)
os.close(command_read)
assert os.read(ready_read, 1) == b'1'
assert os.getpgid(child) == child and os.getsid(child) == session
pid, status = os.waitpid(-child, os.WUNTRACED)
assert pid == child and os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGSTOP
os.killpg(child, signal.SIGCONT)
pid, status = os.waitpid(-child, os.WCONTINUED)
assert pid == child and os.WIFCONTINUED(status)
os.killpg(child, signal.SIGINT)
pid, status = os.waitpid(-child, 0)
assert pid == child and os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGINT
try:
    os.getpgid(child)
except ProcessLookupError:
    pass
else:
    raise AssertionError('reaped process remained in its group')
os.close(command_write)
os.close(ready_read)
print('guest job control')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"guest job control\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_yields_to_other_processes_during_computation() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import os
import struct
import subprocess

base, code_offset = 0x400000, 0x100
iterations = 130_000_000
instructions = [
    0xd2800000 | ((iterations & 0xffff) << 5),  # movz x0, low
    0xf2a00000 | ((iterations >> 16) << 5),     # movk x0, high, lsl 16
    0xf1000400,                               # subs x0, x0, 1
    0x54ffffe1,                               # b.ne back to subs
    0xd2800540,                               # mov x0, 42
    0xd2800ba8,                               # mov x8, __NR_exit
    0xd4000001,                               # svc 0
]
code = struct.pack('<7I', *instructions)
ident = b'\x7fELF\x02\x01\x01' + bytes(9)
header = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 183, 1,
                     base + code_offset, 64, 0, 0, 64, 56, 1, 0, 0, 0)
size = code_offset + len(code)
program = struct.pack('<IIQQQQQQ', 1, 5, 0, base, base, size, size, 4096)
path = '/tmp/compute'
with open(path, 'xb') as executable:
    executable.write((header + program).ljust(code_offset, b'\0') + code)
    os.fchmod(executable.fileno(), 0o700)

with subprocess.Popen([path]) as child:
    assert child.poll() is None
    assert subprocess.check_output(['/bin/echo', 'peer']).strip() == b'peer'
    assert child.wait() == 42
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    anyhow::ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_exec_rejects_bad_argument_and_environment_vectors_locally() -> anyhow::Result<()> {
    let script = r#"
import ctypes as c, errno, os
execve = c.CDLL(None, use_errno=True).execve
execve.argtypes = (c.c_char_p, c.c_void_p, c.c_void_p)
normal = (c.c_char_p * 2)(b'true', None)
bad_string = (c.c_void_p * 2)(1, None)
oversized = (c.c_char_p * 2)(b'x' * (32 * 4096), None)
for vector, expected in [(1, errno.EFAULT), (bad_string, errno.EFAULT), (oversized, errno.E2BIG)]:
    for argv, env in [(vector, normal), (normal, vector)]:
        assert execve(b'/bin/true', argv, env) == -1
        assert c.get_errno() == expected, (c.get_errno(), expected)
os.execve('/bin/echo', ['echo', 'still running'], {})
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"still running\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_executes_an_elf_written_to_a_temporary_file() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"import errno, os, shutil, subprocess

path = '/tmp/guest-python'
with open('/proc/self/exe', 'rb') as source, open(path, 'xb') as copy:
    shutil.copyfileobj(source, copy)
    os.fchmod(copy.fileno(), 0o644)

command = [path, '-S', '-c', 'import os; print(os.readlink("/proc/self/exe"))']
try:
    subprocess.run(command, check=True)
except PermissionError as failure:
    assert failure.errno == errno.EACCES
else:
    raise AssertionError('exec should require an executable file')

os.chmod(path, 0o755)
assert subprocess.check_output(command) == b'/tmp/guest-python\n'
print('temporary executable')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"temporary executable\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_working_directory_survives_rename_fork_and_exec() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"import os, subprocess

os.mkdir('/tmp/work')
os.chdir('/tmp/work')
with open('data', 'w') as output:
    output.write('payload')
directory = os.open('.', os.O_RDONLY | os.O_DIRECTORY)
os.rename('/tmp/work', '/tmp/moved')
assert os.getcwd() == '/tmp/moved'
os.chdir('/')
os.fchdir(directory)
os.close(directory)
assert open('data').read() == 'payload'
assert subprocess.check_output(['/bin/sh', '-c', 'pwd']) == b'/tmp/moved\n'
print('guest working directory')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"guest working directory\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_personality_follows_the_calling_thread_across_clone_and_exec() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, sys, threading
personality = ctypes.CDLL(None, use_errno=True).personality
personality.argtypes = [ctypes.c_ulong]
query = 0xffffffff
fixed = 0x40000
assert personality(query) == 0
assert personality(fixed) == 0
assert personality(query) == fixed
assert personality(8) == -1 and ctypes.get_errno() == errno.EINVAL
assert personality(query) == fixed
seen = []
def worker():
    seen.append(personality(0))
    seen.append(personality(query))
t = threading.Thread(target=worker)
t.start()
t.join()
assert seen == [fixed, 0], seen
assert personality(query) == fixed
pid = os.fork()
if not pid:
    assert personality(query) == fixed
    os.execv(sys.executable, [sys.executable, '-S', '-c',
             'import ctypes; assert ctypes.CDLL(None).personality(-1) == 0x40000'])
assert os.waitpid(pid, 0) == (pid, 0)
assert personality(0) == fixed
assert personality(query) == 0
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_thread_names_follow_fork_exec_and_thread_switches() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes, errno, os, threading
libc = ctypes.CDLL(None, use_errno=True)

def get_name():
    buf = ctypes.create_string_buffer(b'?' * 16, 16)
    assert libc.prctl(16, buf, 0, 0, 0) == 0
    assert buf.raw == buf.value.ljust(16, b'\0')
    return buf.value

def set_name(value):
    assert libc.prctl(15, value, 0, 0, 0) == 0
    assert get_name() == value.split(b'\0')[0][:15]

def comm(directory):
    with open('/proc/' + directory + '/comm', 'rb') as f:
        return f.read()

assert get_name() == b'python3'
for option in (15, 16):
    assert libc.prctl(option, None, 0, 0, 0) == -1 and ctypes.get_errno() == errno.EFAULT
assert get_name() == b'python3'
set_name(b'x' * 14 + b'\xfftail')
assert comm('self') == b'x' * 14 + b'\xff\n'
set_name(b'main\0tail')
pid = os.fork()
if not pid:
    assert get_name() == b'main'
    set_name(b'child')
    os.execv('/bin/sh', ['different-argv-zero', '-c',
                         'read name < /proc/self/comm; test "$name" = sh'])
assert os.waitpid(pid, 0)[1] == 0
assert get_name() == b'main'

seen = []
def worker():
    set_name(b'worker')
    tid = str(threading.get_native_id())
    assert os.readlink('/proc/thread-self') == f'{os.getpid()}/task/{tid}'
    assert 'comm' in os.listdir('/proc/thread-self')
    seen.append((comm('self'), comm('self/task/' + tid), comm('thread-self'), get_name()))

t = threading.Thread(target=worker)
t.start()
t.join()
assert seen == [(b'main\n', b'worker\n', b'worker\n', b'worker')]
assert get_name() == b'main'
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_python_threads_share_memory_and_synchronize() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import os
import select
import threading
import time

assert os.getresuid() == (0, 0, 0)
assert os.getresgid() == (0, 0, 0)

proc = os.open('/proc', os.O_DIRECTORY | os.O_RDONLY)
assert os.readlink('/proc/self') == str(os.getpid())
assert os.stat('self/task/', dir_fd=proc).st_nlink == 3
fds = os.open('self/fd/', os.O_DIRECTORY | os.O_RDONLY, dir_fd=proc)
file = os.open('/dev/null', os.O_RDONLY)
assert str(fds) in os.listdir('/proc/self/fd')
assert str(file) in os.listdir(fds)
assert os.stat(str(file), dir_fd=fds).st_ino == os.fstat(file).st_ino
assert os.readlink(str(file), dir_fd=fds) == '/dev/null'
os.close(file)
try:
    os.stat(str(file), dir_fd=fds)
except FileNotFoundError:
    pass
else:
    raise AssertionError('closed descriptor appeared in procfs')
os.close(fds)

started = [threading.Event(), threading.Event()]
release = threading.Event()
lock = threading.Lock()
thread_ids = set()
process_ids = set()
results = []

def worker(index):
    start = time.thread_time_ns()
    started[index].set()
    release.wait()
    assert time.thread_time_ns() > start
    with lock:
        thread_ids.add(threading.get_native_id())
        process_ids.add(os.getpid())
        results.append(index)

threads = [threading.Thread(target=worker, args=(index,)) for index in range(2)]
process_start = time.process_time_ns()
for thread in threads:
    thread.start()
for event in started:
    event.wait()
try:
    assert os.stat('self/task/', dir_fd=proc).st_nlink == 5
    assert set(os.listdir('/proc/self/task')) == {
        str(threading.get_native_id()), *(str(thread.native_id) for thread in threads)
    }
    for thread in threads:
        task = f'/proc/self/task/{thread.native_id}'
        with os.scandir(task) as entries:
            dirs = {e.name for e in entries if e.is_dir(follow_symlinks=False)}
        assert {'fd', 'fdinfo'} <= dirs
        assert os.stat(f'self/task/{thread.native_id}/', dir_fd=proc).st_nlink == 2 + len(dirs)
        assert os.sched_getscheduler(thread.native_id) == os.SCHED_OTHER
        assert os.sched_getparam(thread.native_id).sched_priority == 0
        assert os.sched_getaffinity(thread.native_id) == {0}
    assert not results
finally:
    release.set()
for thread in threads:
    thread.join()
assert sorted(results) == [0, 1]
assert len(thread_ids) == 2 and threading.get_native_id() not in thread_ids
assert process_ids == {os.getpid()}
assert time.process_time_ns() > process_start
assert time.process_time_ns() >= time.thread_time_ns()
assert os.stat('self/task/', dir_fd=proc).st_nlink == 3
try:
    os.sched_getscheduler(threads[0].native_id)
except ProcessLookupError:
    pass
else:
    raise AssertionError('exited thread remained schedulable')
os.close(proc)

reader, writer = os.pipe()
poll = select.poll()
poll.register(reader, select.POLLIN)
assert poll.poll(10) == []

def send():
    assert not threading.Event().wait(0.02)
    os.write(writer, b'hello')

sender = threading.Thread(target=send)
sender.start()
assert poll.poll() == [(reader, select.POLLIN)]
assert os.read(reader, 5) == b'hello'
sender.join()
os.close(reader)
os.close(writer)
print('guest threads synchronized')
"#;
    let output = run(Path::new(&image), &["python3", "-"], script.as_bytes())?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"guest threads synchronized\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_utimensat_handles_path_descriptor_and_omitted_times() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes, errno, os, struct
libc = ctypes.CDLL(None, use_errno=True)
cwd, empty, nofollow = -100, 0x1000, 0x100
now, omit = (1 << 30) - 1, (1 << 30) - 2

def update(fd, path, times, flags=0, error=0):
    if isinstance(times, tuple):
        times = (ctypes.c_int64 * 4)(*times)
    rc = libc.syscall(88, fd, path, times, flags)  # AArch64 utimensat
    assert (0 if rc == 0 else ctypes.get_errno()) == error, (rc, ctypes.get_errno(), error)

def pair(path):
    st = os.fstat(path) if isinstance(path, int) else os.lstat(path)
    return st.st_atime_ns, st.st_mtime_ns

os.chdir('/tmp')
os.mkdir('times')
directory = os.open('times', os.O_RDONLY | os.O_DIRECTORY)
fd = os.open('times/f', os.O_RDWR | os.O_CREAT, 0o600)
os.symlink('f', 'times/link')
os.utime('link', ns=(-123, 9876543210), dir_fd=directory)
assert pair(fd) == (-123, 9876543210), pair(fd)
update(directory, b'link', (42, 1, 0, 0), nofollow)
assert pair('times/link') == (42000000001, 0)
assert pair(fd) == (-123, 9876543210)
update(fd, None, (0, 0, 0, omit))
assert pair('times/f') == (0, 9876543210)
update(fd, b'', (0, omit, 0, 13), empty)
assert pair(fd) == (0, 13)
update(cwd, b'times', (17, 0, 23, 5))
assert pair(directory) == (17000000000, 23000000005)
update(cwd, b'missing', (0, omit, 0, omit), -1)
update(cwd, b'missing', (0, -1, 0, now), error=errno.ENOENT)
update(fd, None, (0, 10**10, 0, omit), error=errno.EINVAL)
update(fd, None, (0, omit, 0, -1), error=errno.EINVAL)
update(fd, None, 1, error=errno.EFAULT)
update(fd, None, None, nofollow, errno.EINVAL)
update(-1, None, None, error=errno.EBADF)
update(fd, b'', None, error=errno.ENOENT)
assert pair(fd) == (0, 13)
watch = libc.inotify_init1(os.O_NONBLOCK)
assert libc.inotify_add_watch(watch, b'times/f', 7) >= 0
for spec, mask in [((0, now, 0, omit), 1), ((0, omit, 0, now), 2), (None, 4)]:
    update(fd, None, spec)
    assert struct.unpack_from('iI', os.read(watch, 256))[1] == mask
a, m = pair(fd)
assert a == m and a > 0
os.unlink('times/f')
update(fd, b'', (10, 0, 20, 1), empty)
assert pair(fd) == (10000000000, 20000000001)
os.fchmod(fd, 0o666)
os.setuid(65534)
update(fd, None, None)
update(fd, None, (0, now, 0, now))
update(fd, None, (0, now, 0, omit), error=errno.EPERM)
update(fd, None, (1, 0, 2, 0), error=errno.EPERM)
print('utimensat ok')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"utimensat ok\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_truncate_follows_paths_and_updates_open_files() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes, errno, os, struct

def fails(path, length, expected):
    try:
        os.truncate(path, length)
    except OSError as error:
        assert error.errno == expected, (path, error)
    else:
        raise AssertionError((path, length))

os.chdir('/tmp')
fails('missing', -1, errno.EINVAL)
fails('missing', 0, errno.ENOENT)
fails('', 0, errno.ENOENT)
fails('.', 0, errno.EISDIR)
fails('/dev/null', 0, errno.EINVAL)
os.truncate('/etc/passwd', 0)
assert os.stat('/etc/passwd').st_size == 0
os.mkfifo('fifo')
fails('fifo', 0, errno.EINVAL)
os.symlink('target', 'link')
fails('link', 0, errno.ENOENT)
with open('target', 'w+b', buffering=0) as out:
    out.write(b'abcdef')
    libc = ctypes.CDLL(None)
    watch = libc.inotify_init1(os.O_NONBLOCK)
    assert watch >= 0
    wd = libc.inotify_add_watch(watch, b'target', 2)  # IN_MODIFY
    assert wd >= 0
    os.truncate('link', 2)
    assert struct.unpack('iIII', os.read(watch, 16)) == (wd, 2, 0, 0)
    os.close(watch)
    assert out.tell() == 6 and os.fstat(out.fileno()).st_size == 2
    os.truncate('/tmp/target', 8193)
    assert os.pread(out.fileno(), 8193, 0) == b'ab' + bytes(8191)
    os.truncate('/proc/self/fd/%d' % out.fileno(), 0)
    assert os.stat('target').st_size == 0
os.chmod('target', 0o444)
os.setuid(65534)
fails('target', 3, errno.EACCES)
print('truncate ok')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"truncate ok\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_user_xattrs_follow_inodes_and_enforce_access() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes, errno, os, stat, struct

def fails(expected, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except OSError as e:
        assert e.errno == expected, (fn, e)
    else:
        raise AssertionError((fn, expected))

os.chdir('/tmp')
name = 'user.test'
assert os.listxattr('/etc/passwd') == []
fails(errno.ENODATA, os.getxattr, '/etc/passwd', name)
os.setxattr('/etc/passwd', name, b'1')
assert os.getxattr('/etc/passwd', name) == b'1'
os.removexattr('/etc/passwd', name)
assert os.listxattr('/etc/passwd') == []
fails(errno.ENOENT, os.listxattr, 'missing')
fails(errno.EBADF, os.listxattr, 12345)
os.mknod('target', 0o600)
os.mknod('other', stat.S_IFREG | 0o600)
assert stat.S_ISREG(os.stat('target').st_mode)
assert stat.S_ISREG(os.stat('other').st_mode)
fails(errno.EEXIST, os.mknod, 'target', 0o600)
os.symlink('target', 'link')
assert not os.listxattr('target')
fd = os.open('target', os.O_RDONLY)
os.utime('target', ns=(123, 456))
libc = ctypes.CDLL(None, use_errno=True)
watch = libc.inotify_init1(os.O_NONBLOCK)
wd = libc.inotify_add_watch(watch, b'target', 4)
assert wd >= 0
os.setxattr(fd, name, b'a\0b', os.XATTR_CREATE)
assert struct.unpack('iIII', os.read(watch, 16)) == (wd, 4, 0, 0)
assert os.fstat(fd).st_mtime_ns == 456
assert os.getxattr('link', name) == b'a\0b'
assert os.getxattr('/proc/self/fd/%d' % fd, name) == b'a\0b'
assert os.listxattr(fd) == [name]
assert not os.listxattr('link', follow_symlinks=False)
fails(errno.ENODATA, os.getxattr, 'link', name, follow_symlinks=False)
fails(errno.EPERM, os.setxattr, 'link', name, b'1', follow_symlinks=False)
fails(errno.EEXIST, os.setxattr, 'link', name, b'1', os.XATTR_CREATE)
fails(errno.ENODATA, os.setxattr, fd, 'user.other', b'1', os.XATTR_REPLACE)
fails(errno.ERANGE, os.setxattr, fd, 'a' * 256, b'1')
fails(errno.E2BIG, os.setxattr, fd, name, bytes(65537))
fails(errno.EINVAL, os.setxattr, fd, name, b'1', 4)
fails(errno.EINVAL, os.setxattr, fd, 'user.', b'')
fails(errno.EOPNOTSUPP, os.setxattr, fd, 'unknown.test', b'')
assert libc.fgetxattr(fd, name.encode(), None, 0) == 3
assert libc.flistxattr(fd, None, 0) == len(name) + 1
buf = ctypes.create_string_buffer(b'abc')
assert libc.fgetxattr(fd, name.encode(), buf, 1) == -1
assert ctypes.get_errno() == errno.ERANGE and buf.value == b'abc'
assert libc.flistxattr(fd, buf, 1) == -1
assert ctypes.get_errno() == errno.ERANGE and buf.value == b'abc'
assert libc.fgetxattr(fd, name.encode(), None, 3) == -1
assert ctypes.get_errno() == errno.EFAULT
os.setxattr('target', name, b'', os.XATTR_REPLACE)
assert os.getxattr(fd, name) == b''
os.rename('target', 'renamed')
os.unlink('renamed')
os.setxattr(fd, name, b'z')
assert os.getxattr(fd, name) == b'z'
os.removexattr(fd, name)
assert not os.listxattr(fd)
fails(errno.ENODATA, os.removexattr, fd, name)
os.close(fd)
os.close(watch)

directory = os.open('.', os.O_DIRECTORY)
os.setxattr('other', name, b'val')
os.mkdir('dir')
os.setxattr('dir', name, b'123')
assert os.getxattr('dir', name) == b'123'
os.removexattr('dir', name)
# The four Linux arm64 *xattrat syscalls accept a directory fd or AT_EMPTY_PATH.
value = ctypes.create_string_buffer(b'abc')
args = struct.pack('QII', ctypes.addressof(value), 3, os.XATTR_CREATE)
assert libc.syscall(463, directory, b'dir', 0, name.encode(), args, 16) == 0
buf = ctypes.create_string_buffer(64)
args = struct.pack('QII', ctypes.addressof(buf), len(buf), 0)
assert libc.syscall(464, directory, b'dir', 0, name.encode(), args, 16) == 3
assert buf.value == b'abc'
subdir = os.open('dir', os.O_DIRECTORY)
assert libc.syscall(465, subdir, b'', 0x1000, buf, len(buf)) == len(name) + 1
assert buf.value == name.encode()
assert libc.syscall(466, subdir, None, 0x1000, name.encode()) == 0
assert not os.listxattr(subdir)
os.close(subdir)
os.close(directory)
path_fd = os.open('other', os.O_PATH)
fails(errno.EBADF, os.listxattr, path_fd)
os.close(path_fd)
os.chmod('other', 0o600)
os.setuid(65534)
fails(errno.EACCES, os.getxattr, 'other', name)
fails(errno.EACCES, os.setxattr, 'other', name, b'bad')
fails(errno.EPERM, os.setxattr, '.', name, b'bad')
print('xattr ok')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"xattr ok\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_inotify_tracks_inodes_across_edits_and_moves() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes, errno, fcntl, os, select, struct, termios
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
assert fd >= 0
assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK
assert fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
watch = lambda path, mask: libc.inotify_add_watch(fd, path, mask)
def read_events():
    pending, = struct.unpack('i', fcntl.ioctl(fd, termios.FIONREAD, bytes(4)))
    data = os.read(fd, 65536)
    assert len(data) == pending
    events = []
    while data:
        wd, mask, cookie, size = struct.unpack_from("iIII", data)
        assert size % 16 == 0
        events.append((wd, mask, cookie, data[16:16+size].rstrip(b'\0')))
        data = data[16+size:]
    return events
os.mkdir('/tmp/watch')
os.chdir('/tmp/watch')
assert watch(b'missing', 2) == -1 and ctypes.get_errno() == errno.ENOENT
assert watch(b'.', 0) == -1 and ctypes.get_errno() == errno.EINVAL
directory = watch(b'.', 0xfff)
assert directory > 0
assert watch(b'.', 0x10000002) == -1 and ctypes.get_errno() == errno.EEXIST
ep = select.epoll()
ep.register(fd, select.EPOLLIN | select.EPOLLET)
assert ep.poll(0) == []
pid = os.fork()
if pid == 0:
    with open('draft', 'wb') as out:
        out.write(b'text')
    os._exit(0)
assert ep.poll(10) == [(fd, select.EPOLLIN)]
assert os.waitpid(pid, 0) == (pid, 0)
assert select.select([fd], [], [], 0)[0] == [fd]
try:
    os.read(fd, 31)
    assert False
except OSError as error:
    assert error.errno == errno.EINVAL
created = read_events()
assert created == [(directory, event, 0, b'draft') for event in (256, 32, 2, 8)], created
assert watch(b'draft', 0x01000002) == -1 and ctypes.get_errno() == errno.ENOTDIR
item = watch(b'draft', 2048 | 1024 | 2)
assert item > 0 and directory != item
os.rename('draft', 'final')
assert ep.poll(0) == [(fd, select.EPOLLIN)]
moved = read_events()
cookie = moved[0][2]
assert cookie and moved == [(directory, 64, cookie, b'draft'), (directory, 128, cookie, b'final'), (item, 2048, 0, b'')], moved
with open('final', 'ab') as out:
    copy = os.dup(out.fileno())
    out.write(b'!')
edited = read_events()
assert (directory, 2, 0, b'final') in edited and (item, 2, 0, b'') in edited
assert all(mask != 8 for _, mask, _, _ in edited)
os.close(copy)
assert read_events() == [(directory, 8, 0, b'final')]
os.unlink('final')
deleted = read_events()
assert (item, 1024, 0, b'') in deleted and (item, 0x8000, 0, b'') in deleted
assert (directory, 512, 0, b'final') in deleted
assert libc.inotify_rm_watch(fd, directory) == 0
assert read_events() == [(directory, 0x8000, 0, b'')]
try:
    os.read(fd, 32)
    assert False
except BlockingIOError:
    pass
print('inotify ok')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"inotify ok\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_background_job_runs_while_shell_waits_on_piped_input() -> anyhow::Result<()> {
    let mut child = runner()
        .arg("--no-tty")
        .arg(image()?)
        .arg("sh")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().context("Missing shell input")?;
    let output = child.stdout.as_mut().context("Missing shell output")?;
    input.write_all(b"(echo child) </dev/null &\n")?;
    let mut events = [PollFd::new(&*output, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: 15,
        tv_nsec: 0,
    };
    let ready = poll(&mut events, Some(&timeout))?;
    drop(input);
    let output = child.wait_with_output()?;
    assert_ne!(ready, 0, "No output before the input pipe closed");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"child\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_statfs_agrees_with_mounts_and_tracks_open_files() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os

with open('/proc/self/mountinfo') as f:
    entries = {row[4]: row for row in map(str.split, f)}
with open('/proc/mounts') as f:
    mounts = {row[1]: row for row in map(str.split, f)}
for path in ('/', '/tmp', '/dev/shm', '/proc'):
    # /tmp can be part of the root mount.
    point = path
    while point not in entries:
        assert point != '/', entries
        point = os.path.dirname(point)
    row = entries[point]
    dev = os.stat(path).st_dev
    assert row[2] == f'{os.major(dev)}:{os.minor(dev)}'
    kind, source = row[row.index('-')+1:][:2]
    assert (kind, source) == (mounts[point][2], mounts[point][0])
    fs = os.statvfs(path)
    access = 'ro' if fs.f_flag & os.ST_RDONLY else 'rw'
    for flags in (row[5], mounts[point][3]):
        assert {'rw', 'ro'}.intersection(flags.split(',')) == {access}
    fd = os.open(path, os.O_PATH)
    assert os.fstatvfs(fd).f_fsid == fs.f_fsid
    os.close(fd)

def error(expected, fn, *args):
    try:
        fn(*args)
    except OSError as exc:
        assert exc.errno == expected, exc
    else:
        raise AssertionError((fn, args))

os.symlink('/dev/shm', '/tmp/link')
assert os.statvfs('/tmp/link').f_fsid == os.statvfs('/dev/shm').f_fsid
assert os.statvfs('/tmp/link').f_fsid != os.statvfs('/tmp').f_fsid
os.unlink('/tmp/link')
os.symlink('loop', '/tmp/loop')
error(errno.ELOOP, os.statvfs, '/tmp/loop')
os.unlink('/tmp/loop')
error(errno.ENOENT, os.statvfs, '/tmp/link')
error(errno.ENOTDIR, os.statvfs, '/dev/null/child')
libc = ctypes.CDLL(None, use_errno=True)
assert libc.statfs(b'/', None) == -1 and ctypes.get_errno() == errno.EFAULT

# Create the parent before sampling so overlayfs has already copied up
# /tmp. A sparse truncate alone does not allocate data blocks on Linux.
directory = '/tmp/statfs'
os.mkdir(directory)
before = os.statvfs(directory)
shm = os.statvfs('/dev/shm')
assert 0 < before.f_bavail <= before.f_bfree <= before.f_blocks
path = directory + '/file'
fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
data = b'x' * (2 * before.f_frsize)
assert os.write(fd, data) == len(data)
os.unlink(path)
assert os.pread(fd, len(data), 0) == data
used = os.fstatvfs(fd)
assert used.f_fsid == before.f_fsid
assert used.f_bfree == before.f_bfree - 2
assert used.f_ffree == before.f_ffree - 1
assert used.f_fsid != shm.f_fsid
assert libc.fstatfs(fd, None) == -1 and ctypes.get_errno() == errno.EFAULT
other = os.dup(fd)
os.close(fd)
error(errno.EBADF, os.fstatvfs, fd)
os.ftruncate(other, before.f_frsize)
assert os.statvfs('/tmp').f_bfree == before.f_bfree - 1
os.close(other)
assert os.statvfs(directory) == before
assert os.statvfs('/dev/shm') == shm
os.rmdir(directory)
print('statfs ok')
"#;
    let output = runner()
        .arg(image()?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"statfs ok\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_exit_releases_only_the_exiting_process_file_handles() -> anyhow::Result<()> {
    let script = r#"
import os, sys

# Copy the parent directory up before measuring the file's lifetime.
# Its inode and directory blocks stay allocated after the file is gone.
os.mkdir('/tmp/lifetime')
path = '/tmp/lifetime/held'

def open_unlinked():
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    os.unlink(path)
    os.write(fd, b'x' * 8192)
    return fd

def wait(pid):
    assert os.waitpid(pid, 0) == (pid, 0)

before = os.statvfs('/tmp')
pid = os.fork()
if pid == 0:
    open_unlinked()
    os._exit(0)
wait(pid)
assert os.statvfs('/tmp') == before

fd = open_unlinked()
held = os.statvfs('/tmp')
assert held.f_bfree < before.f_bfree and held.f_ffree < before.f_ffree
pid = os.fork()
if pid == 0:
    os._exit(0)
wait(pid)
assert os.statvfs('/tmp') == held
assert os.pread(fd, 1, 0) == b'x'
os.close(fd)
assert os.statvfs('/tmp') == before

fd = open_unlinked()
os.set_inheritable(fd, True)
code = f"import os; assert os.pread({fd}, 1, 0) == b'x'"
wait(os.posix_spawn(sys.executable, [sys.executable, '-S', '-c', code], os.environ))
assert os.pread(fd, 1, 0) == b'x'
os.close(fd)
assert os.statvfs('/tmp') == before
print('file lifetime ok')
"#;
    let output = runner()
        .arg(image()?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"file lifetime ok\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_tmp_supports_sqlite_and_open_file_lifetimes() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import errno
import fcntl
import os
import sqlite3
import subprocess
import sys
import time

directory = '/tmp/kakuji-tests'
assert os.access('/tmp', os.R_OK | os.W_OK | os.X_OK)
assert os.access('/etc', os.W_OK)
try:
    os.mkdir('/')
except FileExistsError:
    pass
else:
    raise AssertionError('mkdir succeeded on the existing root')
mask = os.umask(0o077)
os.mkdir(directory, 0o777)
assert os.stat(directory).st_mode & 0o7777 == 0o700
os.mkdir(directory + '/sticky', 0o1755)
assert os.stat(directory + '/sticky').st_mode & 0o7777 == 0o1700
os.rmdir(directory + '/sticky')
fd = os.open(directory + '/file', os.O_CREAT | os.O_RDWR, 0o1444)
assert os.fstat(fd).st_mode & 0o7777 == 0o1400
os.close(fd)
os.unlink(directory + '/file')
os.umask(mask)
path = directory + '/test.db'
with sqlite3.connect(path) as db:
    db.execute('create table items (value text)')
    db.execute('insert into items values (?)', ('persisted in the guest',))
db.close()
assert os.listdir(directory) == ['test.db']
assert os.stat(path).st_size > 0
subprocess.run([sys.executable, '-c', '''
import sqlite3
import sys
with sqlite3.connect(sys.argv[1]) as db:
    assert db.execute('select * from items').fetchall() == [('persisted in the guest',)]
''', path], check=True)
with open(path, 'rb') as reader:
    os.unlink(path)
    assert os.fstat(reader.fileno()).st_nlink == 0
    assert reader.read(16) == b'SQLite format 3\0'
dir_fd = os.open(directory, os.O_DIRECTORY)
os.mkdir('nested', dir_fd=dir_fd)
lock_fd = os.open('lock', os.O_CREAT | os.O_RDWR, 0o600, dir_fd=dir_fd)
assert os.stat('lock', dir_fd=dir_fd).st_size == 0
created_mtime = os.fstat(lock_fd).st_mtime_ns
assert abs(time.time_ns() - created_mtime) < 60_000_000_000
time.sleep(0.001)
assert os.write(lock_fd, b'abcdef') == 6
assert os.stat('lock', dir_fd=dir_fd).st_mtime_ns > created_mtime
assert os.pwritev(lock_fd, [b'X', b'YZ'], 1) == 3
assert os.lseek(lock_fd, 0, os.SEEK_CUR) == 6
first, second = bytearray(2), bytearray(3)
assert os.preadv(lock_fd, [first, second], 0) == 5
assert first + second == b'aXYZe'
assert os.lseek(lock_fd, 0, os.SEEK_CUR) == 6
fcntl.lockf(lock_fd, fcntl.LOCK_EX, 4, 2)
subprocess.run([sys.executable, '-c', '''
import errno
import fcntl
import sys
with open(sys.argv[1], 'r+b') as lock:
    try:
        fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB, 2, 3)
    except OSError as error:
        assert error.errno == errno.EAGAIN
    else:
        raise AssertionError('the child acquired an overlapping lock')
    fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 6)
''', directory + '/lock'], check=True)
os.close(os.dup(lock_fd))
subprocess.run([sys.executable, '-c', '''
import fcntl
import sys
with open(sys.argv[1], 'r+b') as lock:
    fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB, 2, 3)
''', directory + '/lock'], check=True)
os.close(lock_fd)
os.unlink('lock', dir_fd=dir_fd)
os.rmdir('nested', dir_fd=dir_fd)
os.close(dir_fd)
os.rmdir(directory)
assert not os.path.exists(directory)
with open('/etc/passwd', 'r+b') as existing:
    assert existing.read(1)
try:
    open(directory + '/missing', 'wb')
except OSError as error:
    assert error.errno == errno.ENOENT
else:
    raise AssertionError('created a file under a missing directory')
with open('/tmp/kakuji-guest-only', 'w') as marker:
    marker.write('guest data')
print('sqlite file ok')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"sqlite file ok\n");
    assert!(output.stderr.is_empty());
    let other = run(
        Path::new(&image),
        &[
            "--",
            "python3",
            "-c",
            "import os; assert not os.path.exists('/tmp/kakuji-guest-only')",
        ],
        b"",
    )?;
    assert!(
        other.status.success(),
        "{}",
        String::from_utf8_lossy(&other.stderr)
    );
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_tmp_links_resolve_inside_the_guest() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import errno
import os
import socket
import stat

def expect_error(code, operation, *args, **kwargs):
    try:
        operation(*args, **kwargs)
    except OSError as error:
        assert error.errno == code, error
    else:
        raise AssertionError(f'{operation.__name__} succeeded')

os.chdir('/tmp')
os.mkdir('profile')
directory = os.open('profile', os.O_DIRECTORY)
os.symlink('../server', 'socket', dir_fd=directory)
assert os.readlink('socket', dir_fd=directory) == '../server'
assert stat.S_ISLNK(os.lstat('profile/socket').st_mode)
assert os.lstat('profile/socket').st_size == len('../server')
expect_error(errno.ENOENT, os.stat, 'profile/socket')
expect_error(errno.EEXIST, os.open, 'profile/socket', os.O_CREAT | os.O_EXCL)
expect_error(errno.ELOOP, os.open, 'profile/socket', os.O_NOFOLLOW)
with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as client:
    server.bind('server')
    server.listen()
    client.connect('profile/socket')
    with server.accept()[0] as peer:
        client.sendall(b'ok')
        assert peer.recv(2) == b'ok'

os.symlink('profile', 'alias')
assert os.stat('alias/').st_ino == os.stat('profile').st_ino
expect_error(errno.ENOTDIR, os.rmdir, 'alias/')
os.unlink('alias/socket')
assert stat.S_ISSOCK(os.lstat('server').st_mode)

os.symlink('/bin', 'image')
assert os.stat('image/sh').st_ino == os.stat('/bin/sh').st_ino
os.symlink('cycle', 'cycle')
expect_error(errno.ELOOP, os.stat, 'cycle')
print('guest symlinks ok')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"guest symlinks ok\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn rust_cpu_uses_a_shared_memory_budget_by_default() -> anyhow::Result<()> {
    let script = r#"
import ctypes, mmap
with open('/proc/meminfo') as info:
    total = int(info.readline().split()[1]) * 1024
sysinfo = ctypes.create_string_buffer(112)
assert ctypes.CDLL(None).sysinfo(sysinfo) == 0
assert int.from_bytes(sysinfo.raw[32:40], 'little') == total
assert 0 < total <= 4 * 1024 ** 3
size = 72 * 1024 * 1024
with mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as data:
    for offset in range(0, size, 4096):
        data[offset] = 42
    assert data[-4096] == 42
    data.madvise(mmap.MADV_DONTNEED)
    assert data[-4096] == 0
"#;
    let output = Command::new(KAKUJI_BIN)
        .arg("run")
        .arg(image()?)
        .args(["--", "python3", "-c", script])
        .stdin(Stdio::null())
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn selected_guest_memory_is_shared_across_processes() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes
import mmap
import os
import signal
import struct
import sys

size = int(sys.argv[1]) << 20
total = int(open('/proc/meminfo').readline().split()[1]) << 10
info = ctypes.create_string_buffer(112)
assert ctypes.CDLL(None).sysinfo(info) == 0
totalram = struct.unpack_from('<Q', info, 32)[0]
unit = struct.unpack_from('<I', info, 104)[0]
assert totalram * unit == total, (totalram, unit, total)
# Linux reserves RAM for the kernel and its page metadata.
assert size * 3 // 4 < total < size, (size, total)

flags = mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS
page = mmap.PAGESIZE
length = size // 2
data = mmap.mmap(-1, length, flags=flags)
data[::page] = b'A' * (length // page)
child = os.fork()
if child == 0:
    # Keep the parent available to check the result of guest memory pressure.
    with open('/proc/self/oom_score_adj', 'w') as f:
        f.write('1000')
    another = mmap.mmap(-1, length, flags=flags)
    another[::page] = b'B' * (length // page)
    os._exit(3)
status = os.waitpid(child, 0)[1]
assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL, status
assert data[::page] == b'A' * (length // page)
data[::page] = b'C' * (length // page)
assert data[::page] == b'C' * (length // page)
data.madvise(mmap.MADV_DONTNEED)
assert data[::page] == bytes(length // page)
print('guest memory budget ok')
"#;
    for mib in ["64", "128"] {
        let output = Command::new(KAKUJI_BIN)
            .args(["run", "--memory", &format!("{mib}M")])
            .arg(&image)
            .args(["--", "python3", "-c", script, mib])
            .stdin(Stdio::null())
            .output()?;
        assert!(
            output.status.success(),
            "{mib} MiB: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"guest memory budget ok\n", "{mib} MiB");
    }
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_tmp_rejects_final_dot_entries_without_changing_the_tree() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes, errno, os

def fails(code, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except OSError as error:
        assert error.errno == code, (fn, args, error)
    else:
        raise AssertionError((fn, args))

os.chdir('/tmp')
os.makedirs('a/b')
os.mkdir('d')
os.symlink('a/b', 'link')
open('file', 'w').close()
fd = os.open('a', os.O_DIRECTORY)
original = {path: os.stat(path).st_ino for path in ('a', 'a/b', 'd')}
libc = ctypes.CDLL(None, use_errno=True)
for leaf, code in (('.', errno.EINVAL), ('..', errno.ENOTEMPTY)):
    path = 'a/b/' + leaf
    fails(errno.EBUSY, os.rename, path, 'c')
    fails(errno.EBUSY, os.rename, 'd', path)
    fails(code, os.rmdir, path)
    fails(code, os.rmdir, 'link/' + leaf + '//')
    fails(errno.EISDIR, os.unlink, path)
    fails(errno.ENOENT, os.rmdir, 'missing/' + leaf)
    fails(errno.ENOTDIR, os.rmdir, 'file/' + leaf)
    fails(errno.ENOENT, os.rename, path, 'missing/c')
    fails(errno.ENOTDIR, os.rename, 'file/' + leaf, 'c')
    fails(errno.EBUSY, os.rename, 'b/' + leaf, 'c', src_dir_fd=fd)
    fails(errno.EBUSY, os.rename, 'd', 'b/' + leaf, dst_dir_fd=fd)
    fails(code, os.rmdir, 'b/' + leaf, dir_fd=fd)
    # AArch64 renameat2 checks the old component before RENAME_NOREPLACE.
    for flags, expected in ((1, errno.EEXIST), (2, errno.EBUSY)):
        assert libc.syscall(276, -100, b'd', -100, path.encode(), flags) == -1
        assert ctypes.get_errno() == expected
        assert libc.syscall(276, -100, path.encode(), -100, b'd', flags) == -1
        assert ctypes.get_errno() == errno.EBUSY
    assert not os.path.exists('c')
    assert all(os.stat(path).st_ino == ino for path, ino in original.items())

# Ordinary lookups and intermediate dot components still walk directories.
assert os.stat('a/b/..').st_ino == original['a']
os.rename('./b/../b/', '../d/.../', src_dir_fd=fd, dst_dir_fd=fd)
assert os.stat('d/...').st_ino == original['a/b']
os.rmdir('d/./.../')
os.close(fd)
os.chmod('d', 0)
os.setuid(65534)
fails(errno.EACCES, os.rmdir, 'd/.')
fails(errno.EACCES, os.rename, 'd/..', 'c')
print('final components ok')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"final components ok\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_tmp_renames_open_files_and_directory_trees() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes
import errno
import os

base = '/tmp/rename-test'
os.mkdir(base)
base_fd = os.open(base, os.O_DIRECTORY)
original = base + '/original'
staged = base + '/staged'
with open(original, 'wb') as output:
    output.write(b'old')
with open(staged, 'wb') as output:
    output.write(b'new')
with open(original, 'rb') as old, open(staged, 'rb') as new:
    os.replace('staged', 'original', src_dir_fd=base_fd, dst_dir_fd=base_fd)
    assert os.fstat(old.fileno()).st_nlink == 0
    assert old.read() == b'old'
    assert os.stat(original).st_ino == os.fstat(new.fileno()).st_ino
    assert new.read() == b'new'
    assert not os.path.lexists(staged)

os.mkdir(base + '/directory')
directory_fd = os.open('directory', os.O_DIRECTORY, dir_fd=base_fd)
child_fd = os.open('child', os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=directory_fd)
os.close(child_fd)
os.rename(base + '/directory', base + '/moved')
assert os.stat('child', dir_fd=directory_fd).st_ino == os.stat(base + '/moved/child').st_ino
assert not os.path.lexists(base + '/directory')

syscall = ctypes.CDLL(None, use_errno=True).syscall
sys_renameat2 = 276
assert syscall(sys_renameat2, base_fd, b'original', base_fd, b'moved', 1) == -1
assert ctypes.get_errno() == errno.EEXIST
assert syscall(sys_renameat2, base_fd, b'original', base_fd, b'moved', 2) == 0
assert os.stat('child', dir_fd=directory_fd).st_ino == os.stat(original + '/child').st_ino
with open(base + '/moved', 'rb') as reader:
    assert reader.read() == b'new'

for source, dest, expected in (
    (original, original + '/cycle', errno.EINVAL),
    (base + '/moved', '/dev/shm/renamed', errno.EXDEV),
):
    try:
        os.rename(source, dest)
    except OSError as error:
        assert error.errno == expected
    else:
        raise AssertionError((source, dest))
os.close(directory_fd)
os.close(base_fd)
print('tmp rename ok')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"tmp rename ok\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn python_can_spawn_a_guest_command() -> anyhow::Result<()> {
    let image = image()?;
    let output = run(
        Path::new(&image),
        &[
            "--",
            "python3",
            "-c",
            r#"
import os
import select
import subprocess
subprocess.run(["ls", "-la"], check=True)
quiet, writer = os.pipe()
try:
    assert select.select([quiet], [], [], 0) == ([], [], [])
    with subprocess.Popen(
        ["/bin/sh", "-c", "printf ready"], stdout=subprocess.PIPE
    ) as child:
        assert select.select([quiet, child.stdout], [], [], 10) == ([child.stdout], [], [])
        assert child.stdout.read() == b"ready"
        assert child.wait() == 0
finally:
    os.close(quiet)
    os.close(writer)
subprocess.run(["/proc/self/exe", "-c", """
import os
pid = os.getpid()
assert all(os.getpid() == pid for _ in range(5000))
print("exec through proc")
"""], check=True)
"#,
        ],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains(" usr"));
    assert!(output.stdout.ends_with(b"exec through proc\n"));
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn named_unix_socket_transfers_a_sealed_memfd_and_fifo_exchanges_bytes() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"import array, errno, fcntl, mmap, os, socket, stat

fifo = '/tmp/wayland-log'
os.mkfifo(fifo, 0o600)
assert stat.S_ISFIFO(os.stat(fifo).st_mode)
try:
    os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
except OSError as error:
    assert error.errno == errno.ENXIO
else:
    raise AssertionError('a FIFO writer opened without a reader')

child = os.fork()
if child == 0:
    output = os.open(fifo, os.O_WRONLY)
    assert os.write(output, b'!') == 1
    assert os.writev(output, [b'guest', b' log']) == 9
    os.close(output)
    os._exit(0)
inp = os.open(fifo, os.O_RDONLY)
assert os.read(inp, 1) == b'!'
assert os.read(inp, 9) == b'guest log'
assert os.read(inp, 1) == b''
os.close(inp)
assert os.waitpid(child, 0) == (child, 0)

with socket.socket(socket.AF_UNIX) as listener:
    path = '/tmp/wayland-test'
    listener.bind(path)
    listener.listen(2)
    assert stat.S_ISSOCK(os.stat(path).st_mode)
    child = os.fork()
    if child == 0:
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(path)
            assert client.getpeername() == path
            data, ancillary, _, _ = client.recvmsg(1, socket.CMSG_SPACE(4))
            assert data == b'K'
            _, kind, passed = ancillary[0]
            assert kind == socket.SCM_RIGHTS
            fd = array.array('i', passed)[0]
            with mmap.mmap(fd, 6, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ) as contents:
                assert contents[:] == b'keymap'
            assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) & fcntl.F_SEAL_WRITE
            os.close(fd)
        os._exit(0)
    connection, _ = listener.accept()
    with connection:
        fd = os.memfd_create('keymap', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        os.posix_fallocate(fd, 0, 6)
        with mmap.mmap(fd, 6, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE) as contents:
            contents[:] = b'keymap'
            try:
                fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE)
            except OSError as error:
                assert error.errno == errno.EBUSY
            else:
                raise AssertionError('sealed while a writable mapping was live')
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK)
        assert connection.sendmsg([b'K'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))]) == 1
        os.close(fd)
    assert os.waitpid(child, 0) == (child, 0)
print('guest display transport primitives')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"guest display transport primitives\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn unix_datagram_socketpair_preserves_messages_and_peer_shutdown_semantics() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import errno, select, socket

def expect_errno(code, call, *args):
    try:
        call(*args)
    except OSError as error:
        assert error.errno == code, error
    else:
        raise AssertionError(f'expected errno {code}')

left, right = socket.socketpair(type=socket.SOCK_DGRAM)
with left, right, socket.socket() as listener:
    assert left.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_DGRAM
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    expect_errno(errno.EAGAIN, left.recvfrom, 32, socket.MSG_DONTWAIT)
    assert right.send(b'first') == 5
    assert right.send(b'') == 0
    assert right.send(b'last') == 4
    assert select.select([listener, left], [], [], 0)[0] == [left]
    assert left.recvmsg(2, 0, socket.MSG_PEEK) == (b'fi', [], socket.MSG_TRUNC, None)
    assert left.recv(3) == b'fir'
    assert left.recv(1) == b''
    assert left.recv(32) == b'last'
    right.shutdown(socket.SHUT_WR)
    assert not select.select([left], [], [], 0)[0]
    assert left.send(b'ack') == 3 and right.recv(8) == b'ack'
    right.close()
    assert not select.select([left], [], [], 0)[0]
    expect_errno(errno.EAGAIN, left.recv, 8, socket.MSG_DONTWAIT)
    expect_errno(errno.ECONNREFUSED, left.send, b'x')
    expect_errno(errno.ENOTCONN, left.send, b'x')
    expect_errno(errno.ENOTCONN, left.getpeername)
    left.shutdown(socket.SHUT_RD)
    expect_errno(errno.EAGAIN, left.recv, 8, socket.MSG_DONTWAIT)
    assert left.recv(8) == b''
print('unix datagram socketpair')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"unix datagram socketpair\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn unix_socketpair_transfers_packets_between_guest_processes() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import os, socket, struct, subprocess, sys

child_code = """
import os, socket, sys
with socket.socket(fileno=int(sys.argv[1])) as peer:
    assert peer.family == socket.AF_UNIX
    assert peer.type == socket.SOCK_SEQPACKET
    data, ancillary, flags, address = peer.recvmsg(2, 0, socket.MSG_PEEK)
    assert (data, ancillary, flags, address) == (b'ab', [], socket.MSG_TRUNC, None)
    assert os.read(peer.fileno(), 2) == b'ab'
    assert peer.recv(8) == b'second'
    assert peer.recv(8) == b''
    assert os.write(peer.fileno(), b'reply') == 5
"""

left, right = socket.socketpair(type=socket.SOCK_SEQPACKET)
with left, right:
    assert left.getpeername() == ''
    left.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    assert left.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
    assert struct.unpack('=iII', left.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)) == (os.getpid(), 0, 0)
    left.setblocking(False)
    try:
        left.recv(8)
    except BlockingIOError:
        pass
    else:
        raise AssertionError('an empty socket returned a packet')
    left.setblocking(True)
    child = subprocess.Popen([sys.executable, '-c', child_code, str(right.fileno())],
                             pass_fds=(right.fileno(),))
    right.close()
    assert left.sendmsg([b'ab', b'cd']) == 4
    assert left.send(b'second') == 6
    left.shutdown(socket.SHUT_WR)
    data, ancillary, flags, _ = left.recvmsg(8, socket.CMSG_SPACE(12))
    assert data == b'reply' and flags == 0
    assert ancillary == [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack('=iII', child.pid, 0, 0))]
    assert child.wait() == 0
    assert left.recv(8) == b''

left, right = socket.socketpair()
with left, right:
    left.sendall(b'abc')
    left.sendall(b'def')
    assert right.recv(6) == b'abcdef'

    right.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    left.sendall(b'abc')
    command = [sys.executable, '-c', 'import os, sys; os.write(int(sys.argv[1]), b"def")', str(left.fileno())]
    child = subprocess.Popen(command, pass_fds=(left.fileno(),))
    assert child.wait() == 0
    for expected, pid in ((b'abc', os.getpid()), (b'def', child.pid)):
        data, ancillary, flags, _ = right.recvmsg(6, socket.CMSG_SPACE(12))
        assert flags == 0 and data == expected
        assert ancillary == [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack('=iII', pid, 0, 0))]
    left.sendall(b'x')
    assert right.recvmsg(1, 0)[:3] == (b'x', [], socket.MSG_CTRUNC)
print('unix socketpair')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"unix socketpair\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn unix_sockets_deliver_explicit_sender_credentials_and_rights() -> anyhow::Result<()> {
    let script = r#"
import array, os, socket, struct

def credentials(pid):
    return (socket.SOL_SOCKET, socket.SCM_CREDENTIALS,
            struct.pack('=iII', pid, os.getuid(), os.getgid()))

for kind, data in ((socket.SOCK_STREAM, b'a'), (socket.SOCK_DGRAM, b''), (socket.SOCK_SEQPACKET, b'b')):
    sender, receiver = socket.socketpair(type=kind)
    with sender, receiver:
        # The sender's PID can differ from the socketpair creator's PID.
        pid = os.fork()
        if pid == 0:
            assert sender.sendmsg([data], [credentials(os.getpid())]) == len(data)
            os._exit(0)
        assert os.waitpid(pid, 0) == (pid, 0)
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        for flags in (socket.MSG_PEEK, socket.MSG_CMSG_CLOEXEC):
            got, messages, returned, _ = receiver.recvmsg(len(data), socket.CMSG_SPACE(12), flags)
            assert (got, messages) == (data, [credentials(pid)]), (got, messages)
            assert returned == flags & socket.MSG_CMSG_CLOEXEC, returned

        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
        assert sender.sendmsg([data], [credentials(os.getpid())]) == len(data)
        assert receiver.recvmsg(len(data), socket.CMSG_SPACE(12))[:3] == (data, [], 0)

sender, receiver = socket.socketpair()
with sender, receiver:
    receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    read, write = os.pipe()
    rights = socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [read])
    ids = credentials(os.getpid())
    assert sender.sendmsg([b'x'], [rights, ids]) == 1
    os.close(read)
    room = socket.CMSG_SPACE(12) + socket.CMSG_SPACE(4)
    data, messages, flags, _ = receiver.recvmsg(1, room, socket.MSG_CMSG_CLOEXEC)
    assert data == b'x' and flags == socket.MSG_CMSG_CLOEXEC
    assert messages[0] == ids and messages[1][:2] == rights[:2]
    fd, = array.array('i', messages[1][2])
    assert not os.get_inheritable(fd)
    assert os.write(write, b'pipe') == 4 and os.read(fd, 4) == b'pipe'
    os.close(fd)
    os.close(write)
print('unix sender credentials')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"unix sender credentials\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn unix_sockets_check_credentials_against_the_sending_task() -> anyhow::Result<()> {
    let script = r#"
import errno, os, socket, struct

sender, receiver = socket.socketpair()
with sender, receiver:
    receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    os.setresgid(41, 42, 43)
    os.setresuid(51, 52, 53)
    pid = os.getpid()
    def ids(pid, uid, gid):
        return struct.pack('=iII', pid, uid, gid)
    def send(body):
        return sender.sendmsg([b'x'], [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, body)])

    for body, code in ((b'short', errno.EINVAL), (bytes(13), errno.EINVAL),
                       (ids(pid, 0xffffffff, 41), errno.EINVAL),
                       (ids(pid + 1, 51, 41), errno.EPERM),
                       (ids(pid, 0, 41), errno.EPERM), (ids(pid, 51, 0), errno.EPERM)):
        try:
            send(body)
        except OSError as error:
            assert error.errno == code, error
        else:
            raise AssertionError('invalid credentials accepted')
    for uid, gid in ((51, 41), (52, 43), (53, 42)):
        assert send(ids(pid, uid, gid)) == 1
    assert sender.send(b'x') == 1
    for uid, gid in ((51, 41), (52, 43), (53, 42), (51, 41)):
        data, messages, flags, _ = receiver.recvmsg(8, socket.CMSG_SPACE(12))
        assert data == b'x' and flags == 0
        assert messages == [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, ids(pid, uid, gid))]
print('unix credential checks')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"unix credential checks\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn unix_socket_passes_open_guest_files_between_processes() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import array, errno, fcntl, os, socket, subprocess, sys

def rights(*fds):
    return [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', fds))]

def unpack(messages):
    assert len(messages) == 1 and messages[0][:2] == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
    return array.array('i', messages[0][2])

child_code = """
import array, fcntl, os, socket, sys
with socket.socket(fileno=int(sys.argv[1])) as peer:
    data, messages, flags, _ = peer.recvmsg(8, socket.CMSG_SPACE(12), socket.MSG_CMSG_CLOEXEC)
    assert data == b'describe' and flags & socket.MSG_CTRUNC == 0
    assert len(messages) == 1 and messages[0][:2] == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
    file, pipe, endpoint = array.array('i', messages[0][2])
    assert not any(map(os.get_inheritable, (file, pipe, endpoint)))
    assert os.read(file, 4) == b'from'
    fcntl.fcntl(file, fcntl.F_SETFL, os.O_APPEND)
    os.close(file)
    assert os.write(pipe, b'pipe') == 4
    os.close(pipe)
    with socket.socket(fileno=endpoint) as extra:
        assert extra.send(b'socket') == 6
"""

left, right = socket.socketpair(type=socket.SOCK_SEQPACKET)
callback, endpoint = socket.socketpair()
file = os.open('/tmp/transfer', os.O_CREAT | os.O_RDWR, 0o600)
assert os.write(file, b'from parent') == 11
assert os.lseek(file, 0, os.SEEK_SET) == 0
os.unlink('/tmp/transfer')
reader, writer = os.pipe()
with left, right, callback, endpoint:
    child = subprocess.Popen([sys.executable, '-c', child_code, str(right.fileno())],
                             pass_fds=(right.fileno(),))
    right.close()
    assert left.sendmsg([b'describe'], rights(file, writer, endpoint.fileno())) == 8
    os.close(writer)
    endpoint.close()
    assert os.read(reader, 4) == b'pipe'
    assert callback.recv(6) == b'socket'
    assert child.wait() == 0
    assert fcntl.fcntl(file, fcntl.F_GETFL) & os.O_APPEND
    assert os.read(file, 7) == b' parent'
    os.close(file)
    os.close(reader)

left, right = socket.socketpair()
reader, writer = os.pipe()
with left, right:
    try:
        left.sendmsg([b'x'], rights(-1))
    except OSError as error:
        assert error.errno == errno.EBADF
    else:
        raise AssertionError('accepted an invalid descriptor')
    assert left.send(b'pre') == 3
    assert left.sendmsg([b'xy'], rights(writer, writer)) == 2
    assert left.send(b'post') == 4
    os.close(writer)
    assert right.recv(3) == b'pre'
    data, messages, flags, _ = right.recvmsg(1, socket.CMSG_LEN(4), socket.MSG_PEEK)
    assert data == b'x' and flags & socket.MSG_CTRUNC
    [peeked] = unpack(messages)
    os.close(peeked)
    data, messages, flags, _ = right.recvmsg(1, socket.CMSG_SPACE(8))
    assert data == b'x' and flags == 0
    for fd in unpack(messages):
        assert os.write(fd, b'A') == 1
        os.close(fd)
    assert right.recvmsg(5, socket.CMSG_SPACE(8))[:3] == (b'ypost', [], 0)
    assert os.read(reader, 2) == b'AA'
    os.close(reader)

# A descriptor queued on its own socket must not keep the pipe writer alive.
left, right = socket.socketpair()
reader, writer = os.pipe()
with left, right:
    assert left.sendmsg([b'x'], rights(right.fileno(), writer)) == 1
os.close(writer)
assert os.read(reader, 1) == b''
os.close(reader)
print('passed guest files')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"passed guest files\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_mprotect_continues_after_merging_adjacent_ranges() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes, errno, mmap

page = mmap.PAGESIZE
libc = ctypes.CDLL(None, use_errno=True)
libc.mprotect.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
libc.munmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
with mmap.mmap(-1, 4 * page, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as memory:
    start = ctypes.addressof(ctypes.c_char.from_buffer(memory))
    assert libc.munmap(start + 3 * page, page) == 0
    memory[2 * page] = 123
    assert libc.mprotect(start + page, page, mmap.PROT_READ) == 0
    assert libc.mprotect(start, 3 * page, mmap.PROT_READ) == 0
    assert memory[2 * page] == 123
    assert libc.mprotect(start, 4 * page, mmap.PROT_READ) == -1
    assert ctypes.get_errno() == errno.ENOMEM
print('merged guest protections')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"merged guest protections\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_mmap_populate_and_mincore_track_guest_pages() -> anyhow::Result<()> {
    let script = r#"
import ctypes as c, errno, mmap, os
libc = c.CDLL(None, use_errno=True)
libc.mincore.argtypes = (c.c_void_p, c.c_size_t, c.c_void_p)
page = mmap.PAGESIZE
def address(region):
    return c.addressof(c.c_char.from_buffer(region))
def residency(region):
    vec = (c.c_ubyte * 3)()
    assert libc.mincore(address(region), 2*page+1, vec) == 0
    return [v & 1 for v in vec]

anon = mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS
populate, nonblock = 0x8000, 0x10000
with mmap.mmap(-1, 3*page, flags=anon | populate | nonblock) as region:
    assert residency(region) == [0, 0, 0]
    region[page] = 42
    assert residency(region) == [0, 1, 0]
    region.madvise(mmap.MADV_DONTNEED)
    assert residency(region) == [0, 0, 0]
    start = address(region)
    assert libc.mincore(start, 0, None) == 0
    assert libc.mincore(start+1, page, None) == -1 and c.get_errno() == errno.EINVAL
    assert libc.mincore(start, page, None) == -1 and c.get_errno() == errno.EFAULT
assert libc.mincore(start, page, None) == -1 and c.get_errno() == errno.ENOMEM

with mmap.mmap(-1, 3*page, flags=anon | populate) as region:
    assert residency(region) == [1, 1, 1]
    assert region[:] == bytes(3*page)

fd = os.memfd_create('resident')
os.ftruncate(fd, 3*page)
with mmap.mmap(fd, 3*page, flags=mmap.MAP_SHARED) as a, mmap.mmap(fd, 3*page, flags=mmap.MAP_SHARED) as b:
    a[page*2] = 7
    assert residency(b) == [0, 0, 1]
    assert b[page*2] == 7
with mmap.mmap(fd, 3*page, flags=mmap.MAP_PRIVATE | populate) as region:
    assert residency(region) == [1, 1, 1]
    assert region[2*page] == 7
    region[2*page] = 8
    assert os.pread(fd, 1, 2*page) == bytes([7])
os.close(fd)
print('guest residency')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"guest residency\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_madvise_discards_resident_private_pages() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import mmap

with mmap.mmap(-1, 8192, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as memory:
    memory[0:4] = b'keep'
    memory[4096:4100] = b'gone'
    memory.madvise(mmap.MADV_DONTNEED, 4096, 4096)
    assert memory[0:4] == b'keep' and memory[4096:4100] == bytes(4)
    memory[4096:4100] = b'new!'
    assert memory[4096:4100] == b'new!'

with open('/etc/os-release', 'rb') as source:
    original = source.read(4)
    with mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_COPY) as memory:
        memory[0:4] = b'gone'
        memory.madvise(mmap.MADV_DONTNEED)
        assert memory[0:4] == original
print('discarded private pages')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"discarded private pages\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_shared_file_mappings_share_pages_across_processes() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import mmap, os, subprocess, sys

page = 4096
path = "/dev/shm/mapping"
fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, b"original")
os.ftruncate(fd, page * 3)
reader = os.open(path, os.O_RDONLY)
alias = mmap.mmap(reader, page * 3, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ)
os.close(reader)
memory = mmap.mmap(fd, page * 3, flags=mmap.MAP_SHARED)
second = mmap.mmap(fd, page, flags=mmap.MAP_SHARED, offset=page)

assert alias[:8] == memory[:8] == b"original"
memory[:6] = b"shared"
assert alias[:6] == b"shared"
assert os.pread(fd, 6, 0) == b"shared"
os.pwrite(fd, b"file", page)
assert second[:4] == b"file"

program = '''
import mmap, os, sys
fd = int(sys.argv[1])
region = mmap.mmap(fd, 4096, flags=mmap.MAP_SHARED, offset=4096)
assert region[:4] == b"file"
region[:5] = b"child"
'''
child = subprocess.run([sys.executable, "-c", program, str(fd)], pass_fds=(fd,))
assert child.returncode == 0
assert alias[page:page+5] == second[:5] == b"child"

with mmap.mmap(-1, page, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as private:
    private[:6] = b"parent"
    pid = os.fork()
    if pid == 0:
        if private[:6] != b"parent" or alias[:6] != b"shared":
            os._exit(1)
        private[:6] = b"copied"
        memory[:6] = b"forked"
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert private[:6] == b"parent"
    assert alias[:6] == b"forked"

with mmap.mmap(-1, page, flags=mmap.MAP_SHARED | mmap.MAP_ANONYMOUS) as anonymous:
    anonymous[:6] = b"parent"
    pid = os.fork()
    if pid == 0:
        if anonymous[:6] != b"parent":
            os._exit(1)
        anonymous[:5] = b"child"
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert anonymous[:5] == b"child"

memory[page * 2] = 123
assert alias[page * 2] == 123
os.ftruncate(fd, page + 1)
os.ftruncate(fd, page * 3)
assert alias[page:page+5] == b"c\0\0\0\0"
assert memory[page * 2] == alias[page * 2] == 0

os.unlink(path)
os.close(fd)
memory[:4] = b"live"
assert alias[:4] == b"live"
memory.close()
second.close()
alias.close()

fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
os.ftruncate(fd, page)
with mmap.mmap(fd, page, flags=mmap.MAP_SHARED) as recycled:
    assert recycled[:] == bytes(page)
os.close(fd)
print("shared pages")
"#;
    let output = run(Path::new(&image), &["python3", "-"], script.as_bytes())?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"shared pages\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_sysv_shared_memory_survives_fork_and_remove() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"import ctypes as c, errno, mmap, os, struct

libc = c.CDLL(None, use_errno=True)
libc.shmget.argtypes = [c.c_int, c.c_size_t, c.c_int]
libc.shmat.argtypes = [c.c_int, c.c_void_p, c.c_int]
libc.shmat.restype = c.c_void_p
libc.shmdt.argtypes = [c.c_void_p]
libc.shmctl.argtypes = [c.c_int, c.c_int, c.c_void_p]
libc.mprotect.argtypes = [c.c_void_p, c.c_size_t, c.c_int]
libc.munmap.argtypes = [c.c_void_p, c.c_size_t]
libc.mmap.argtypes = [c.c_void_p, c.c_size_t, c.c_int, c.c_int, c.c_int, c.c_long]
libc.mmap.restype = c.c_void_p

def metadata(segment):
    buffer = c.create_string_buffer(112)
    assert libc.shmctl(segment, 2, buffer) == 0, c.get_errno()
    key, uid, gid, _, _, mode = struct.unpack_from('<i5I', buffer)
    size, = struct.unpack_from('<Q', buffer, 48)
    attachments, = struct.unpack_from('<Q', buffer, 88)
    return key, uid, gid, mode, size, attachments

page = mmap.PAGESIZE
key = 12345
segment = libc.shmget(key, 3 * page, 0o3600)
assert segment >= 0, c.get_errno()
assert libc.shmget(key, 0, 0) == segment
assert libc.shmget(key, page, 0o3600) == -1 and c.get_errno() == errno.EEXIST
address = libc.shmat(segment, None, 0)
assert address != c.c_void_p(-1).value, c.get_errno()
assert metadata(segment) == (key, os.getuid(), os.getgid(), 0o600, 3 * page, 1)
c.c_char.from_address(address).value = b'A'
assert libc.mprotect(address + 2 * page, page, mmap.PROT_READ) == 0
# Linux counts attached VMAs. Protecting the last page splits the mapping,
# and fork duplicates both parts in the child.
assert metadata(segment)[-1] == 2

reader, writer = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(writer)
    assert os.read(reader, 1) == b'!'
    assert c.c_char.from_address(address).value == b'A'
    c.c_char.from_address(address).value = b'B'
    os._exit(0)

os.close(reader)
assert metadata(segment)[-1] == 4
assert libc.shmctl(segment, 0, None) == 0
assert libc.shmget(key, 0, 0) == -1 and c.get_errno() == errno.ENOENT
assert metadata(segment)[0] == 0 and metadata(segment)[3] & 0o1000
replacement = libc.shmget(key, page, 0o3600)
assert replacement >= 0 and replacement != segment
assert libc.shmctl(replacement, 0, None) == 0
assert os.write(writer, b'!') == 1
os.close(writer)
assert os.waitpid(pid, 0) == (pid, 0)
assert metadata(segment)[-1] == 2
assert c.c_char.from_address(address).value == b'B'

assert libc.munmap(address + page, page) == 0
middle = libc.mmap(address + page, page, mmap.PROT_READ | mmap.PROT_WRITE,
                   mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS | 0x10, -1, 0)
assert middle == address + page
c.c_char.from_address(middle).value = b'C'
assert libc.shmdt(address) == 0
assert libc.shmctl(segment, 2, c.create_string_buffer(112)) == -1 and c.get_errno() == errno.EINVAL
assert libc.shmdt(address) == -1 and c.get_errno() == errno.EINVAL
assert c.c_char.from_address(middle).value == b'C'
print('System V shared memory ok')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"System V shared memory ok\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_alarm_interrupts_sleep_and_restores_signal_context() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"import ctypes, errno, os, signal, time

seen = []
def handler(number, frame):
    seen.append(number)

signal.signal(signal.SIGALRM, handler)
assert signal.setitimer(signal.ITIMER_REAL, 0.030, 0.030) == (0.0, 0.0)
remaining, interval = signal.getitimer(signal.ITIMER_REAL)
assert 0 < remaining <= interval and interval == 0.030
time.sleep(0.120)
signal.setitimer(signal.ITIMER_REAL, 0)
assert len(seen) >= 2 and all(number == signal.SIGALRM for number in seen), seen

before_fork = len(seen)
pid = os.fork()
if pid == 0:
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
    signal.setitimer(signal.ITIMER_REAL, 0.015)
    time.sleep(0.060)
    os._exit(0 if len(seen) == before_fork + 1 else 1)
assert os.waitpid(pid, 0) == (pid, 0)
assert len(seen) == before_fork

signal.signal(signal.SIGUSR1, handler)
old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
os.kill(os.getpid(), signal.SIGUSR1)
assert signal.SIGUSR1 not in seen
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
temporary_mask = ctypes.c_uint64(0)
before_suspend = len(seen)
assert libc.syscall(133, ctypes.byref(temporary_mask), ctypes.c_size_t(8)) == -1
assert ctypes.get_errno() == errno.EINTR
assert seen[before_suspend] == signal.SIGUSR1, seen
assert signal.SIGUSR1 in signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
print('guest alarm and signal return ok')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"guest alarm and signal return ok\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_parent_exit_delivers_requested_signal_after_reparenting() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"import ctypes, os, signal, time

libc = ctypes.CDLL(None, use_errno=True)
report_read, report_write = os.pipe()
parent = os.fork()
if parent == 0:
    expected_parent = os.getpid()
    ready_read, ready_write = os.pipe()
    if os.fork() == 0:
        assert os.getppid() == expected_parent
        def parent_died(number, frame):
            assert number == signal.SIGUSR1 and os.getppid() == 1
            os.write(report_write, b'done')
            os._exit(0)
        signal.signal(signal.SIGUSR1, parent_died)
        assert libc.prctl(1, signal.SIGUSR1, 0, 0, 0) == 0
        configured = ctypes.c_int()
        assert libc.prctl(2, ctypes.byref(configured), 0, 0, 0) == 0
        assert configured.value == signal.SIGUSR1
        os.write(ready_write, b'!')
        time.sleep(3)
        os._exit(1)
    assert os.read(ready_read, 1) == b'!'
    os._exit(0)
os.close(report_write)
assert os.waitpid(parent, 0) == (parent, 0)
assert os.read(report_read, 4) == b'done'
print('parent death signal ok')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"parent death signal ok\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_event_descriptors_share_an_anonymous_inode() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"import ctypes, os, select

libc = ctypes.CDLL(None, use_errno=True)
mask = (ctypes.c_ulong * 16)()
with select.epoll() as ep:
    descriptors = [
        (ep.fileno(), '[eventpoll]'),
        (os.eventfd(0), '[eventfd]'),
        (libc.inotify_init1(0), 'inotify'),
        (libc.signalfd(-1, mask, 0), '[signalfd]'),
    ]
    shared = os.fstat(ep.fileno())
    assert shared.st_ino != 0
    assert (shared.st_mode, shared.st_size, shared.st_nlink) == (0o600, 0, 1)
    for fd, name in descriptors:
        assert fd >= 0, ctypes.get_errno()
        path = f'/proc/self/fd/{fd}'
        assert os.path.samestat(shared, os.fstat(fd))
        assert os.path.samestat(shared, os.stat(path))
        assert os.readlink(path) == 'anon_inode:' + name
print('anonymous inode ok')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"anonymous inode ok\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_signalfd_reads_queued_process_signals() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"import ctypes, os, select, signal, struct

libc = ctypes.CDLL(None, use_errno=True)
signals = {signal.SIGUSR1, signal.SIGUSR2}
signal.pthread_sigmask(signal.SIG_BLOCK, signals)
mask = (ctypes.c_ulong * 16)()
assert libc.sigemptyset(mask) == 0
for number in signals:
    assert libc.sigaddset(mask, number) == 0
fd = libc.signalfd(-1, mask, os.O_NONBLOCK | os.O_CLOEXEC)
assert fd >= 0, ctypes.get_errno()
assert not os.get_inheritable(fd)
poller = select.poll()
poller.register(fd, select.POLLIN)
epoll = select.epoll()
epoll.register(fd, select.EPOLLIN)
assert poller.poll(0) == [] and epoll.poll(0) == []
parent = os.getpid()
child = os.fork()
if child == 0:
    for number in signals:
        os.kill(parent, number)
    os._exit(0)
assert epoll.poll(10) == [(fd, select.EPOLLIN)]
assert os.waitpid(child, 0) == (child, 0)
assert poller.poll(0) == [(fd, select.POLLIN)]
data = os.read(fd, 256)
assert len(data) == 256
for number, offset in zip(sorted(signals), (0, 128)):
    assert struct.unpack_from('<IiIII', data, offset) == (number, 0, 0, child, os.getuid())
assert epoll.poll(0) == []
try:
    os.read(fd, 128)
except BlockingIOError:
    pass
else:
    raise AssertionError('signalfd remained readable after draining its signals')
print('signalfd ok')
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"signalfd ok\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_epoll_observes_pipes_and_an_inherited_event_counter() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import errno, fcntl, os, select, subprocess, sys

event = os.eventfd(0, os.EFD_NONBLOCK | os.EFD_CLOEXEC | os.EFD_SEMAPHORE)
reader, writer = os.pipe()
assert fcntl.fcntl(reader, fcntl.F_GETPIPE_SZ) == fcntl.fcntl(writer, fcntl.F_GETPIPE_SZ) > 0
for fd, command, expected in ((event, fcntl.F_GETPIPE_SZ, errno.EBADF), (reader, 0x7fff, errno.EINVAL)):
    try:
        fcntl.fcntl(fd, command)
    except OSError as error:
        assert error.errno == expected
    else:
        raise AssertionError('unexpected fcntl success')
try:
    with select.epoll() as poll:
        poll.register(event, select.EPOLLIN | select.EPOLLONESHOT)
        poll.register(reader, select.EPOLLIN)
        assert poll.poll(0.01) == []
        child_code = 'import os,sys; os.eventfd_write(int(sys.argv[1]), 3)'
        child = subprocess.Popen([sys.executable, '-c', child_code, str(event)], pass_fds=(event,))
        assert poll.poll(10) == [(event, select.EPOLLIN)]
        assert child.wait() == 0
        assert os.eventfd_read(event) == 1
        assert poll.poll(0) == []
        poll.modify(event, select.EPOLLIN)
        os.write(writer, b'X')
        assert sorted(poll.poll(0)) == sorted([(event, select.EPOLLIN), (reader, select.EPOLLIN)])
        assert os.read(reader, 1) == b'X'
        assert os.eventfd_read(event) == os.eventfd_read(event) == 1
        assert poll.poll(0) == []
        try:
            os.eventfd_read(event)
        except BlockingIOError:
            pass
        else:
            raise AssertionError('an empty event counter was readable')
        poll.modify(reader, select.EPOLLIN | select.EPOLLET)
        assert os.write(writer, b'A') == 1
        assert poll.poll(0) == [(reader, select.EPOLLIN)]
        assert poll.poll(0) == []
        assert os.write(writer, b'B') == 1
        assert poll.poll(0) == [(reader, select.EPOLLIN)]
        assert os.read(reader, 2) == b'AB'
        assert poll.poll(0) == []
finally:
    for fd in (event, reader, writer):
        os.close(fd)
print('guest epoll')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"guest epoll\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_processes_exchange_bytes_over_loopback_tcp() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import errno, os, socket, subprocess, sys

client = """
import os, socket, sys
with socket.socket() as sock:
    sock.connect(('127.0.0.1', int(sys.argv[1])))
    sock.sendall(str(os.getpid()).encode() + b':request')
    assert sock.recv(64) == b'reply'
    assert sock.recv(64) == b''
"""

with socket.socket() as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    assert server.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 1
    server.bind(('127.0.0.1', 0))
    server.listen(1)
    port = server.getsockname()[1]
    child = subprocess.Popen([sys.executable, '-c', client, str(port)])
    conn, peer = server.accept()
    with conn:
        assert conn.getpeername() == peer
        assert conn.getsockname() == ('127.0.0.1', port)
        pid, request = conn.recv(64).split(b':')
        assert int(pid) == child.pid and int(pid) != os.getpid()
        assert request == b'request'
        server.close()
        with socket.socket() as replacement:
            try:
                replacement.bind(('127.0.0.1', port))
            except OSError as error:
                assert error.errno == errno.EADDRINUSE
            else:
                raise AssertionError('bound a port with an accepted connection')
            replacement.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            replacement.bind(('127.0.0.1', port))
        conn.sendall(b'reply')
    assert child.wait() == 0
print('loopback TCP')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"loopback TCP\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_loopback_tcp_timers_advance_while_tasks_wait() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import socket, threading

with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    listener.listen()

    def serve():
        peer, _ = listener.accept()
        with peer:
            assert peer.recv(1) == b'a'
            assert peer.recv(1) == b'b'
            peer.sendall(b'OK')

    thread = threading.Thread(target=serve)
    thread.start()
    with socket.create_connection(listener.getsockname()) as client:
        assert client.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) == 0
        assert client.send(b'a') == 1
        assert client.send(b'b') == 1
        assert client.recv(2) == b'OK'
    thread.join()
print('loopback TCP timer')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"loopback TCP timer\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_process_shared_semaphores_wake_across_mapping_aliases() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes, mmap, os, signal, time

def address(page):
    return ctypes.c_void_p(ctypes.addressof(ctypes.c_char.from_buffer(page)))

libc = ctypes.CDLL(None, use_errno=True)
fd = os.memfd_create('semaphore')
os.ftruncate(fd, mmap.PAGESIZE)
with mmap.mmap(fd, mmap.PAGESIZE) as owner:
    assert libc.sem_init(address(owner), 1, 0) == 0
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader)
        with mmap.mmap(fd, mmap.PAGESIZE) as alias:
            assert address(owner).value != address(alias).value
            os.write(writer, b'!')
            assert libc.sem_wait(address(alias)) == 0
        os._exit(0)
    os.close(writer)
    signal.alarm(4)
    assert os.read(reader, 1) == b'!'
    os.close(reader)
    time.sleep(0.05)
    assert libc.sem_post(address(owner)) == 0
    assert os.waitpid(child, 0)[1] == 0
    signal.alarm(0)
    assert libc.sem_destroy(address(owner)) == 0
os.close(fd)
print('process-shared semaphore')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"process-shared semaphore\n");
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn redirected_stdin_preserves_file_type_and_position() -> anyhow::Result<()> {
    use std::io::{Seek as _, SeekFrom};

    let mut input = tempfile::tempfile()?;
    input.write_all(b"abc")?;
    input.write_all(&vec![b'x'; 256 * 1024])?;
    input.write_all(b"END")?;
    input.seek(SeekFrom::Start(1))?;
    let script = r#"import errno, mmap, os, select, stat
info = os.fstat(0)
assert stat.S_ISREG(info.st_mode) and info.st_size == 256 * 1024 + 6
with select.epoll() as epoll, open('/tmp/local', 'w+b') as local:
    # Linux FUSE supplies a poll handler. Its default mask makes the
    # redirected file ready even without a userspace poll implementation.
    epoll.register(0, select.EPOLLIN)
    assert epoll.poll(0) == [(0, select.EPOLLIN)]
    try:
        epoll.register(local, select.EPOLLIN)
    except PermissionError as e:
        assert e.errno == errno.EPERM
    else:
        raise AssertionError('epoll accepted a local regular file')
other = os.dup(0)
assert os.read(other, 2) == b'bc'
assert os.pread(0, 3, 0) == b'abc'
assert os.lseek(0, 0, os.SEEK_CUR) == 3
assert os.read(0, 256 * 1024) == b'x' * (256 * 1024)
assert os.read(other, 20) == b'END'
assert os.read(0, 1) == b''
assert os.lseek(other, -3, os.SEEK_END) == info.st_size - 3
assert os.read(0, 1) == b'E'
with mmap.mmap(0, 4096, access=mmap.ACCESS_COPY) as data:
    assert data[:3] == b'abc'
try:
    os.open('/dev/tty', os.O_RDWR)
except OSError as e:
    assert e.errno == errno.ENXIO
else:
    raise AssertionError('unexpected controlling terminal')
"#;
    let output = runner()
        .arg(image()?)
        .args(["--", "python3", "-S", "-c", script])
        .stdin(input.try_clone()?)
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(input.stream_position()?, input.metadata()?.len() - 2);
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn failed_read_does_not_consume_piped_input() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os
libc = ctypes.CDLL(None, use_errno=True)
assert os.read(0, 0) == b''
assert libc.read(0, None, 2) == -1 and ctypes.get_errno() == errno.EFAULT
assert os.read(0, 1) == b'a'
assert os.read(0, 2) == b'b'
assert os.read(0, 1) == b''
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"ab",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn tty_interrupt_is_delivered_as_a_signal_and_preserves_later_input() -> anyhow::Result<()> {
    let script = r#"
import os, signal
signals = {signal.SIGINT}
signal.pthread_sigmask(signal.SIG_BLOCK, signals)
print('INPUT> ', end='', flush=True)
info = signal.sigtimedwait(signals, 10)
assert info and info.si_signo == signal.SIGINT, info
print('interrupted')
print('INPUT> ', end='', flush=True)
assert os.read(0, 16) == b'after\n'
"#;
    tty_session(
        &["python3", "-S", "-u", "-c", script],
        "INPUT> ",
        b"\x03",
        "interrupted\r\n",
        b"after\n",
        0,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn tty_uses_the_controlling_terminal_after_stdin_redirection() -> anyhow::Result<()> {
    let script = r#"import os, select, stat
assert all(os.isatty(fd) for fd in (0, 1, 2))
os.dup2(os.open('/dev/null', os.O_RDONLY), 0)
fd = os.open('/dev/tty', os.O_RDWR)
assert os.isatty(fd) and stat.S_ISCHR(os.fstat(fd).st_mode)
assert select.select([fd], [], [], 0)[0] == []
os.write(fd, b'INPUT> ')
assert select.select([fd], [], [], 10)[0] == [fd]
assert os.read(fd, 2) == b'fi'
assert os.read(2, 4) == b'rst\n'
os.write(fd, b'input drained\nINPUT> ')
assert os.read(fd, 10) == b'exit\n'
"#;
    tty_session(
        &["python3", "-S", "-u", "-c", script],
        "INPUT> ",
        b"first\n",
        "input drained\r\n",
        b"exit\n",
        0,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn tty_shell_returns_to_the_prompt_after_an_external_command() -> anyhow::Result<()> {
    tty_session(&["sh"], "# ", b"ls -la\n", " usr\r\n", b"exit 7\n", 7)
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn tty_python_reads_a_command_at_its_prompt() -> anyhow::Result<()> {
    tty_session(
        &["python3"],
        ">>> ",
        b"import os; print(os.isatty(0), os.get_terminal_size().columns)\n",
        "True 80\r\n",
        b"exit(8)\n",
        8,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn tty_pending_input_includes_buffered_bytes() -> anyhow::Result<()> {
    let script = r#"import fcntl, os, select, struct, termios
def pending():
    return struct.unpack('i', fcntl.ioctl(0, termios.FIONREAD, bytes(4)))[0]
assert pending() == 0
print('INPUT> ', end='', flush=True)
assert select.select([0], [], [], 10)[0]
assert pending() == 6
assert os.read(0, 2) == b'fi'
assert pending() == 4
assert os.read(0, 4) == b'rst\n'
assert pending() == 0
print('input drained')
print('INPUT> ', end='', flush=True)
assert os.read(0, 10) == b'exit\n'
"#;
    tty_session(
        &["python3", "-S", "-u", "-c", script],
        "INPUT> ",
        b"first\n",
        "input drained\r\n",
        b"exit\n",
        0,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_epoll_wakes_for_terminal_input() -> anyhow::Result<()> {
    let script = r#"import os, select

epoll = select.epoll()
epoll.register(0, select.EPOLLIN)
assert epoll.poll(0) == []
print('INPUT> ', end='', flush=True)
assert epoll.poll(10) == [(0, select.EPOLLIN)]
assert os.read(0, 4096) == b'first\n'
print('epoll saw input')

poll = select.poll()
poll.register(epoll.fileno(), select.POLLIN)
print('INPUT> ', end='', flush=True)
assert poll.poll(10_000) == [(epoll.fileno(), select.POLLIN)]
assert epoll.poll(0) == [(0, select.EPOLLIN)]
assert os.read(0, 4096) == b'exit\n'
"#;
    tty_session(
        &["python3", "-S", "-u", "-c", script],
        "INPUT> ",
        b"first\n",
        "epoll saw input\r\n",
        b"exit\n",
        0,
    )
}

fn tty_session(
    command_line: &[&str],
    prompt: &str,
    command: &[u8],
    expected_output: &str,
    exit: &[u8],
    status: i32,
) -> anyhow::Result<()> {
    let image = image()?;
    let mut child = runner()
        .arg("--tty")
        .arg(image)
        .arg("--")
        .args(command_line)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let interaction = (|| -> anyhow::Result<()> {
        let mut input = child.stdin.take().context("Missing Kakuji stdin")?;
        let output = child.stdout.as_mut().context("Missing Kakuji stdout")?;
        let timeout = Timespec {
            tv_sec: 45,
            tv_nsec: 0,
        };
        let mut wait_for_prompt = |after: &str| -> anyhow::Result<()> {
            let mut text = Vec::new();
            loop {
                // Line editors redraw the prompt during input and may send
                // cursor movement and color sequences after it.
                if let Some((_, rest)) = String::from_utf8_lossy(&text).split_once(after)
                    && rest.contains(prompt)
                {
                    return Ok(());
                }
                let mut fd = [PollFd::new(&*output, PollFlags::IN)];
                anyhow::ensure!(
                    poll(&mut fd, Some(&timeout))? > 0,
                    "Timed out waiting for guest prompt: {}",
                    String::from_utf8_lossy(&text)
                );
                let mut bytes = [0; 4096];
                let count = output.read(&mut bytes)?;
                anyhow::ensure!(
                    count > 0,
                    "PTY closed before the prompt: {}",
                    String::from_utf8_lossy(&text)
                );
                text.extend_from_slice(&bytes[..count]);
            }
        };
        wait_for_prompt("")?;
        input.write_all(command)?;
        wait_for_prompt(expected_output)?;
        input.write_all(exit)?;
        Ok(())
    })();
    if interaction.is_err() {
        let _ = child.kill();
    }
    let output = child.wait_with_output()?;
    interaction?;
    assert_eq!(output.status.code(), Some(status));
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn standalone_tcp_listener_waits_until_the_launcher_stops() -> anyhow::Result<()> {
    let script = r#"
import select, socket
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    assert select.select([listener], [], [], 0.02) == ([], [], [])
    print('ready', flush=True)
    select.select([listener], [], [])
    raise AssertionError('an idle listener reported a connection')
"#;
    expect_idle_guest(script)
}

fn expect_idle_guest(script: &str) -> anyhow::Result<()> {
    let mut child = runner()
        .arg("--no-tty")
        .arg(image()?)
        .args(["--", "python3", "-S", "-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut output = child.stdout.take().context("Missing Kakuji stdout")?;
    let readable =
        |output: &std::process::ChildStdout, timeout: Duration| -> anyhow::Result<bool> {
            let mut fds = [PollFd::new(output, PollFlags::IN)];
            Ok(poll(&mut fds, Some(&Timespec::try_from(timeout)?))? > 0)
        };
    let check = (|| -> anyhow::Result<()> {
        anyhow::ensure!(
            readable(&output, Duration::from_secs(30))?,
            "No ready marker"
        );
        let mut marker = [0; 6];
        output.read_exact(&mut marker)?;
        anyhow::ensure!(&marker == b"ready\n", "Unexpected guest output");
        anyhow::ensure!(
            !readable(&output, Duration::from_millis(200))?,
            "The guest stopped waiting"
        );
        Ok(())
    })();
    let _ = child.kill();
    child.wait()?;
    check?;
    // The worker inherited stdout. Its writer must also close on interruption.
    anyhow::ensure!(
        readable(&output, Duration::from_secs(5))?,
        "Orphaned worker"
    );
    assert_eq!(output.read(&mut [0])?, 0);
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn unix_socket_buffers_preserve_queued_bytes_and_update_readiness() -> anyhow::Result<()> {
    let script = r#"
import select, socket
S = socket.SOL_SOCKET
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_SEQPACKET):
    a, b = socket.socketpair(type=kind)
    with a, b:
        a.setblocking(False)
        b.setblocking(False)
        original = b.getsockopt(S, socket.SO_SNDBUF)
        a.setsockopt(S, socket.SO_SNDBUF, 65536)
        assert a.getsockopt(S, socket.SO_SNDBUF) == 131072
        assert b.getsockopt(S, socket.SO_SNDBUF) == original
        b.setsockopt(S, socket.SO_RCVBUF, 4096)
        assert b.getsockopt(S, socket.SO_RCVBUF) == 8192
        data = b'x' * 16384
        assert a.send(data) == len(data)
        a.setsockopt(S, socket.SO_SNDBUF, 4096)
        assert not select.select([], [a], [], 0)[1]
        try:
            a.send(b'y')
        except BlockingIOError:
            pass
        else:
            raise AssertionError('Shrinking the buffer lost backpressure')
        assert b.recv(len(data)) == data
        assert select.select([], [a], [], 0)[1] == [a]
        assert a.send(b'z') == 1 and b.recv(1) == b'z'
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
