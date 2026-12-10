use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use anyhow::Context as _;
use rustix::event::{PollFd, PollFlags, Timespec, poll};

fn run(image: &Path, args: &[&str], stdin: &[u8]) -> anyhow::Result<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kakuji"))
        .arg("run")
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

fn image() -> anyhow::Result<OsString> {
    std::env::var_os("KAKUJI_TEST_IMAGE")
        .context("Set KAKUJI_TEST_IMAGE to a linux/arm64 Python image tar")
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn isolated_image_default_command_uses_stdio_and_returns_its_status() -> anyhow::Result<()> {
    let image = image()?;
    let mut host_file = tempfile::NamedTempFile::new()?;
    host_file.write_all(b"host-only\n")?;
    let host_path = serde_json::to_string(&host_file.path().to_string_lossy())?;
    let script = format!(
        r#"import ctypes, errno, os, socket, stat, sys
assert os.uname().sysname == 'Linux' and os.uname().machine == 'aarch64'
assert 0 < os.sysconf('SC_AVPHYS_PAGES') < os.sysconf('SC_PHYS_PAGES')
libc = ctypes.CDLL(None, use_errno=True)
timeval = (ctypes.c_long * 2)()
timezone = (ctypes.c_int * 2)(1, 1)
assert libc.gettimeofday(timeval, timezone) == 0
assert timeval[0] > 0 and 0 <= timeval[1] < 1000000
assert tuple(timezone) == (0, 0)
version = (ctypes.c_uint * 2)(0, os.getpid())
assert libc.syscall(90, version, None) == 0 and version[0] == 0x20080522
caps = (ctypes.c_uint * 6)(1, 1, 1, 1, 1, 1)
assert libc.syscall(90, version, caps) == 0 and not any(caps)
assert libc.syscall(91, version, caps) == 0
caps[1] = 1
assert libc.syscall(91, version, caps) == -1 and ctypes.get_errno() == errno.EPERM
null = os.open('/dev/null', os.O_RDWR)
assert stat.S_ISCHR(os.fstat(null).st_mode)
assert os.fstat(null).st_rdev == os.makedev(1, 3)
assert os.write(null, b'discarded') == 9 and os.read(null, 16) == b''
os.close(null)
random = os.open('/dev/urandom', os.O_RDONLY)
assert stat.S_ISCHR(os.fstat(random).st_mode)
assert os.fstat(random).st_rdev == os.makedev(1, 9)
data = os.read(random, 8193)
assert len(data) == 8193 and any(data)
os.close(random)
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
fn prepared_images_run_from_a_named_file_and_from_redirected_stdout() -> anyhow::Result<()> {
    let image = image()?;
    let directory = tempfile::tempdir()?;
    let binary = env!("CARGO_BIN_EXE_kakuji");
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
assert os.stat('self/task/', dir_fd=proc).st_nlink == 5
assert set(os.listdir('/proc/self/task')) == {
    str(threading.get_native_id()), *(str(thread.native_id) for thread in threads)
}
for thread in threads:
    assert os.stat(f'self/task/{thread.native_id}/', dir_fd=proc).st_nlink == 2
    assert os.sched_getscheduler(thread.native_id) == os.SCHED_OTHER
    assert os.sched_getparam(thread.native_id).sched_priority == 0
    assert os.sched_getaffinity(thread.native_id) == {0}
assert not results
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
fn guest_tmpfs_supports_sqlite_and_open_file_lifetimes() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import errno
import fcntl
import os
import sqlite3
import subprocess
import sys

directory = '/tmp/kakuji-tests'
mask = os.umask(0o077)
os.mkdir(directory, 0o777)
assert os.stat(directory).st_mode & 0o777 == 0o700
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
try:
    open('/etc/kakuji-test', 'wb')
except OSError as error:
    assert error.errno == errno.EROFS
else:
    raise AssertionError('the image was writable')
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
fn guest_tmpfs_renames_open_files_and_directory_trees() -> anyhow::Result<()> {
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
print('tmpfs rename ok')
"#;
    let output = run(Path::new(&image), &["--", "python3", "-c", script], b"")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"tmpfs rename ok\n");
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
import subprocess
subprocess.run(["ls", "-la"], check=True)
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
fn guest_epoll_observes_pipes_and_an_inherited_event_counter() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import os, select, subprocess, sys

event = os.eventfd(0, os.EFD_NONBLOCK | os.EFD_CLOEXEC | os.EFD_SEMAPHORE)
reader, writer = os.pipe()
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
import os, socket, subprocess, sys

client = """
import os, socket, sys
with socket.socket() as sock:
    sock.connect(('127.0.0.1', int(sys.argv[1])))
    sock.sendall(str(os.getpid()).encode() + b':request')
    assert sock.recv(64) == b'reply'
    assert sock.recv(64) == b''
"""

with socket.socket() as server:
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
fn tty_shell_returns_to_the_prompt_after_an_external_command() -> anyhow::Result<()> {
    tty_session("sh", b"# ", b"ls -la\n", " usr\r\n", b"exit 7\n", 7)
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn tty_python_reads_a_command_at_its_prompt() -> anyhow::Result<()> {
    tty_session(
        "python3",
        b">>> ",
        b"import os; print(os.isatty(0), os.get_terminal_size().columns)\n",
        "\r\nTrue 80\r\n",
        b"exit(8)\n",
        8,
    )
}

fn tty_session(
    program: &str,
    prompt_suffix: &[u8],
    command: &[u8],
    expected_output: &str,
    exit: &[u8],
    status: i32,
) -> anyhow::Result<()> {
    let image = image()?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_kakuji"))
        .args(["run", "--tty"])
        .arg(image)
        .args(["--", program])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let interaction = (|| -> anyhow::Result<()> {
        let mut input = child.stdin.take().context("Missing Kakuji stdin")?;
        let output = child.stdout.as_mut().context("Missing Kakuji stdout")?;
        let timeout = Timespec {
            tv_sec: 15,
            tv_nsec: 0,
        };
        let mut prompt = || -> anyhow::Result<String> {
            let mut text = Vec::new();
            while !text.ends_with(prompt_suffix) {
                let mut fd = [PollFd::new(&*output, PollFlags::IN)];
                anyhow::ensure!(
                    poll(&mut fd, Some(&timeout))? > 0,
                    "Timed out waiting for guest prompt"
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
            Ok(String::from_utf8(text)?)
        };
        prompt()?;
        input.write_all(command)?;
        let result = prompt()?;
        anyhow::ensure!(
            result.contains(expected_output),
            "Unexpected guest output: {result}"
        );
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
