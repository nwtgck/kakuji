use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn descriptor_limits_govern_allocations_and_survive_fork_and_exec() -> anyhow::Result<()> {
    let script = r#"
import array, ctypes, errno, fcntl, os, resource, select, socket, sys
R = resource.RLIMIT_NOFILE
def expect(code, call, *args):
    try:
        call(*args)
    except OSError as error:
        assert error.errno == code, (call, error, code)
    else:
        raise AssertionError(call)
libc = ctypes.CDLL(None, use_errno=True)
def syscall(number, *args, error=0):
    rv = libc.syscall(number, *args)
    assert rv == (-1 if error else 0), (number, rv, ctypes.get_errno())
    if error:
        assert ctypes.get_errno() == error, (number, error, ctypes.get_errno())

old = resource.getrlimit(R)
raw = (ctypes.c_uint64 * 2)(8, old[1])
syscall(164, R, raw)  # AArch64 setrlimit
assert resource.getrlimit(R) == (8, old[1])
resource.setrlimit(R, (9, old[1]))
syscall(163, R, raw)  # getrlimit
assert tuple(raw) == (9, old[1])
syscall(163, 16, raw, error=errno.EINVAL)
syscall(164, R, ctypes.c_void_p(), error=errno.EFAULT)
syscall(163, R, ctypes.c_void_p(), error=errno.EFAULT)
extra = os.open('/dev/null', os.O_RDONLY)
os.dup2(extra, 8)
resource.setrlimit(R, (8, old[1]))
assert os.read(8, 1) == b''
os.close(8)
for i in range(extra + 1, 7):
    assert os.dup(extra) == i
expect(errno.EMFILE, os.pipe)
expect(errno.EMFILE, socket.socketpair)
assert fcntl.fcntl(extra, fcntl.F_DUPFD_CLOEXEC, 7) == 7
expect(errno.EINVAL, fcntl.fcntl, extra, fcntl.F_DUPFD, 8)
expect(errno.EBADF, os.dup2, extra, 8)
expect(errno.EMFILE, os.dup, extra)
expect(errno.EMFILE, os.open, '/dev/null', os.O_RDONLY)
expect(errno.EMFILE, os.memfd_create, 'x')
expect(errno.EMFILE, os.eventfd, 0)
expect(errno.EMFILE, select.epoll)
expect(errno.EMFILE, socket.socket)
polls = (ctypes.c_uint64 * 9)()
timeout = (ctypes.c_uint64 * 2)()
syscall(73, polls, 9, timeout, ctypes.c_void_p(), 8, error=errno.EINVAL)  # ppoll
os.close(5)
assert os.dup(extra) == 5
resource.setrlimit(R, (0, old[1]))
syscall(23, extra, error=errno.EMFILE)  # dup, even with a zero soft limit
expect(errno.EINVAL, fcntl.fcntl, extra, fcntl.F_DUPFD, 0)
resource.setrlimit(R, old)
for i in range(extra, 8):
    os.close(i)

a, b = socket.socketpair()
rights = array.array('i', [a.fileno(), b.fileno()])
a.sendmsg([b'x'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)])
resource.setrlimit(R, (6, old[1]))
msg, anc, flags, _ = b.recvmsg(1, socket.CMSG_SPACE(8))
assert msg == b'x' and flags & socket.MSG_CTRUNC and len(anc) == 1, (msg,anc,flags)
assert len(anc[0][2]) == 4
os.close(int.from_bytes(anc[0][2], 'little'))
a.close()
b.close()
resource.setrlimit(R, (32, 64))
pid = os.fork()
if not pid:
    assert resource.getrlimit(R) == (32, 64)
    resource.setrlimit(R, (20, 64))
    os.execv(sys.executable, [sys.executable, '-S', '-c',
       'import resource; assert resource.getrlimit(resource.RLIMIT_NOFILE) == (20,64)'])
assert os.waitpid(pid, 0)[1] == 0
assert resource.getrlimit(R) == (32, 64)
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
fn file_size_limits_clip_writes_and_signal_failed_extensions() -> anyhow::Result<()> {
    let script = r#"
import errno, os, resource, signal
received = []
signal.signal(signal.SIGXFSZ, lambda sig, _: received.append(sig))
fd = os.open('/tmp/size', os.O_CREAT | os.O_RDWR)
os.ftruncate(fd, 40)
resource.setrlimit(resource.RLIMIT_FSIZE, (10, 10))
os.truncate('/tmp/size', 20)
os.ftruncate(fd, 15)
assert os.fstat(fd).st_size == 15
os.ftruncate(fd, 0)
assert os.writev(fd, [b'aaa', b'b' * 7, b'c']) == 10
assert os.pread(fd, 20, 0) == b'aaabbbbbbb'
assert os.pwritev(fd, [b'1', b'2345'], 8) == 2
assert os.pwrite(fd, b'abcd', 9) == 1
assert os.lseek(fd, 0, os.SEEK_CUR) == 10
assert os.write(fd, b'') == 0
assert os.writev(fd, [b'']) == 0
assert not received, received
def fail(call, *args):
    try:
        call(*args)
    except OSError as e:
        assert e.errno == errno.EFBIG, e
    else:
        raise AssertionError(call)
    # Let Python run its pending handler before inspecting the list.
    for _ in range(1000):
        if received:
            break
    assert received == [int(signal.SIGXFSZ)], (call, received, signal.SIGXFSZ)
    received.clear()

fail(os.write, fd, b'z')
fail(os.pwrite, fd, b'z', 11)
fail(os.pwritev, fd, [b'xy', b'z'], 10)
fail(os.truncate, '/tmp/size', 11)
fail(os.ftruncate, fd, 100)
fail(os.posix_fallocate, fd, 5, 15)
append = os.open('/tmp/size', os.O_APPEND | os.O_WRONLY)
fail(os.write, append, b'z')
assert os.pread(fd, 20, 0) == b'aaabbbbb1a'
os.ftruncate(fd, 4)
assert os.write(append, b'0123456789') == 6
assert os.fstat(append).st_size == 10
assert not received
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
fn pipe_capacity_controls_writes_and_readiness() -> anyhow::Result<()> {
    let script = r#"
import errno, fcntl, os, select
def expect(code, call, *args):
    try:
        call(*args)
    except OSError as e:
        assert e.errno == code, (code, e)
    else:
        raise AssertionError(call)
get = fcntl.F_GETPIPE_SZ
setsize = fcntl.F_SETPIPE_SZ
control = os.open('/proc/sys/fs', os.O_RDONLY | os.O_DIRECTORY)
assert 'pipe-max-size' in os.listdir(control)
fd = os.open('pipe-max-size', os.O_RDONLY, dir_fd=control)
assert os.fstat(fd).st_ino == os.stat('/proc/sys/fs/pipe-max-size').st_ino
maximum = int(os.read(fd, 128))
assert maximum >= 8192
assert int(open('/proc/sys/fs/nr_open').read()) >= 1024
expect(errno.EBADF, fcntl.fcntl, fd, setsize, 4096)
r, w = os.pipe2(os.O_NONBLOCK)
assert fcntl.fcntl(w, get) == fcntl.fcntl(r, get) <= maximum
assert fcntl.fcntl(w, setsize, 5000) == 8192
assert fcntl.fcntl(r, get) == 8192
assert os.write(w, b'x'*8192) == 8192
expect(errno.EBUSY, fcntl.fcntl, r, setsize, 1000)
expect(errno.EAGAIN, os.write, w, b'x')
assert os.read(r, 8192) == b'x'*8192
assert fcntl.fcntl(w, setsize, 0) == 4096
assert os.write(w, b'y'*4096) == 4096
poll = select.poll()
poll.register(w, select.POLLOUT)
assert not poll.poll(0)
assert fcntl.fcntl(r, setsize, 8192) == 8192
assert poll.poll(0) == [(w, select.POLLOUT)]
assert os.read(r, 8192) == b'y'*4096
expect(errno.EPERM, fcntl.fcntl, w, setsize, maximum * 2)
assert fcntl.fcntl(r, get) == 8192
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
fn duplicated_descriptors_share_offsets_and_survive_replacement() -> anyhow::Result<()> {
    let script = r#"
import os, sys
path = '/tmp/held'
r, w = os.pipe()
os.dup2(w, 20)
os.dup2(w, 21)
os.dup2(20, 21)
os.close(w)
assert os.write(21,b'a') == 1
assert os.read(r,1) == b'a'
fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
os.dup2(fd, 21)
os.close(20)
assert os.read(r,1) == b''
os.close(r)
os.write(fd,b'0')
os.dup2(fd, 22)
os.dup2(fd, 23, inheritable=False)
pid = os.fork()
if pid == 0:
    os.close(21)
    os.write(23, b'1')
    os.dup2(22, 24)
    os.execv(sys.executable,[sys.executable, '-S', '-c',
        'import os; os.close(22); os.write(24,b"2"); os.close(24)'])
assert os.waitpid(pid, 0)[1] == 0
os.close(fd)
os.close(22)
os.close(21)
assert os.lseek(23, 0, os.SEEK_CUR) == 3
os.write(23,b'3')
os.unlink(path)
assert os.pread(23,10,0) == b'0123'
os.close(23)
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
fn process_limit_counts_init_and_reuses_reaped_slots() -> anyhow::Result<()> {
    let script = r#"
import errno, os, sys
for _ in range(2):
    read, write = os.pipe()
    children = []
    for n in range(int(sys.argv[1]) - 2):
        child = os.fork()
        if child == 0:
            os.close(write)
            assert os.read(read, 1) == b''
            os._exit(n)
        children.append(child)
    try:
        child = os.fork()
    except OSError as e:
        assert e.errno == errno.EAGAIN, e
    else:
        if child == 0:
            os._exit(1)
        raise AssertionError('process limit exceeded')
    os.close(read)
    os.close(write)
    for n, child in enumerate(children):
        assert os.waitpid(child, 0) == (child, n << 8)
"#;
    let default = if super::test_kwemu() { "8" } else { "24" };
    for limit in [Some("2"), Some("4"), None] {
        let mut command = super::runner();
        if let Some(count) = limit {
            command.args(["--process-limit", count]);
        }
        let output = command
            .arg(image()?)
            .args([
                "--",
                "python3",
                "-S",
                "-c",
                script,
                limit.unwrap_or(default),
            ])
            .output()?;
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }
    Ok(())
}
