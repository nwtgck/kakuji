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
fn long_exec_arguments_leave_room_for_the_entire_file_table() -> anyhow::Result<()> {
    let script = r#"
import os, sys
fd = os.memfd_create('inherited', 0)
assert fd == 3
assert os.write(fd, b'preserved') == 9
os.lseek(fd, 0, os.SEEK_SET)
os.set_inheritable(fd, True)
child = """
import errno, os, resource, sys
assert sys.argv[1] == 'a' * 120000
resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
for expected in range(4, 4096):
    assert os.open('/dev/null', os.O_RDONLY) == expected
for _ in range(3):
    try:
        os.open('/dev/null', os.O_RDONLY)
    except OSError as error:
        assert error.errno == errno.EMFILE
    else:
        raise AssertionError('descriptor limit not enforced')
assert os.read(3, 5) == b'prese'
os.close(2048)
assert os.open('/dev/null', os.O_RDONLY) == 2048
assert os.read(3, 4) == b'rved'
assert os.write(3, b'x') == 1
"""
os.execve(sys.executable, [sys.executable, '-BS', '-c', child, 'a' * 120000], {})
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-BS", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn prlimit_targets_guest_threads_and_retains_zombie_limits_until_wait() -> anyhow::Result<()> {
    let script = r#"
import ctypes as c, errno, os, resource, threading, time
R = resource.RLIMIT_NOFILE
S = resource.RLIMIT_SIGPENDING
prlimit = resource.prlimit
libc = c.CDLL(None, use_errno=True)
original = prlimit(0, R)
signals = prlimit(0, S)
a,b = os.pipe()
r,w = os.pipe()
pid = os.fork()
if not pid:
    os.close(b)
    os.close(r)
    def publish():
        os.write(w, str(threading.get_native_id()).encode())
        assert os.read(a, 1) == b'G'
    t = threading.Thread(target=publish)
    t.start()
    t.join()
    assert prlimit(0, R) == (3, original[1])
    try:
        os.dup(1)
        raise AssertionError('dup above the new limit')
    except OSError as e:
        assert e.errno == errno.EMFILE
    timer = c.c_void_p()
    assert libc.timer_create(time.CLOCK_MONOTONIC, None, c.byref(timer)) == -1
    assert c.get_errno() == errno.EAGAIN
    resource.setrlimit(R, (31, original[1]))
    os._exit(27)

os.close(a)
os.close(w)
tid = int(os.read(r, 32))
os.close(r)
assert tid != pid
assert prlimit(tid, R, (37, original[1])) == original
assert prlimit(pid, R) == (37, original[1])
# The new limit takes effect even if copying the old one fails.
new = (c.c_uint64 * 2)(3, original[1])
assert libc.syscall(261, pid, R, new, c.c_void_p(1)) == -1
assert c.get_errno() == errno.EFAULT
assert prlimit(pid, S, (0, signals[1])) == signals
assert prlimit(0, R) == original and prlimit(0, S) == signals
os.write(b, b'G')
os.close(b)
event = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
assert (event.si_pid, event.si_status) == (pid, 27)

# A new child can reuse the CPU slot before the first child's PID is reaped.
r,w = os.pipe()
other = os.fork()
if not other:
    os.close(w)
    assert os.read(r, 1) == b'G'
    assert prlimit(0, R) == original
    os._exit(9)
os.close(r)
assert prlimit(pid, R, (17, original[1])) == (31, original[1])
assert prlimit(pid, R) == (17, original[1])
assert os.waitpid(pid, 0) == (pid, 27 << 8)
for missing in (pid, tid, 2147483647):
    for args in ((), ((33, original[1]),)):
        try:
            prlimit(missing, R, *args)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError(missing)
assert prlimit(other, R) == prlimit(0, R) == original
os.write(w, b'G')
os.close(w)
assert os.waitpid(other, 0) == (other, 9 << 8)
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn prlimit_checks_real_effective_and_saved_ids_and_hard_limit() -> anyhow::Result<()> {
    let script = r#"
import ctypes as c, errno, os, resource
R = resource.RLIMIT_NOFILE
prlimit = resource.prlimit
pair = c.c_uint64 * 2
libc = c.CDLL(None, use_errno=True)
def forbidden(pid, new, old):
    assert libc.syscall(261, pid, R, new, old) == -1
    assert c.get_errno() == errno.EPERM

original = prlimit(0, R)
for changed in range(7):
    ids = [1001] * 3 + [2002] * 3
    if changed:
        ids[changed - 1] += 1
    r,w = os.pipe()
    a,b = os.pipe()
    target = os.fork()
    if not target:
        os.close(r)
        os.close(b)
        resource.setrlimit(R, (28, 32))
        os.setresgid(*ids[3:])
        os.setresuid(*ids[:3])
        os.write(w, b'R')
        assert os.read(a, 1) == b'G'
        assert prlimit(0, R) == (19, 33)
        os._exit(0)
    os.close(w)
    os.close(a)
    assert os.read(r, 1) == b'R'
    os.close(r)
    caller = os.fork()
    if not caller:
        os.setgid(2002)
        os.setuid(1001)
        if changed:
            forbidden(target, None, pair())
            forbidden(target, pair(7, 32), None)
        else:
            assert prlimit(target, R, (21, 32)) == (28, 32)
            assert prlimit(target, R) == (21, 32)
            forbidden(target, pair(21, 33), None)
        assert prlimit(0, R) == original
        os._exit(0)
    assert os.waitpid(caller, 0) == (caller, 0), changed
    # Guest root also has CAP_SYS_RESOURCE for a target with different IDs.
    assert prlimit(target, R, (19, 33)) == (28 if changed else 21, 32)
    os.write(b, b'G')
    os.close(b)
    assert os.waitpid(target, 0) == (target, 0)
    assert prlimit(0, R) == original
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn prlimit_arms_the_target_process_cpu_limit() -> anyhow::Result<()> {
    let script = r#"
import os, resource, signal, time
R = resource.RLIMIT_CPU
start = resource.getrlimit(R)
r,w = os.pipe()
a,b = os.pipe()
pid = os.fork()
if not pid:
    os.close(r)
    os.close(b)
    def soft(number, frame):
        assert number == signal.SIGXCPU
        assert resource.getrlimit(R) == (2, 2)
        os.write(w, b'S')
    signal.signal(signal.SIGXCPU, soft)
    os.write(w, b'R')
    assert os.read(a, 1) == b'G'
    # Bound the guest workload even if CPU signal delivery breaks.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        for _ in range(2000):
            pass
    os._exit(91)
os.close(w)
os.close(a)
assert os.read(r, 1) == b'R'
assert resource.prlimit(pid, R, (1, 2)) == start
assert resource.prlimit(pid, R) == (1, 2)
os.write(b, b'G')
os.close(b)
assert os.read(r, 1) == b'S'
assert os.waitpid(pid, 0) == (pid, signal.SIGKILL)
assert os.read(r, 1) == b''
os.close(r)
assert resource.getrlimit(R) == start
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn file_size_limits_clip_writes_and_signal_failed_extensions() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, resource, signal
libc = ctypes.CDLL(None, use_errno=True)
libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]
def fallocate(fd, mode, offset, length):
    if libc.fallocate(fd, mode, offset, length) < 0:
        raise OSError(ctypes.get_errno(), "fallocate")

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
fail(fallocate, fd, 1, 11, 4)  # KEEP_SIZE still checks the limit.
fallocate(fd, 3, 11, 4)  # Punching holes never extends the file.
assert not received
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
    // CAP_SYS_RESOURCE lets guest root raise a pipe beyond pipe-max-size.
    super::run_unprivileged_python(script)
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
fn guest_can_keep_32_children_alive_and_reap_them() -> anyhow::Result<()> {
    let script = r#"
import os
for _ in range(2):
    read, write = os.pipe()
    children = []
    for n in range(32):
        child = os.fork()
        if child == 0:
            os.close(write)
            assert os.read(read, 1) == b''
            os._exit(n)
        children.append(child)
    assert os.waitpid(-1, os.WNOHANG) == (0, 0)
    os.close(read)
    os.close(write)
    for n, child in enumerate(children):
        assert os.waitpid(child, 0) == (child, n << 8)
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
fn dumpable_is_shared_by_threads_and_reset_on_exec_and_id_changes() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, sys, threading
libc = ctypes.CDLL(None, use_errno=True)
def get():
    return libc.prctl(3, 0, 0, 0, 0)
def set_flag(value):
    return libc.prctl(4, value, 0, 0, 0)
assert get() == 1
assert set_flag(2) == -1 and ctypes.get_errno() == errno.EINVAL and get() == 1
assert set_flag(0) == 0
pid = os.fork()
if pid == 0:
    assert get() == 0
    assert set_flag(1) == 0 and get() == 1
    assert set_flag(0) == 0
    os.execv(sys.executable,[sys.executable, '-S','-c',
        'import ctypes; assert ctypes.CDLL(None).prctl(3,0,0,0,0) == 1'])
assert os.waitpid(pid, 0) == (pid, 0)
assert get() == 0
assert set_flag(1) == 0 and get() == 1
values = []
def thread():
    values.extend((set_flag(0), get()))
t = threading.Thread(target=thread)
t.start()
t.join()
assert values == [0, 0] and get() == 0, values
def allow():
    assert set_flag(1) == 0 and get() == 1
allow()
os.setegid(123)
assert get() == 0
allow()
os.setegid(123)
assert get() == 1
os.setegid(0)
assert get() == 0
allow()
os.seteuid(123)
assert get() == 0
allow()
os.seteuid(0)
assert get() == 0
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
fn guest_can_run_32_threads_and_exec_with_an_unreaped_child() -> anyhow::Result<()> {
    let script = r#"
import os, threading
r,w = os.pipe()
child = os.fork()
if child == 0:
    os.close(w)
    with os.fdopen(r, 'rb') as pipe:
        assert pipe.read() == b'x' * 32
    os._exit(23)
os.close(r)
ready = threading.Event()
def send():
    ready.wait()
    os.write(w, b'x')
threads = [threading.Thread(target=send) for _ in range(32)]
try:
    for thread in threads:
        thread.start()
    assert all(thread.is_alive() for thread in threads)
finally:
    ready.set()
for thread in threads:
    thread.join()
os.close(w)
assert os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT).si_status == 23
next_child = os.fork()
if next_child == 0:
    os.execl('/bin/true','true')
assert os.waitpid(next_child,0) == (next_child,0)
assert os.waitpid(child,0) == (child,23 << 8)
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
