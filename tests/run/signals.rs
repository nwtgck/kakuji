use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn init_reaps_orphans_while_the_primary_process_keeps_its_pipes_open() -> anyhow::Result<()> {
    let script = r#"
import os, time
reader, writer = os.pipe()
parent = os.fork()
if parent == 0:
    os.close(reader)
    for _ in range(3):
        if os.fork() == 0:
            deadline = time.monotonic() + 3
            while os.getppid() != 1:
                assert time.monotonic() < deadline
                time.sleep(0.01)
            os.write(writer, f'{os.getpid()}\n'.encode())
            os._exit(79)
    os._exit(42)
os.close(writer)
assert os.waitpid(parent, 0) == (parent, 42 << 8)
with os.fdopen(reader) as pipe:
    children = [int(line) for line in pipe]
assert len(children) == 3
deadline = time.monotonic() + 3
while any(os.path.exists(f'/proc/{pid}') for pid in children):
    assert time.monotonic() < deadline, children
    time.sleep(0.01)
os._exit(23)
"#;
    let output = run(Path::new(&image()?), &["python3", "-S", "-c", script], b"")?;
    assert_eq!(output.status.code(), Some(23), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn temporary_poll_masks_wake_for_pending_signals_and_restore() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, select, signal
libc = ctypes.CDLL(None, use_errno=True)
sig = signal.SIGUSR1
received = []
signal.signal(sig, lambda num, frame: received.append(num))
signal.siginterrupt(sig, False)
signal.pthread_sigmask(signal.SIG_BLOCK, {sig})
ep = select.epoll()
event = ctypes.create_string_buffer(16)
empty = ctypes.c_uint64(0)
def wait(number, millis, size=8):
    timeout = (ctypes.c_long * 2)(0, millis * 1_000_000)
    if number == 72:  # pselect6 uses a pointer and size pair.
        pair = (ctypes.c_uint64 * 2)(ctypes.addressof(empty), size)
        return libc.syscall(number, 0, 0, 0, 0, timeout, pair)
    if number == 73:  # ppoll
        return libc.syscall(number, 0, 0, timeout, ctypes.byref(empty), size)
    # epoll_pwait uses milliseconds, epoll_pwait2 uses a timespec.
    return libc.syscall(number, ep.fileno(), event, 1, millis if number == 22 else timeout,
                        ctypes.byref(empty), size)
for number in (72, 73, 22, 441):
    assert wait(number, 0, 7) == -1 and ctypes.get_errno() == errno.EINVAL
    for millis in (0, 5):
        assert wait(number, millis) == 0
        assert sig in signal.pthread_sigmask(signal.SIG_BLOCK, set())
    os.kill(os.getpid(), sig)
    assert sig in signal.sigpending()
    assert wait(number, 100) == -1 and ctypes.get_errno() == errno.EINTR, number
    assert received == [sig]
    assert sig in signal.pthread_sigmask(signal.SIG_BLOCK, set())
    received.clear()
ep.close()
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
fn pending_signals_are_private_to_the_receiving_thread() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, select, signal, struct, threading
libc = ctypes.CDLL(None, use_errno=True)
pid = os.getpid()
sig = signal.SIGUSR1
signal.pthread_sigmask(signal.SIG_BLOCK, {sig})
mask = (ctypes.c_ulong * 16)()
assert libc.sigaddset(mask, sig) == 0
fd = libc.signalfd(-1, mask, os.O_NONBLOCK)
assert fd >= 0
poller = select.poll()
poller.register(fd, select.POLLIN)
ep = select.epoll()
ep.register(fd, select.EPOLLIN)
def check_pending(expected, *, notified=None):
    assert (sig in signal.sigpending()) == expected
    assert bool(poller.poll(0)) == expected
    assert bool(ep.poll(0)) == (expected if notified is None else notified)
def read_signal(code, sender):
    data = os.read(fd, 128)
    assert struct.unpack_from('<IiiII', data) == (sig, 0, code, sender, os.getuid())
received = []
ready, resume = threading.Event(), threading.Event()
def worker():
    ready.set()
    assert resume.wait(5)
    # The other waiter has consumed the shared epoll notification.
    check_pending(True, notified=False)
    read_signal(-6, pid)
    check_pending(False)
    assert libc.tgkill(pid, threading.get_native_id(), sig) == 0
    check_pending(True)
    received.append(True)
thread = threading.Thread(target=worker)
thread.start()
assert ready.wait(5)
tid = thread.native_id
assert libc.tgkill(pid, tid, 0) == 0
assert libc.tgkill(pid + 1, tid, sig) == -1 and ctypes.get_errno() == errno.ESRCH
assert libc.tgkill(pid, tid, sig) == 0
assert libc.syscall(130, tid, sig) == 0
check_pending(False)
try:
    os.read(fd, 128)
    raise AssertionError("read another thread's signal")
except BlockingIOError:
    pass
resume.set()
thread.join(5)
assert received == [True]
check_pending(False)
assert libc.tgkill(pid, pid, sig) == 0
os.kill(pid, sig)
check_pending(True)
read_signal(-6, pid)
check_pending(True)
read_signal(0, pid)
check_pending(False)
assert libc.tgkill(pid, pid, sig) == 0
signal.signal(sig, signal.SIG_IGN)
check_pending(False)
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
fn thread_signals_check_ids_and_follow_fork_and_exec() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, signal, sys
libc = ctypes.CDLL(None, use_errno=True)
pid = os.getpid()
for tgid, tid, sig, error in [(0,pid,0,errno.EINVAL),(pid,-1,0,errno.EINVAL),
                              (pid,pid,65,errno.EINVAL), (pid,pid,-1,errno.EINVAL),
                              (pid+1,pid,0,errno.ESRCH)]:
    assert libc.tgkill(tgid, tid, sig) == -1 and ctypes.get_errno() == error
sig = signal.SIGUSR1
signal.signal(sig, signal.SIG_DFL)
r, w = os.pipe()
child = os.fork()
if child == 0:
    os.close(w)
    os.read(r, 1)
    os._exit(3)
os.close(r)
assert libc.tgkill(pid, child, sig) == -1 and ctypes.get_errno() == errno.ESRCH
assert libc.tgkill(child, child, sig) == 0
assert os.waitpid(child, 0) == (child, sig)
os.close(w)
assert libc.tgkill(child, child, 0) == -1 and ctypes.get_errno() == errno.ESRCH
signal.pthread_sigmask(signal.SIG_BLOCK, {sig})
assert libc.tgkill(pid, pid, sig) == 0
child = os.fork()
if child == 0:
    os._exit(int(sig in signal.sigpending()))
assert os.waitpid(child, 0) == (child, 0)
assert sig in signal.sigpending()
os.execv(sys.executable, ['python3', '-S', '-c', 'import signal; assert signal.SIGUSR1 in signal.sigpending()'])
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
fn thread_signal_interrupts_the_target_sigsuspend() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, signal, threading
libc = ctypes.CDLL(None, use_errno=True)
sig = signal.SIGUSR1
seen = []
signal.signal(sig, lambda n, frame: seen.append(n))
signal.pthread_sigmask(signal.SIG_BLOCK, {sig})
ready = threading.Event()
results = []
def wait():
    mask = ctypes.c_uint64(0)
    ready.set()
    results.append((libc.syscall(133, ctypes.byref(mask), ctypes.c_size_t(8)), ctypes.get_errno()))
    assert sig in signal.pthread_sigmask(signal.SIG_BLOCK, set())
    results.append(sig in signal.sigpending())
t = threading.Thread(target=wait, daemon=True)
t.start()
assert ready.wait(5)
assert libc.tgkill(os.getpid(), t.native_id, sig) == 0
t.join(5)
assert not t.is_alive()
assert results == [(-1, errno.EINTR), False], results
assert seen == [sig], seen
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
fn thread_signals_check_guest_credentials_and_support_raise() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, signal
libc = ctypes.CDLL(None, use_errno=True)
sig = signal.SIGUSR1
pid = os.getpid()
seen = []
signal.signal(sig, lambda n, frame: seen.append(n))
signal.raise_signal(sig)
assert seen == [sig]
assert libc.syscall(130, pid, sig) == 0
assert libc.tgkill(pid, pid, sig) == 0
assert seen == [sig] * 3
assert libc.tgkill(pid, pid, 0) == 0
assert libc.syscall(130, 0, 0) == -1 and ctypes.get_errno() == errno.EINVAL
assert libc.syscall(136, ctypes.c_void_p(), 9) == -1 and ctypes.get_errno() == errno.EINVAL
assert libc.syscall(136, ctypes.c_void_p(), 8) == -1 and ctypes.get_errno() == errno.EFAULT
assert seen == [sig] * 3
child = os.fork()
if child == 0:
    os.setuid(65534)
    for number in [0, sig]:
        assert libc.tgkill(pid, pid, number) == -1 and ctypes.get_errno() == errno.EPERM
    me = os.getpid()
    assert libc.tgkill(me, me, 0) == 0
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
assert seen == [sig] * 3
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
fn realtime_signals_queue_individually_and_respect_the_soft_limit() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, resource, signal, struct
libc = ctypes.CDLL(None, use_errno=True)
pid = os.getpid()
sig = signal.SIGRTMIN + 3
signal.pthread_sigmask(signal.SIG_BLOCK, {sig, sig + 1})
mask = (ctypes.c_ulong * 16)()
assert libc.sigaddset(mask, sig) == 0
assert libc.sigaddset(mask, sig + 1) == 0
fd = libc.signalfd(-1, mask, os.O_NONBLOCK)
assert fd >= 0
limit = resource.RLIMIT_SIGPENDING
soft, hard = resource.getrlimit(limit)
assert soft >= 4
def send(number, error=0):
    result = libc.tgkill(pid, pid, number)
    assert result == (-1 if error else 0), (number, result, ctypes.get_errno())
    if error:
        assert ctypes.get_errno() == error
def drain(expected):
    data = os.read(fd, 128 * (len(expected) + 1))
    assert len(data) == 128 * len(expected)
    for i, (number, code) in enumerate(expected):
        assert struct.unpack_from('<IiiII', data, i * 128) == (number, 0, code, pid, os.getuid())
    assert sig not in signal.sigpending()
send(sig + 1)
for _ in range(3):
    send(sig)
# Thread-private pending entries come before the shared process queue.
os.kill(pid, sig)
os.kill(pid, sig)
drain([(sig, -6)] * 3 + [(sig + 1, -6), (sig, 0), (sig, 0)])
resource.setrlimit(limit, (0, hard))
send(sig, errno.EAGAIN)
resource.setrlimit(limit, (soft, hard))
send(sig)
drain([(sig, -6)])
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
fn queued_signal_limits_follow_the_receivers_real_user_id() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, resource, signal
libc = ctypes.CDLL(None, use_errno=True)
pid = os.getpid()
sig = signal.SIGRTMIN + 4
signal.pthread_sigmask(signal.SIG_BLOCK, {sig})
mask = (ctypes.c_ulong * 16)()
assert libc.sigaddset(mask, sig) == 0
fd = libc.signalfd(-1, mask, os.O_NONBLOCK)
assert fd >= 0
resource.setrlimit(resource.RLIMIT_SIGPENDING, (3, 3))
for _ in range(3):
    assert libc.tgkill(pid, pid, sig) == 0
assert libc.tgkill(pid, pid, sig) == -1 and ctypes.get_errno() == errno.EAGAIN
child = os.fork()
if child == 0:
    assert libc.tgkill(os.getpid(), os.getpid(), sig) == -1 and ctypes.get_errno() == errno.EAGAIN
    os.setuid(65534)
    assert libc.tgkill(os.getpid(), os.getpid(), sig) == 0
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
assert len(os.read(fd, 128)) == 128
assert libc.tgkill(pid, pid, sig) == 0
assert len(os.read(fd, 512)) == 384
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
fn synchronous_signal_waits_dequeue_only_requested_signals() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, signal, threading, time

libc = ctypes.CDLL(None, use_errno=True)
sig = signal.SIGUSR1
signal.pthread_sigmask(signal.SIG_BLOCK, {sig, signal.SIGUSR2})
seen = []
signal.signal(sig, lambda n, f: seen.append(n))
assert signal.sigtimedwait({sig}, 0) is None
os.kill(os.getpid(), sig)
os.kill(os.getpid(), signal.SIGUSR2)
info = signal.sigtimedwait({sig}, 1)
assert info.si_signo == sig and info.si_pid == os.getpid()
assert info.si_uid == os.getuid() and info.si_code == 0
assert sig not in signal.sigpending() and signal.SIGUSR2 in signal.sigpending()
assert signal.sigwait({signal.SIGUSR2}) == signal.SIGUSR2
assert sig in signal.pthread_sigmask(signal.SIG_BLOCK, set())
start = time.monotonic()
assert signal.sigtimedwait({sig}, 0.02) is None
assert time.monotonic() - start >= 0.015
child = os.fork()
if child == 0:
    time.sleep(0.02)
    os.kill(os.getppid(), sig)
    os._exit(0)
info = signal.sigwaitinfo({sig})
assert info.si_signo == sig and info.si_pid == child
assert os.waitpid(child, 0) == (child, 0)
def send_thread():
    time.sleep(0.01)
    signal.pthread_kill(threading.main_thread().ident, sig)
worker = threading.Thread(target=send_thread)
worker.start()
info = signal.sigtimedwait({sig}, 2)
assert info and info.si_signo == sig and info.si_pid == os.getpid(), info
worker.join()
mask = ctypes.c_ulong(1 << (sig - 1))
zero = (ctypes.c_long * 2)(0, 0)
invalid = (ctypes.c_long * 2)(0, 1000000000)
for ptr, ts, size, error in ((None, zero, 8, errno.EFAULT), (ctypes.byref(mask), zero, 7, errno.EINVAL),
                             (ctypes.byref(mask), zero, 8, errno.EAGAIN), (ctypes.byref(mask), invalid, 8, errno.EINVAL)):
    assert libc.syscall(137, ptr, None, ts, size) == -1
    assert ctypes.get_errno() == error, (ctypes.get_errno(), error)
os.kill(os.getpid(),sig)
assert libc.syscall(137, ctypes.byref(mask), ctypes.c_void_p(1), zero, 8) == -1
assert ctypes.get_errno() == errno.EFAULT
assert not seen and sig not in signal.sigpending()
print('wait-ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"wait-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn async_io_signals_the_guest_owner_across_dup_and_fork() -> anyhow::Result<()> {
    let script = r#"
import errno, fcntl, os, signal, socket, struct
sigio = {signal.SIGIO}
signal.pthread_sigmask(signal.SIG_BLOCK, sigio)
def receive():
    event = signal.sigtimedwait(sigio, 1)
    assert event and event.si_signo == signal.SIGIO and event.si_code == 128, event
def check(fd, writer):
    alias = os.dup(fd)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.ioctl(alias, 0x5452, struct.pack('i', 1))  # FIOASYNC
    assert fcntl.fcntl(fd, fcntl.F_GETFL) == flags | os.O_ASYNC
    fcntl.fcntl(alias, fcntl.F_SETOWN, os.getpid())
    os.close(alias)
    assert fcntl.fcntl(fd, fcntl.F_GETOWN) == os.getpid()
    assert signal.sigtimedwait(sigio, 0) is None
    for byte in (b'a', b'b'):
        os.write(writer, byte)
        receive()
    assert os.read(fd, 2) == b'ab'
    fcntl.fcntl(fd, fcntl.F_SETFL, flags)
    os.write(writer, b'c')
    assert signal.sigtimedwait(sigio, 0.01) is None
    assert os.read(fd, 1) == b'c'
    assert fcntl.fcntl(fd, fcntl.F_GETOWN) == os.getpid()

a, b = socket.socketpair()
with a, b:
    check(a.fileno(), b.fileno())
with socket.socket() as server:
    server.bind(('127.0.0.1', 0))
    server.listen()
    with socket.create_connection(server.getsockname()) as client:
        peer, _ = server.accept()
        with peer:
            check(peer.fileno(), client.fileno())
r, w = os.pipe()
check(r, w)
try:
    fcntl.fcntl(r, fcntl.F_SETOWN, 2147483647)
except OSError as exc:
    assert exc.errno == errno.ESRCH
else:
    raise AssertionError('accepted a missing PID')
fcntl.fcntl(r, fcntl.F_SETFL, os.O_ASYNC)
pid = os.fork()
if pid == 0:
    os.close(r)
    os.write(w, b'd')
    os._exit(0)
receive()
assert os.read(r, 1) == b'd'
assert os.waitpid(pid, 0) == (pid, 0)
os.close(w)
receive()
assert os.read(r, 1) == b''
os.close(r)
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
fn invalid_clone_flags_leave_the_guest_able_to_start_threads() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, threading
libc = ctypes.CDLL(None, use_errno=True)
SIGHAND, THREAD = 0x800, 0x10000
for flags in (THREAD, THREAD | SIGHAND, SIGHAND):
    assert libc.syscall(220, flags, 0, 0, 0, 0) == -1
    assert ctypes.get_errno() == errno.EINVAL
    args = (ctypes.c_uint64 * 11)(flags)
    assert libc.syscall(435, args, ctypes.sizeof(args)) == -1
    assert ctypes.get_errno() == errno.EINVAL
completed = []
worker = threading.Thread(target=lambda: completed.append(True))
worker.start()
worker.join()
assert completed == [True]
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
fn clone3_can_reset_handlers_while_preserving_ignored_and_blocked_signals() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, signal
libc = ctypes.CDLL(None, use_errno=True)
CLONE_CLEAR_SIGHAND, CLONE_SIGHAND = 1 << 32, 0x800
def action(sig):
    # Python caches the handlers set through signal.signal().
    # Read the actual arm64 kernel disposition, flags, restorer and mask.
    value = (ctypes.c_uint64 * 4)()
    assert libc.syscall(134, sig, None, value, 8) == 0
    return tuple(value)
def clone(flags):
    args = (ctypes.c_uint64 * 11)(flags, 0, 0, 0, signal.SIGCHLD)
    return libc.syscall(435, args, ctypes.sizeof(args))
signal.signal(signal.SIGUSR1, lambda *_: None)
signal.signal(signal.SIGUSR2, signal.SIG_IGN)
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
parent = action(signal.SIGUSR1), action(signal.SIGUSR2)
assert parent[0][0] > 1 and parent[1][0] == 1
assert clone(CLONE_CLEAR_SIGHAND | CLONE_SIGHAND) == -1
assert ctypes.get_errno() == errno.EINVAL
for flags in (0, CLONE_CLEAR_SIGHAND):
    pid = clone(flags)
    assert pid >= 0, ctypes.get_errno()
    if pid == 0:
        expected = ((0, 0, 0, 0), (1, 0, 0, 0)) if flags else parent
        actual = action(signal.SIGUSR1), action(signal.SIGUSR2)
        assert actual == expected, (flags, actual, expected)
        assert signal.SIGUSR1 in signal.pthread_sigmask(signal.SIG_BLOCK, set())
        os._exit(27)
    assert os.waitpid(pid, 0) == (pid, 27 << 8)
    assert (action(signal.SIGUSR1), action(signal.SIGUSR2)) == parent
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
fn child_notifications_follow_the_parent_disposition_and_include_cpu_time() -> anyhow::Result<()> {
    let script = r#"
import ctypes, os, signal, struct, time
libc = ctypes.CDLL(None, use_errno=True)
chld, cont = signal.SIGCHLD, signal.SIGCONT
signal.pthread_sigmask(signal.SIG_BLOCK, {chld})
def disposition(handler, flags):
    act = (ctypes.c_uint64 * 4)(handler, flags, 0, 0)
    assert libc.syscall(134, chld, act, None, 8) == 0
def notice(pid, code, status):
    info = signal.sigtimedwait({chld}, 1)
    assert info and (info.si_pid, info.si_uid, info.si_code, info.si_status) == (
        pid, os.getuid(), code, status), info

for handler, flags in [(1, 0), (0, 2)]:  # SIG_IGN, SA_NOCLDWAIT
    disposition(handler, flags)
    pid = os.fork()
    if not pid:
        os._exit(37)
    try:
        os.waitpid(pid, 0)
        raise AssertionError('unexpected waitable zombie')
    except ChildProcessError:
        pass
    if handler == 0:
        notice(pid, os.CLD_EXITED, 37)
    assert signal.sigtimedwait({chld}, 0) is None

for flags in (0, 1):  # SA_NOCLDSTOP
    disposition(0, flags)
    read, write = os.pipe()
    pid = os.fork()
    if not pid:
        os.close(write)
        seen = []
        signal.signal(cont, lambda sig, frame: seen.append(sig))
        signal.pthread_sigmask(signal.SIG_BLOCK, {cont})
        os.kill(os.getpid(), signal.SIGSTOP)
        assert cont in signal.sigpending() and not seen
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {cont})
        assert os.read(read, 1) == b'!'
        assert seen == [cont], seen
        until = time.process_time() + .05
        while time.process_time() < until:
            sum(range(100))
        os._exit(42)
    os.close(read)
    assert os.waitpid(pid, os.WUNTRACED) == (pid, (signal.SIGSTOP << 8) | 127)
    if not flags:
        notice(pid, os.CLD_STOPPED, signal.SIGSTOP)
    assert signal.sigtimedwait({chld}, 0) is None
    os.kill(pid, cont)
    assert os.waitpid(pid, os.WCONTINUED) == (pid, 0xffff)
    if not flags:
        notice(pid, os.CLD_CONTINUED, cont)
    assert signal.sigtimedwait({chld}, 0) is None
    os.write(write, b'!')
    os.close(write)
    assert os.waitpid(pid, 0) == (pid, 42 << 8)
    mask = ctypes.c_uint64(1 << (chld - 1))
    if not flags:
        info = ctypes.create_string_buffer(128)
        timeout = (ctypes.c_long * 2)(1, 0)
        assert libc.syscall(137, ctypes.byref(mask), info, timeout, 8) == chld
        reported, uid, status, user, system = struct.unpack_from('<III4xQQ', info.raw, 16)
    else:
        fd = libc.syscall(74, -1, ctypes.byref(mask), 8, os.O_NONBLOCK)
        assert fd >= 0
        info = os.read(fd, 128)
        os.close(fd)
        reported, uid, status, user, system = struct.unpack_from('<II20xI12xQQ', info, 12)
    assert (reported, uid, status) == (pid, os.getuid(), 42)
    assert user + system >= 4, (user, system)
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
fn wait_and_parent_death_follow_the_thread_that_created_the_child() -> anyhow::Result<()> {
    let script = r#"
import ctypes, os, signal, threading, warnings
libc = ctypes.CDLL(None, use_errno=True)
WNOTHREAD = 0x20000000
pid = os.fork()
if pid == 0:
    os._exit(12)
assert os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT).si_status == 12
results = []
def wait():
    try:
        results.append(os.waitpid(pid, WNOTHREAD | os.WNOHANG))
    except ChildProcessError:
        results.append('no child')
other = threading.Thread(target=wait)
other.start()
other.join()
assert results == ['no child'], results
assert os.waitpid(pid, WNOTHREAD) == (pid, 12 << 8)

ready, notify = os.pipe()
release, finish = os.pipe()
def create():
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', DeprecationWarning)
        child = os.fork()
    if not child:
        sig = signal.SIGUSR1
        signal.pthread_sigmask(signal.SIG_BLOCK, {sig})
        assert libc.prctl(1, sig, 0, 0, 0) == 0  # PR_SET_PDEATHSIG
        os.write(notify, b'r')
        assert os.read(release, 1) == b'x'
        info = signal.sigtimedwait({sig}, 1)
        os._exit(71 if info and info.si_pid == os.getppid() else 91)
    assert os.read(ready, 1) == b'r'
    results.append(child)
creator = threading.Thread(target=create)
creator.start()
creator.join()
os.write(finish, b'x')
child = results[-1]
assert os.waitpid(child, WNOTHREAD) == (child, 71 << 8)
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
fn orphaned_process_groups_ignore_default_terminal_stops_but_not_sigstop() -> anyhow::Result<()> {
    let script = r#"
import os, signal
for orphan in (True, False):
    child = os.fork()
    if not child:
        if orphan:
            os.setsid()
        else:
            os.setpgid(0, 0)
        for sig in (signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU, signal.SIGSTOP):
            if sig != signal.SIGSTOP:
                signal.signal(sig, signal.SIG_DFL)
            os.kill(os.getpid(), sig)
        os._exit(12)
    expected = [signal.SIGSTOP] if orphan else [signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU, signal.SIGSTOP]
    stopped = []
    while True:
        pid, status = os.waitpid(child, os.WUNTRACED)
        if not os.WIFSTOPPED(status):
            assert status == 12 << 8
            break
        stopped.append(os.WSTOPSIG(status))
        os.kill(pid, signal.SIGCONT)
    assert stopped == expected, (stopped, expected)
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
fn inherited_epoll_tracks_the_original_signalfd_wait_queue_until_reregistered() -> anyhow::Result<()>
{
    let script = r#"
import ctypes, os, signal, select
sig = signal.SIGUSR1
signal.pthread_sigmask(signal.SIG_BLOCK, {sig})
libc = ctypes.CDLL(None, use_errno=True)
mask = (ctypes.c_ulong * 16)()
assert libc.sigaddset(mask, sig) == 0
fd = libc.signalfd(-1, mask, os.O_NONBLOCK)
assert fd >= 0
p = select.poll()
p.register(fd, select.POLLIN)
for mode in ['idle', 'mod-idle', 'mod-ready', 're-add', 'parent-before']:
    ep = select.epoll()
    if mode == 'parent-before':
        os.kill(os.getpid(), sig)
        assert len(os.read(fd, 128)) == 128
    ep.register(fd, select.EPOLLIN)
    child = os.fork()
    if child == 0:
        if mode == 'mod-idle':
            ep.modify(fd, select.EPOLLIN)
        if mode == 're-add':
            ep.unregister(fd)
            ep.register(fd, select.EPOLLIN)
        os.kill(os.getpid(), sig)
        if mode == 'mod-ready':
            ep.modify(fd, select.EPOLLIN)
        assert p.poll(0) == [(fd, select.POLLIN)]
        expected = [(fd, select.EPOLLIN)] if mode in ('mod-ready', 're-add') else []
        assert ep.poll(0) == expected
        assert ep.poll(0) == expected
        assert len(os.read(fd, 128)) == 128
        assert not ep.poll(0)
        os.kill(os.getpid(), sig)
        assert bool(ep.poll(0)) == (mode == 're-add')
        assert len(os.read(fd, 128)) == 128
        assert not ep.poll(0)
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    assert not ep.poll(0)
    os.kill(os.getpid(), sig)
    assert bool(ep.poll(0)) == (mode != 're-add')
    assert len(os.read(fd, 128)) == 128
    ep.close()
os.close(fd)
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
