use super::{Path, image, run};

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
