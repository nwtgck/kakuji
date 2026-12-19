use super::{Path, image, run};

fn python(script: &str) -> anyhow::Result<()> {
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
fn blocked_alarm_restarts_only_after_process_signal_dequeue() -> anyhow::Result<()> {
    python(
        r#"
import ctypes, os, signal, threading, time
alarm = signal.SIGALRM
timer = signal.ITIMER_REAL
signal.pthread_sigmask(signal.SIG_BLOCK, {alarm})
libc = ctypes.CDLL(None)
mask = ctypes.create_string_buffer(128)
assert libc.sigemptyset(mask) == libc.sigaddset(mask, alarm) == 0
fd = libc.signalfd(-1, mask, os.O_NONBLOCK)
assert fd >= 0
for how in ['wait', 'fd', 'disarm', 'replace']:
    signal.setitimer(timer, 0.002, 10)
    time.sleep(0.025)
    assert alarm in signal.sigpending()
    assert signal.getitimer(timer) == (0, 10)
    if how == 'wait':
        signal.pthread_kill(threading.get_ident(), alarm)
        assert signal.sigtimedwait({alarm}, 0).si_signo == alarm
        assert signal.getitimer(timer) == (0, 10)
    if how == 'disarm':
        signal.setitimer(timer, 0)
    if how == 'replace':
        signal.setitimer(timer, 100, 30)
    if how == 'fd':
        assert int.from_bytes(os.read(fd, 128)[:4], 'little') == alarm
    else:
        assert signal.sigtimedwait({alarm}, 0).si_signo == alarm
    left, interval = signal.getitimer(timer)
    if how == 'disarm':
        assert (left, interval) == (0, 0)
    elif how == 'replace':
        assert 30 < left <= 100 and interval == 30
    else:
        assert 0 < left <= 10 and interval == 10
    signal.setitimer(timer, 0)
os.close(fd)
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python 3.13+ image tar"]
fn timerfd_expirations_are_shared_across_readers_and_epoll() -> anyhow::Result<()> {
    python(
        r#"
import errno, fcntl, os, select, sys, time
fd = os.timerfd_create(time.CLOCK_MONOTONIC, flags=os.TFD_NONBLOCK | os.TFD_CLOEXEC)
assert os.readlink(f'/proc/self/fd/{fd}') == 'anon_inode:[timerfd]'
assert not os.get_inheritable(fd)
assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR
assert os.timerfd_gettime_ns(fd) == (0, 0)
for count, expected in [(7, errno.EINVAL), (8, errno.EAGAIN)]:
    try:
        os.read(fd, count)
    except OSError as e:
        assert e.errno == expected, e
    else:
        raise AssertionError(count)
other = os.dup(fd)
with select.epoll() as ep:
    ep.register(fd, select.EPOLLIN | select.EPOLLET)
    assert not ep.poll(0)
    assert os.timerfd_settime_ns(other, initial=10_000_000) == (0, 0)
    assert ep.poll(2) == [(fd, select.EPOLLIN)]
    assert not ep.poll(0)
    assert select.select([other], [], [], 0)[0] == [other]
    assert int.from_bytes(os.read(other, 16), sys.byteorder) == 1
    os.timerfd_settime_ns(fd, initial=1_000_000, interval=1_000_000)
    assert ep.poll(2) == [(fd, select.EPOLLIN)]
    time.sleep(0.01)
    assert not ep.poll(0)
    assert os.timerfd_gettime_ns(fd)[1] == 1_000_000
    assert int.from_bytes(os.read(fd, 8), sys.byteorder) >= 10
    assert os.timerfd_settime_ns(fd, initial=0)[1] == 1_000_000
    assert not ep.poll(0)
os.close(fd)
os.set_blocking(other, True)
os.timerfd_settime_ns(other, initial=20_000_000)
assert int.from_bytes(os.read(other, 8), sys.byteorder) == 1
os.close(other)
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python 3.13+ image tar"]
fn absolute_timerfds_and_tai_sleeps_use_their_guest_clocks() -> anyhow::Result<()> {
    python(
        r#"
import ctypes, os, select, sys, time
libc = ctypes.CDLL(None)
def ts(ns):
    return (ctypes.c_long * 2)(*divmod(ns, 1_000_000_000))
assert time.clock_getres(11) > 0
for flags in (0, 1):
    start = time.clock_gettime_ns(11)
    request = ts((start if flags else 0) + 10_000_000)
    assert libc.clock_nanosleep(11, flags, request, None) == 0
    assert time.clock_gettime_ns(11) >= start + 10_000_000
for clock in (time.CLOCK_REALTIME, time.CLOCK_MONOTONIC, time.CLOCK_BOOTTIME):
    fd = os.timerfd_create(clock)
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    target = time.clock_gettime_ns(clock) + 25_000_000
    os.timerfd_settime_ns(fd, flags=os.TFD_TIMER_ABSTIME, initial=target)
    assert poll.poll(2000) == [(fd, select.POLLIN)]
    assert time.clock_gettime_ns(clock) >= target
    assert int.from_bytes(os.read(fd, 8), sys.byteorder) == 1
    assert os.timerfd_gettime_ns(fd) == (0, 0)
    os.timerfd_settime_ns(fd, flags=os.TFD_TIMER_ABSTIME, initial=target)
    assert select.select([fd], [], [], 0)[0] == [fd]
    os.close(fd)
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn relative_sleeps_write_remaining_time_on_timer_interrupt() -> anyhow::Result<()> {
    python(
        r#"
import ctypes as c, errno, signal, time
libc = c.CDLL(None, use_errno=True)
ts = c.c_long * 2
spec = c.c_long * 4
fired = []
signal.signal(signal.SIGALRM, lambda sig, frame: fired.append(sig))
signal.siginterrupt(signal.SIGALRM, False)
for clock in (time.CLOCK_REALTIME, time.CLOCK_MONOTONIC, time.CLOCK_BOOTTIME, 11):
    timer = c.c_void_p()
    assert libc.timer_create(clock, None, c.byref(timer)) == 0, c.get_errno()
    try:
        for absolute in (0, 1):
            fired.clear()
            rem = ts(-1, -1)
            deadline = time.clock_gettime_ns(clock) if absolute else 0
            request = ts(*divmod(deadline + 500_000_000, 1_000_000_000))
            assert libc.timer_settime(timer, 0, spec(0, 0, 0, 50_000_000), None) == 0
            assert libc.clock_nanosleep(clock, absolute, request, rem) == errno.EINTR
            assert fired == [signal.SIGALRM]
            if absolute:
                assert tuple(rem) == (-1, -1)
            else:
                assert rem[0] == 0 and 0 < rem[1] < 500_000_000, tuple(rem)
    finally:
        assert libc.timer_delete(timer) == 0
for bad in (False, True):
    rem = ts(-1, -1)
    signal.setitimer(signal.ITIMER_REAL, 0.05)
    assert libc.syscall(101, ts(0, 500_000_000), 1 if bad else rem) == -1
    assert c.get_errno() == (errno.EFAULT if bad else errno.EINTR), c.get_errno()
    if not bad:
        assert rem[0] == 0 and 0 < rem[1] < 500_000_000
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn posix_timers_report_payloads_and_overruns_through_signal_fds() -> anyhow::Result<()> {
    python(
        r#"
import ctypes as c, errno, os, select, signal, struct, time
libc = c.CDLL(None, use_errno=True)
call = libc.syscall
spec = c.c_long * 4
sig = signal.SIGUSR1
signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
payload = 0x12345678abcdef01
event = c.create_string_buffer(struct.pack('Qii', payload, sig, 0), 64)
ident = c.c_int()
assert call(107, 1, event, c.byref(ident)) == 0, c.get_errno()
t = ident.value
status = spec()
assert call(108, t, status) == 0 and tuple(status) == (0, 0, 0, 0)
fd = call(74, -1, c.byref(c.c_ulong(1 << (sig - 1))), 8, os.O_NONBLOCK)
assert fd >= 0, c.get_errno()
assert call(110, t, 0, spec(0, 2_000_000, 0, 5_000_000), None) == 0
assert select.select([fd], [], [], 2)[0] == [fd]
time.sleep(0.02)
assert call(108, t, status) == 0
assert tuple(status)[:3] == (0, 2_000_000, 0) and 0 < status[3] <= 2_000_000
record = os.read(fd, 128)
def field(offset, kind='i'):
    return struct.unpack_from(kind, record, offset)[0]
assert field(0) == sig and field(8) == -2 and field(24) == t
assert field(32) >= 5 and call(109, t) == field(32), (field(32), call(109, t))
assert field(44, 'I') == payload & 0xffffffff and field(48, 'Q') == payload
assert call(110, t, 0, spec(0, 1, 0, 0), status) == 0
assert status[1] == 2_000_000
assert call(108, t, status) == 0 and tuple(status) == (0, 0, 0, 0)
assert call(109, t) == 0
os.close(fd)
assert call(110, t, 1, spec(0, 0, 0, 1), None) == 0
info = signal.sigtimedwait([sig], 2)
assert info and info.si_signo == sig and info.si_code == -2, info
assert call(111, t) == 0
assert call(108, t, status) == -1 and c.get_errno() == errno.EINVAL
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn cpu_interval_timers_count_work_across_threads_and_skip_sleep() -> anyhow::Result<()> {
    python(
        r#"
import os, resource, signal, threading, time
for which, sig in [(signal.ITIMER_VIRTUAL, signal.SIGVTALRM), (signal.ITIMER_PROF, signal.SIGPROF)]:
    assert signal.getitimer(which) == (0, 0)
    signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
    assert signal.setitimer(which, .1, .05) == (0, 0)
    time.sleep(.2)
    assert signal.getitimer(which)[0] > 0 and sig not in signal.sigpending()
    pid = os.fork()
    if not pid:
        os._exit(int(signal.getitimer(which) != (0, 0)))
    assert os.waitpid(pid, 0) == (pid, 0)
    for i in range(2):
        deadline = time.monotonic() + 4
        while sig not in signal.sigpending() and time.monotonic() < deadline:
            for _ in range(1000):
                pass
        info = signal.sigtimedwait([sig], 0)
        assert info and info.si_signo == sig and info.si_code == 128, info
    remaining, period = signal.setitimer(which, 0)
    assert remaining > 0 and period == .05
    assert signal.getitimer(which) == (0, 0)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, [sig])

get = resource.getrusage
stats = []
def work():
    start = get(resource.RUSAGE_THREAD)
    for _ in range(30000):
        os.getpid()
    end = get(resource.RUSAGE_THREAD)
    stats.append((end.ru_utime - start.ru_utime, end.ru_stime - start.ru_stime))

for seconds in (0, 60, 0):
    signal.setitimer(signal.ITIMER_PROF, seconds)
    before = get(resource.RUSAGE_SELF)
    start = time.process_time()
    worker = threading.Thread(target=work)
    worker.start()
    worker.join()
    elapsed = time.process_time() - start
    after = get(resource.RUSAGE_SELF)
    remaining = signal.setitimer(signal.ITIMER_PROF, 0)[0]
    assert (remaining > 0) == bool(seconds)
    user, system = stats.pop()
    # Linux scales sampled user/system ticks against runtime independently
    # for a thread and its group. Only their totals are comparable across
    # scopes. getrusage truncates each component to microseconds.
    assert user >= 0 and system >= 0 and user + system > 0
    group_user = after.ru_utime - before.ru_utime
    group_system = after.ru_stime - before.ru_stime
    assert group_user >= 0 and group_system >= 0
    assert group_user + group_system + 0.000004 >= user + system
    assert elapsed + 0.000002 >= user + system
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn select_and_poll_report_remaining_time_on_expiry_and_interrupt() -> anyhow::Result<()> {
    python(
        r#"
import ctypes, errno, mmap, os, signal
libc = ctypes.CDLL(None, use_errno=True)
received = []
signal.signal(signal.SIGALRM, lambda sig, frame: received.append(sig))
signal.siginterrupt(signal.SIGALRM, False)
page = mmap.mmap(-1, 4096)
timeout = (ctypes.c_long * 2).from_buffer(page)
address = ctypes.c_void_p(ctypes.addressof(timeout))
def wait(number):
    if number == 72:
        return libc.syscall(number, 0, None, None, None, timeout, None)
    return libc.syscall(number, None, 0, timeout, None, 8)
for number in (72, 73):  # pselect6, ppoll
    timeout[:] = 0, 2_000_000
    assert wait(number) == 0 and tuple(timeout) == (0, 0)
    timeout[:] = 0, 2_000_000
    assert libc.mprotect(address, len(page), mmap.PROT_READ) == 0
    assert wait(number) == 0 and tuple(timeout) == (0, 2_000_000)
    assert libc.mprotect(address, len(page), mmap.PROT_READ | mmap.PROT_WRITE) == 0
    timeout[:] = 2, 0
    signal.setitimer(signal.ITIMER_REAL, 0.05)
    assert wait(number) == -1 and ctypes.get_errno() == errno.EINTR
    assert received.pop() == signal.SIGALRM
    assert (0, 0) < tuple(timeout) < (2, 0), tuple(timeout)
"#,
    )
}
