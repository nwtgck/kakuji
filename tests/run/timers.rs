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
