use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn nested_epoll_checks_ancestors_cycles_and_descriptor_lifetimes() -> anyhow::Result<()> {
    let script = r#"
import errno, os, select
I = select.EPOLLIN
def expect(code, call, *args):
    try:
        call(*args)
    except OSError as e:
        assert e.errno == code, (e, code)
    else:
        raise AssertionError((code, call))

# Joining chains is subject to the limit above and below the new link.
p = [select.epoll() for _ in range(6)]
for n in (0,1,3,4):
    p[n].register(p[n+1], I)
expect(errno.ELOOP, p[2].register, p[3], I)
p[4].unregister(p[5])
p[2].register(p[3], I)
expect(errno.ELOOP, p[4].register, p[5], I)
expect(errno.ELOOP, p[5].register, p[0], I)
expect(errno.ELOOP, p[4].register, p[0], I)
expect(errno.EINVAL, p[4].register, p[4], I)
dup = os.dup(p[4].fileno())
expect(errno.EINVAL, p[4].register, dup, I)
os.close(dup)
expect(errno.EEXIST, p[0].register, p[1], I)
expect(errno.EINVAL, p[5].register, p[3], I | select.EPOLLEXCLUSIVE)
pid = os.fork()
if not pid:
    for ep in p[:4]:
        ep.close()
    # Only the parent can still see the epolls above p[4].
    expect(errno.ELOOP, p[4].register, p[5], I)
    os._exit(0)
assert os.waitpid(pid,0) == (pid,0)
p[0].close()
p[4].register(p[5], I)
for ep in p:
    ep.close()

# A short-lived inner epoll must not be kept alive by a watch.
with select.epoll() as outer:
    inner = select.epoll()
    original = inner.fileno()
    alias = os.dup(original)
    fd = os.eventfd(1)
    inner.register(fd, I)
    outer.register(inner, I)
    inner.close()
    assert outer.poll(0) == [(original, I)]
    new = select.epoll()
    assert new.fileno() == original
    outer.register(new, I)
    assert outer.poll(0) == [(original, I)]
    os.close(alias)
    assert outer.poll(0) == []
    new.register(fd, I)
    assert outer.poll(0) == [(original, I)]
    new.close()
    assert outer.poll(0) == []
    os.close(fd)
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
fn nested_epoll_propagates_input_edges_and_timer_deadlines() -> anyhow::Result<()> {
    let script = r#"
import os, select, time
I, N, ET = select.EPOLLIN, select.EPOLLRDNORM, select.EPOLLET
for mode in (0, ET):
    r,w = os.pipe()
    with select.epoll() as a, select.epoll() as b:
        a.register(r, I | mode)
        b.register(a, I | N | ET)
        outer = [(a.fileno(), I | N)]
        assert b.poll(0) == []
        os.write(w, b'a')
        assert b.poll(0) == outer
        assert b.poll(0) == []
        assert a.poll(0) == [(r, I)]
        assert a.poll(0) == ([] if mode else [(r,I)])
        assert b.poll(0) == []
        os.write(w, b'b')
        # Linux 7.3 tracks EPOLLET on the pipe's own poll registration.
        # An edge-triggered outer epoll alone does not enable per-write
        # wakeups while a level-triggered pipe still has unread bytes.
        assert b.poll(0) == (outer if mode else [])
        assert a.poll(0) == [(r, I)]
        assert os.read(r, 2) == b'ab'
        os.write(w, b'c')
        assert b.poll(0) == outer
        assert os.read(r, 1) == b'c'
        assert b.poll(0) == []
    os.close(r)
    os.close(w)

fd = os.timerfd_create(time.CLOCK_MONOTONIC)
with select.epoll() as a, select.epoll() as b, select.epoll() as c:
    a.register(fd, I | select.EPOLLONESHOT)
    b.register(a, I)
    c.register(b, I | select.EPOLLONESHOT)
    poller = select.poll()
    poller.register(c, I)
    assert c.poll(0) == []
    os.timerfd_settime(fd, initial=0.045)
    start = time.monotonic()
    assert c.poll(3) == [(b.fileno(), I)]
    assert time.monotonic() - start < 2.5
    assert c.poll(0) == []
    c.modify(b, I)
    assert poller.poll(0) == [(c.fileno(), I)]
    assert b.poll(0) == [(a.fileno(), I)]
    assert a.poll(0) == [(fd, I)]
    assert a.poll(0) == b.poll(0) == c.poll(0) == []
    a.modify(fd, I)
    assert c.poll(0) == [(b.fileno(), I)]
    assert int.from_bytes(os.read(fd,8), 'little') == 1
    assert poller.poll(0) == []
    os.timerfd_settime(fd, initial=0.02)
    assert poller.poll(1000) == [(c.fileno(),I)]
    assert int.from_bytes(os.read(fd,8), 'little') == 1
    os.timerfd_settime(fd, initial=0.02)
    assert select.select([c], [], [], 1) == ([c], [], [])
    assert int.from_bytes(os.read(fd,8), 'little') == 1
os.close(fd)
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
fn nested_epoll_limits_wakeup_paths_across_duplicate_descriptors() -> anyhow::Result<()> {
    let script = r#"
import errno, os, select
I = select.EPOLLIN
def reject(call, *args):
    try:
        call(*args)
    except OSError as e:
        assert e.errno == errno.EINVAL, e
    else:
        raise AssertionError('too many wakeup paths')

# Ten parallel paths of length five to one file are allowed.
fd = os.eventfd(1)
p = [select.epoll() for _ in range(5)]
p[0].register(fd, I)
for n in range(1,4):
    p[n].register(p[n-1], I)
aliases = [os.dup(p[3].fileno()) for _ in range(11)]
for duplicate in aliases[:10]:
    p[4].register(duplicate, I)
reject(p[4].register, aliases[10], I)
assert sorted(p[4].poll(0)) == sorted((dup,I) for dup in aliases[:10])
p[4].unregister(aliases[1])
p[4].register(aliases[10], I)
assert len(p[4].poll(0)) == 10
# A second bottom watch on a dup of the same open file doubles the count.
dup = os.dup(fd)
reject(p[0].register, dup, I)
os.close(dup)
assert p[0].poll(0) == [(fd, I)]
p[0].unregister(fd)
p[4].register(aliases[1], I)
reject(p[0].register, fd, I)
assert p[4].poll(0) == []
for ep in p:
    ep.close()
for duplicate in aliases:
    os.close(duplicate)
os.close(fd)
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
