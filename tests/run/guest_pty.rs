use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python 3.13+ image tar"]
fn guest_ptmx_exposes_isolated_canonical_and_raw_slaves() -> anyhow::Result<()> {
    let script = r#"
import errno, fcntl, os, select, stat, struct, termios, tty

def error(code, fn, *args):
    try:
        fn(*args)
    except OSError as exc:
        assert exc.errno == code, (exc, code)
    else:
        raise AssertionError((fn, args))

def readable(fd, timeout=0):
    return bool(select.select([fd],[],[],timeout)[0])

m = os.posix_openpt(os.O_RDWR | os.O_NOCTTY)
name = os.ptsname(m)
assert name.startswith('/dev/pts/'), name
# devtmpfs and devpts can expose distinct nodes for the same multiplexer.
master = os.fstat(m)
assert os.path.samestat(os.stat(os.ttyname(m)), master)
assert stat.S_ISCHR(master.st_mode)
assert master.st_rdev == os.stat('/dev/pts/ptmx').st_rdev
assert stat.S_ISCHR(os.stat(name).st_mode)
assert name.split('/')[-1] in os.listdir('/dev/pts')
error(errno.EIO, os.open, name, os.O_RDWR | os.O_NOCTTY)
os.grantpt(m)
os.unlockpt(m)
s = os.open(name, os.O_RDWR | os.O_NOCTTY)
assert os.ttyname(s) == name
assert os.path.samestat(os.stat(name), os.fstat(s))
assert os.isatty(m) and os.isatty(s)
termios.tcsetwinsize(m,(42,91))
assert termios.tcgetwinsize(s)==(42,91)
m2,s2 = os.openpty()
assert os.ttyname(s2) != name
assert termios.tcgetwinsize(s2) != (42,91)
assert not readable(m)
os.write(m,b'abx\x7fc')
assert not readable(s)
os.write(m,b'\r')
assert readable(s,1)
assert os.read(s,100)==b'abc\n'
assert readable(m,1)
assert os.read(m,100)==b'abx\x08 \x08c\r\n'
os.write(s,b'hello\n')
assert readable(m,1)
assert os.read(m,100)==b'hello\r\n'
assert not readable(s2) and not readable(m2)
print('canonical ok',flush=True)
tty.setraw(s)
with select.epoll() as ep:
    ep.register(s,select.EPOLLIN)
    os.write(m,b'\x00\x03\x1a\n\r')
    assert ep.poll(1)==[(s,select.EPOLLIN)]
    assert struct.unpack('I',fcntl.ioctl(s,termios.FIONREAD,bytes(4)))[0]==5
    assert os.read(s,100)==b'\x00\x03\x1a\n\r'
    assert not readable(m)
os.write(s,b'\x00\n')
assert readable(m,1) and os.read(m,100)==b'\x00\n'
os.set_blocking(s,False)
error(errno.EAGAIN, os.read, s,1)
print('raw ok',flush=True)
other = os.dup(s)
os.close(s)
os.write(other,b'abc')
os.close(other)
assert os.read(m,10)==b'abc'
error(errno.EIO, os.read, m, 1)
q = select.poll()
q.register(m,select.POLLIN)
assert q.poll(1000)[0][1] & select.POLLHUP
s = os.open(name,os.O_RDWR|os.O_NOCTTY)
os.close(m)
assert not os.path.exists(name)
assert os.read(s, 1)==b''
error(errno.EIO, os.write, s, b'a')
for fd in (s,m2,s2):
    os.close(fd)
print('cleanup ok',flush=True)

import os, select, termios
m,s=os.openpty()
r=os.open('/proc/self/fd/'+str(s),os.O_RDWR|os.O_NOCTTY)
os.close(s)
assert os.isatty(r)
os.write(m,b'yes\n')
assert select.select([r],[],[],1)[0] and os.read(r,12)==b'yes\n'
assert os.read(m,80)==b'yes\r\n'
os.close(r)
os.close(m)
print('reopen ok')

import os,select,tty
m,s=os.openpty()
tty.setraw(s)
with select.epoll() as ep:
    ep.register(m,select.EPOLLIN|select.EPOLLET)
    for data in (b'a',b'b'):
        assert os.write(s,data)==1
        assert ep.poll(1)==[(m,select.EPOLLIN)]
        assert os.read(m,1)==data
    ep.unregister(m)
    ep.register(s,select.EPOLLIN|select.EPOLLET)
    for data in (b'c',b'd'):
        assert os.write(m,data)==1
        assert ep.poll(1)==[(s,select.EPOLLIN)]
        assert os.read(s,1)==data
os.close(m)
os.close(s)
print('edge triggered ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        output.stdout,
        b"canonical ok\nraw ok\ncleanup ok\nreopen ok\nedge triggered ok\n"
    );
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python 3.13+ image tar"]
fn guest_session_uses_the_slave_and_hangs_up_on_the_last_master_close() -> anyhow::Result<()> {
    let script = r#"
import os, select, signal, termios
m,s = os.openpty()
pid = os.fork()
if pid==0:
    os.close(m)
    os.login_tty(s)
    assert os.getsid(0)==os.getpid()
    assert os.tcgetpgrp(0)==os.getpgrp()
    t = os.open('/dev/tty',os.O_RDWR)
    os.write(t,b'child ready\n')
    assert os.read(t,256)==b'payload\n'
    os.write(1,b'child done\n')
    os.close(t)
    os._exit(53)
os.close(s)
def read_until(token):
    out = b''
    while token not in out:
        assert select.select([m],[],[],3)[0], out
        out += os.read(m,256)
    return out
assert read_until(b'child ready\r\n')==b'child ready\r\n'
assert os.write(m,b'payload\n')==8
assert read_until(b'child done\r\n')==b'payload\r\nchild done\r\n'
assert os.waitpid(pid,0)==(pid,53<<8)
os.close(m)
print('login_tty ok',flush=True)

import os, signal, select, time
master,slave=os.openpty()
pid=os.fork()
if not pid:
    os.close(master)
    os.login_tty(slave)
    signal.signal(signal.SIGHUP, lambda *args: os._exit(27))
    signal.alarm(4)
    os.write(1,b'ready\n')
    signal.pause()
    os._exit(91)
os.close(slave)
assert select.select([master],[],[],3)[0]
assert os.read(master,64)==b'ready\r\n'
dup=os.dup(master)
os.close(master)
assert os.waitpid(pid,os.WNOHANG)==(0,0)
os.close(dup)
assert os.waitpid(pid,0)==(pid,27<<8)
print('hangup ok')

import os, fcntl, termios, select
master,slave = os.openpty()
for turn in range(2):
    pid = os.fork()
    if not pid:
        os.close(master)
        os.login_tty(slave)
        assert os.tcgetpgrp(0) == os.getpid()
        os.write(1, b"claimed\n")
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert select.select([master], [], [], 1)[0]
    assert os.read(master, 64) == b"claimed\r\n"
    print("process exited", turn, flush=True)
os.close(master)
assert not os.isatty(slave)
try:
    fcntl.ioctl(slave, termios.TIOCGWINSZ, bytes(8))
except OSError as e:
    assert e.errno == 5
else:
    raise AssertionError("ioctl after hangup")
os.close(slave)
print("released")
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        output.stdout,
        b"login_tty ok\nhangup ok\nprocess exited 0\nprocess exited 1\nreleased\n"
    );
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python 3.13+ image tar"]
fn guest_pty_read_deadlines_follow_vmin_and_vtime() -> anyhow::Result<()> {
    let script = r#"
import os, select, termios, time, tty
m,s=os.openpty()
tty.setraw(s)
def settings(minimum,timeout):
    attr=termios.tcgetattr(s)
    attr[6][termios.VMIN]=minimum
    attr[6][termios.VTIME]=timeout
    termios.tcsetattr(s,termios.TCSANOW,attr)
settings(0,0)
assert os.read(s,1)==b''
settings(0,1)
start=time.monotonic()
assert os.read(s,1)==b''
assert time.monotonic()-start>=0.05
settings(3,1)
os.write(m,b'!')
assert select.select([s],[],[],1)[0]
start=time.monotonic()
assert os.read(s,16)==b'!'
assert time.monotonic()-start>=0.05
settings(3,0)
os.set_blocking(s,False)
os.write(m,b'A')
assert os.read(s,16)==b'A'
os.close(s)
os.close(m)
print('vmin vtime ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(output.stdout, b"vmin vtime ok\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python 3.13+ image tar"]
fn guest_pty_transfers_payloads_through_vectors_sendfile_and_splice() -> anyhow::Result<()> {
    let script = r#"
import os, select, tempfile, tty
master, slave = os.openpty()
tty.setraw(slave)
def receive(expected):
    assert select.select([master], [], [], 0.5)[0], expected
    assert os.read(master, 128) == expected
assert os.writev(slave, [b'one', b'two']) == 6
receive(b'onetwo')
print('writev', flush=True)
assert os.write(master, b'sixsix') == 6
first, last = bytearray(3), bytearray(3)
assert os.readv(slave, (first, last)) == 6
assert first == last == b'six'
print('readv', flush=True)
with tempfile.TemporaryFile() as f:
    f.write(b'payload')
    f.flush()
    assert os.sendfile(slave, f.fileno(), 0, 7) == 7
    receive(b'payload')
print('sendfile', flush=True)
r, w = os.pipe()
assert os.write(w, b'pipe') == 4
os.close(w)
assert os.splice(r, slave, 4) == 4
os.close(r)
receive(b'pipe')
print('splice', flush=True)
r, w = os.pipe()
assert os.write(master, b'other-way') == 9
assert os.splice(slave, w, 9) == 9
os.close(w)
assert os.read(r, 10) == b'other-way'
os.close(r)
print('reverse splice', flush=True)
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        output.stdout,
        b"writev\nreadv\nsendfile\nsplice\nreverse splice\n"
    );
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn pty_flow_control_preserves_input_and_wakes_the_writer() -> anyhow::Result<()> {
    let script = r#"
import errno, os, select, termios as t
m, s = os.openpty()
os.set_blocking(s, False)
a = t.tcgetattr(s)
a[0] = (a[0] | t.IXON) & ~t.IXANY
a[3] |= t.ECHO | t.ICANON
a[6][t.VSTOP], a[6][t.VSTART] = b'\x13', b'\x11'
t.tcsetattr(s, t.TCSANOW, a)
def writable():
    return bool(select.select([], [s], [], 0)[1])
with select.epoll() as ep:
    ep.register(s, select.EPOLLOUT | select.EPOLLET)
    assert ep.poll(1) == [(s, select.EPOLLOUT)]
    os.write(s, b'before')
    os.write(m, b'\x13line\n')
    assert select.select([s], [], [], 1)[0] == [s]
    assert os.read(s, 64) == b'line\n'
    assert not writable()
    try:
        os.write(s, b'blocked')
    except BlockingIOError as exc:
        assert exc.errno == errno.EAGAIN
    else:
        raise AssertionError('write while stopped')
    assert os.read(m, 64) == b'before'
    assert not select.select([m], [], [], 0)[0]
    os.write(m, b'\x11')
    assert ep.poll(1) == [(s, select.EPOLLOUT)]
    assert os.read(m, 64) == b'line\r\n'

a[3] &= ~t.ECHO
a[0] |= t.IXANY
t.tcsetattr(s, t.TCSANOW, a)
os.write(m, b'\x13x\n')
assert select.select([s], [], [], 1)[0] and os.read(s, 64) == b'x\n'
assert writable()
t.tcflow(s, t.TCOOFF)
os.write(m, b'\x11y\n')
assert select.select([s], [], [], 1)[0] and os.read(s, 64) == b'y\n'
assert not writable()
t.tcflow(s, t.TCOON)
assert writable()
for op, char in [(t.TCIOFF, b'\x13'), (t.TCION, b'\x11')]:
    t.tcflow(s, op)
    assert os.read(m, 1) == char
a[0] &= ~t.IXANY
t.tcsetattr(s, t.TCSANOW, a)
os.write(m, b'\x13z\n')
assert select.select([s], [], [], 1)[0] and os.read(s, 64) == b'z\n'
assert not writable()
a[0] &= ~t.IXON
t.tcsetattr(s, t.TCSANOW, a)
assert writable()
os.write(m, b'\x13\x11\n')
assert select.select([s], [], [], 1)[0] and os.read(s, 64) == b'\x13\x11\n'
os.close(s)
os.close(m)
print('flow-ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"flow-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn pty_canonical_editing_respects_utf8_and_extended_controls() -> anyhow::Result<()> {
    let script = r#"
import os, termios as t
m, s = os.openpty()
a = t.tcgetattr(s)
a[0] |= 0x4000  # IUTF8
a[1] = t.OPOST | t.OCRNL | t.ONLCR
a[3] = (a[3] | t.ICANON | t.IEXTEN) & ~t.ECHO
a[6][t.VERASE], a[6][t.VWERASE] = b'\x7f', b'\x17'
t.tcsetattr(s, t.TCSANOW, a)
os.write(m, 'aé\x7f\nabc x_1  \x17\n'.encode())
assert os.read(s, 64) == b'a\n'
assert os.read(s, 64) == b'abc \n'
os.write(s, b'\r\n')
assert os.read(m, 64) == b'\n\r\n'
a[0] &= ~0x4000
a[3] &= ~t.IEXTEN
t.tcsetattr(s, t.TCSANOW, a)
os.write(m, 'aé\x7f\x17\n'.encode())
assert os.read(s, 64) == b'a\xc3\x17\n'
os.close(s)
os.close(m)
print('editing-ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"editing-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn pty_job_control_preserves_transfers_and_detaches_only_the_caller() -> anyhow::Result<()> {
    let script = r#"
import errno, fcntl, os, select, signal, termios as t

def rejected(code, fn, *args):
    try:
        fn(*args)
    except OSError as e:
        assert e.errno == code, (e, code)
    else:
        raise AssertionError(fn)

leader = os.fork()
if not leader:
    os.setsid()
    m, s = os.openpty()
    fcntl.ioctl(s, t.TIOCSCTTY, 0)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    a = t.tcgetattr(s)
    a[3] = (a[3] | t.TOSTOP) & ~t.ECHO
    t.tcsetattr(s, t.TCSANOW, a)
    assert os.tcgetpgrp(s) == os.getpgrp()
    os.write(m, b'one\ntwo\n')
    for number in (signal.SIGTTIN, signal.SIGTTOU):
        pid = os.fork()
        if not pid:
            signal.signal(number, signal.SIG_DFL)
            os.setpgid(0, 0)
            if number == signal.SIGTTIN:
                assert os.read(s, 32) == b'one\n'
            else:
                assert os.write(s, b'resumed') == 7
            os._exit(0)
        child, status = os.waitpid(pid, os.WUNTRACED)
        assert child == pid and os.WIFSTOPPED(status) and os.WSTOPSIG(status) == number, status
        os.tcsetpgrp(s, pid)
        os.kill(pid, signal.SIGCONT)
        assert os.waitpid(pid, 0) == (pid, 0)
        os.tcsetpgrp(s, os.getpgrp())
    assert os.read(m, 64) == b'resumed'

    pid = os.fork()
    if not pid:
        os.setpgid(0, 0)
        signal.signal(signal.SIGTTIN, signal.SIG_IGN)
        rejected(errno.EIO, os.read, s, 1)
        assert os.writev(s, [b'a', b'b']) == 2
        signal.signal(signal.SIGTTIN, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTTIN})
        rejected(errno.EIO, os.readv, s, [bytearray(1)])
        fcntl.ioctl(s, t.TIOCNOTTY, 0)
        rejected(errno.ENXIO, os.open, '/dev/tty', os.O_RDONLY | os.O_NONBLOCK)
        rejected(errno.ENOTTY, os.tcgetpgrp, s)
        rejected(errno.ENOTTY, fcntl.ioctl, s, t.TIOCNOTTY, 0)
        grandchild = os.fork()
        if not grandchild:
            rejected(errno.ENXIO, os.open, '/dev/tty', os.O_RDONLY | os.O_NONBLOCK)
            assert os.read(s, 32) == b'two\n'
            os._exit(0)
        assert os.waitpid(grandchild, 0) == (grandchild, 0)
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert os.tcgetpgrp(s) == os.getpgrp()
    assert os.read(m, 64) == b'ab'
    assert not select.select([m], [], [], 0)[0]
    os.close(os.open('/dev/tty', os.O_RDWR))
    os.close(s)
    os.close(m)
    os._exit(0)
assert os.waitpid(leader, 0) == (leader, 0)
print('jobs-ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"jobs-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}
