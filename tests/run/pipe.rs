use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn packet_reads_and_poll_follow_pipe_slots() -> anyhow::Result<()> {
    let script = r#"
import errno, fcntl, os, select, struct, termios

def available(fd):
    return struct.unpack('i', fcntl.ioctl(fd, termios.FIONREAD, bytes(4)))[0]

def expect(code, fn, *args):
    try:
        fn(*args)
    except OSError as exc:
        assert exc.errno == code, (exc, code)
    else:
        raise AssertionError(fn)

direct = os.O_DIRECT
nb = os.O_NONBLOCK
r, w = os.pipe2(direct | nb | os.O_CLOEXEC)
get = fcntl.F_GETFL
setsize = fcntl.F_SETPIPE_SZ
assert not fcntl.fcntl(r, get) & direct
assert fcntl.fcntl(w, get) & direct
assert not os.get_inheritable(w) and not os.get_inheritable(r)
assert fcntl.fcntl(w, setsize, 8192) == 8192
assert os.write(w, b'') == 0 and available(r) == 0
assert os.writev(w, [b'ab', b'cde']) == 5
assert os.write(w, b'fgh') == 3 and available(r) == 8
assert os.read(r, 0) == b'' and available(r) == 8
expect(errno.EAGAIN, os.write, w, b'i')
expect(errno.EBUSY, fcntl.fcntl, r, setsize, 4096)
a, b = bytearray(1), bytearray(2)
assert os.readv(r, [a, bytearray(0), b]) == 3
assert a + b == b'abc' and available(w) == 3
assert os.read(r, 8) == b'fgh'
expect(errno.EAGAIN, os.read, r, 1)
assert os.write(w, b'a' * 4096 + b'end') == 4099
assert os.read(r, 9000) == b'a' * 4096
assert os.read(r, 1) == b'e' and not available(r)
alias = os.dup(w)
fcntl.fcntl(alias, fcntl.F_SETFL, nb)
assert not fcntl.fcntl(w, get) & direct
os.write(w, b'a')
os.write(alias, b'b')
assert os.read(r, 4) == b'ab'
fcntl.fcntl(w, fcntl.F_SETFL, direct | nb)
os.write(alias, b'abc')
os.write(w, b'def')
assert os.read(r, 1) == b'a'
assert os.read(r, 8) == b'def'
for fd in (r, w, alias):
    os.close(fd)

r, w = os.pipe2(nb)
assert fcntl.fcntl(w, setsize, 4096) == 4096
with select.epoll() as epoll:
    epoll.register(w, select.EPOLLOUT | select.EPOLLET)
    assert epoll.poll(0) == [(w, select.EPOLLOUT)]
    assert os.write(w, b'a' * 4096) == 4096
    assert os.read(r, 2048) == b'a' * 2048
    assert not select.select([], [w], [], 0)[1]
    assert not epoll.poll(0)
    expect(errno.EAGAIN, os.write, w, b'x')
    assert os.read(r, 2048) == b'a' * 2048
    assert epoll.poll(0) == [(w, select.EPOLLOUT)]
    assert not epoll.poll(0)
    assert os.write(w, b'a') == 1
    assert not select.select([], [w], [], 0)[1]
    assert os.write(w, b'b') == 1
    assert os.read(r, 8) == b'ab'
os.close(w)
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
fn tee_preserves_the_source_and_packet_boundaries() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, fcntl, os, select, signal

tee = ctypes.CDLL(None, use_errno=True).tee
tee.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_size_t, ctypes.c_uint)
tee.restype = ctypes.c_ssize_t
def fails(code, *args):
    assert tee(*args) == -1 and ctypes.get_errno() == code, (args, ctypes.get_errno())

assert tee(-1, -1, 0, 0) == 0
fails(errno.EINVAL, -1, -1, 0, 16)
fails(errno.EBADF, -1, -1, 1, 15)
r, w = os.pipe2(os.O_DIRECT | os.O_NONBLOCK)
s, t = os.pipe2(os.O_NONBLOCK)
fails(errno.EINVAL, r, w, 4, 0)
fails(errno.EBADF, w, t, 4, 0)
fails(errno.EBADF, r, s, 4, 0)
with open('/dev/null', 'rb') as null:
    fails(errno.EINVAL, null.fileno(), t, 4, 0)
fails(errno.EAGAIN, r, t, 1, 0)
fcntl.fcntl(s, fcntl.F_SETPIPE_SZ, 4096)
os.write(w, b'abc')
os.write(w, b'de')
with select.epoll() as epoll:
    epoll.register(s, select.EPOLLIN | select.EPOLLET)
    assert not epoll.poll(0)
    assert tee(r, t, 5, 2) == 3
    assert epoll.poll(0) == [(s, select.EPOLLIN)]
    fails(errno.EAGAIN, r, t, 3, 0)
    assert os.read(s, 1) == b'a'
    assert not epoll.poll(0)
assert tee(r, t, 2, 0) == 2
assert os.read(s, 9) == b'ab'
assert os.read(r, 9) == b'abc'
assert os.splice(r, t, 1) == 1
assert os.read(r, 8) == b'e'
assert os.read(s, 8) == b'd'
fcntl.fcntl(w, fcntl.F_SETFL, os.O_NONBLOCK)
os.write(w, b'abc')
assert tee(r, t, 3, 0) == 3
os.write(w, b'd')
assert os.read(r, 8) == b'abcd'
assert os.read(s, 1) == b'a'
assert os.read(s, 8) == b'bc'
os.close(s)
fails(errno.EAGAIN, r, t, 1, 2)
os.write(w, b'x')
received = []
signal.signal(signal.SIGPIPE, lambda signum, frame: received.append(signum))
fails(errno.EPIPE, r, t, 1, 0)
assert received == [signal.SIGPIPE]
assert os.read(r, 1) == b'x'
os.close(t)
os.close(w)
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
fn tee_waits_for_input_and_for_output_space() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, fcntl, os, time
tee = ctypes.CDLL(None, use_errno=True).tee
tee.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_size_t, ctypes.c_uint)
tee.restype = ctypes.c_ssize_t

r, w = os.pipe()
s, t = os.pipe()
assert tee(r, t, 4, 2) == -1 and ctypes.get_errno() == errno.EAGAIN
pid = os.fork()
if not pid:
    os.close(r)
    time.sleep(0.03)
    os.write(w, b'wait')
    os._exit(0)
os.close(w)
assert tee(r, t, 4, 0) == 4
assert os.waitpid(pid, 0) == (pid, 0)
assert os.read(s, 8) == b'wait'
assert fcntl.fcntl(t, fcntl.F_SETPIPE_SZ, 4096) == 4096
assert os.write(t, b'a' * 4096) == 4096
assert tee(r, t, 4, 2) == -1 and ctypes.get_errno() == errno.EAGAIN
pid = os.fork()
if not pid:
    time.sleep(0.03)
    os._exit(int(os.read(s, 4096) != b'a' * 4096))
assert tee(r, t, 4, 0) == 4
assert os.waitpid(pid, 0) == (pid, 0)
assert os.read(s, 4) == os.read(r, 4) == b'wait'
assert tee(r, t, 4, 0) == 0
for fd in (r, s, t):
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

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn splice_keeps_multi_page_datagrams_intact() -> anyhow::Result<()> {
    let script = r#"
import os, socket

for family in (socket.AF_UNIX, socket.AF_INET):
    if family == socket.AF_INET:
        receiver = socket.socket(family, socket.SOCK_DGRAM)
        receiver.bind(('127.0.0.1', 0))
        sender = socket.socket(family, socket.SOCK_DGRAM)
        sender.connect(receiver.getsockname())
    else:
        sender, receiver = socket.socketpair(family, socket.SOCK_DGRAM)
    with sender, receiver:
        r, w = os.pipe()
        try:
            payload = b'a' * 4096 + b'b' * 64
            assert os.write(w, payload) == len(payload)
            receiver.settimeout(1)
            assert os.splice(r, sender.fileno(), len(payload)) == len(payload)
            assert receiver.recv(8192) == payload
        finally:
            os.close(w)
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
