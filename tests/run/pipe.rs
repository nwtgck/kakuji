use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn redirected_write_only_input_grants_neither_read_nor_write_access() -> anyhow::Result<()> {
    use std::io::{Seek as _, SeekFrom, Write as _};

    let mut source = tempfile::NamedTempFile::new()?;
    source.write_all(b"original")?;
    let mut input = std::fs::File::options().write(true).open(source.path())?;
    input.seek(SeekFrom::Start(1))?;
    let script = r#"
import errno, fcntl, os, stat
assert stat.S_ISREG(os.fstat(0).st_mode)
assert fcntl.fcntl(0, fcntl.F_GETFL) & os.O_ACCMODE == os.O_WRONLY
def expect(code, fn, *args):
    try:
        fn(*args)
    except OSError as e:
        assert e.errno == code, (fn, e)
    else:
        raise AssertionError(fn)
out = os.open('/tmp/out', os.O_CREAT | os.O_RDWR, 0o600)
r, w = os.pipe()
expect(errno.EBADF, os.read, 0, 1)
expect(errno.EBADF, os.pread, 0, 1, 0)
expect(errno.EBADF, os.sendfile, out, 0, 0, 1)
expect(errno.EBADF, os.splice, 0, w, 1)
expect(errno.EBADF, os.copy_file_range, 0, out, 1)
expect(errno.EBADF, os.write, 0, b'x')
expect(errno.EACCES, os.open, '/proc/self/fd/0', os.O_RDONLY)
expect(errno.EROFS, os.open, '/dev/stdin', os.O_WRONLY)
assert os.lseek(0, 0, os.SEEK_CUR) == 1
assert os.fstat(out).st_size == 0
os.close(w)
assert os.read(r, 1) == b''
"#;
    let result = super::runner()
        .arg("--no-tty")
        .arg(image()?)
        .args(["--", "python3", "-S", "-c", script])
        .stdin(input.try_clone()?)
        .output()?;
    assert!(result.status.success(), "{result:?}");
    assert_eq!(input.stream_position()?, 1);
    assert_eq!(std::fs::read(source.path())?, b"original");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn redirected_stream_errors_reach_the_calling_guest() -> anyhow::Result<()> {
    use std::fs::File;

    let image = image()?;
    let script = r#"
import errno, os, sys

def expect(code, fn, *args):
    try:
        fn(*args)
    except OSError as error:
        assert error.errno == code, (fn, error)
    else:
        raise AssertionError(fn)

expect(errno.EBADF, os.read, 0, 1)
expect(errno.EBADF, os.readv, 0, [bytearray(1)])
if sys.argv[2] == 'regular':
    import fcntl
    assert fcntl.fcntl(0, fcntl.F_GETFL) & os.O_ACCMODE == os.O_WRONLY
    expect(errno.EBADF, os.pread, 0, 1, 0)
    expect(errno.EBADF, os.write, 0, b'x')
    expect(errno.EACCES, os.open, '/proc/self/fd/0', os.O_RDONLY)
    expect(errno.EROFS, os.open, '/dev/stdin', os.O_WRONLY)
    assert os.lseek(0, 0, os.SEEK_CUR) == 0
code = getattr(errno, sys.argv[1])
expect(code, os.write, 1, b'x')
expect(code, os.writev, 1, [b'x', b'y'])
if code == errno.EBADF:
    src = os.open('/tmp/source', os.O_CREAT | os.O_RDWR, 0o600)
    assert os.write(src, b'z') == 1
    expect(code, os.sendfile, 1, src, 0, 1)
    r, w = os.pipe()
    if sys.argv[2] == 'regular':
        expect(code, os.sendfile, src, 0, 0, 1)
        expect(code, os.splice, 0, w, 1)
        expect(code, os.copy_file_range, 0, src, 1)
        assert os.lseek(0, 0, os.SEEK_CUR) == 0
        assert os.fstat(src).st_size == 1
    assert os.write(w, b'x') == 1
    os.close(w)
    expect(code, os.splice, r, 1, 1)
    assert os.read(r, 1) == b'x'
os.write(2, b'continued\n')
"#;
    let check = |input: File, output: File, errno: &str, kind: &str| -> anyhow::Result<()> {
        let result = super::runner()
            .arg("--no-tty")
            .arg(&image)
            .args(["--", "python3", "-S", "-c", script, errno, kind])
            .stdin(input)
            .stdout(output)
            .output()?;
        assert!(result.status.success(), "{kind} {errno}: {result:?}");
        assert_eq!(result.stderr, b"continued\n");
        Ok(())
    };
    let write_only = |path: &Path| File::options().write(true).open(path);
    check(
        write_only(Path::new("/dev/null"))?,
        File::open("/dev/null")?,
        "EBADF",
        "stream",
    )?;
    let input = tempfile::NamedTempFile::new()?;
    input.as_file().set_len(1)?;
    check(
        write_only(input.path())?,
        File::open("/dev/null")?,
        "EBADF",
        "regular",
    )?;
    #[cfg(target_os = "linux")]
    check(
        write_only(Path::new("/dev/null"))?,
        write_only(Path::new("/dev/full"))?,
        "ENOSPC",
        "stream",
    )?;
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn closed_host_pipes_signal_only_the_guest_writer() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import os, signal, sys

fd = int(sys.argv[1])
sig = signal.SIGPIPE
signal.pthread_sigmask(signal.SIG_BLOCK, {sig})
signal.signal(sig, signal.SIG_DFL)
src = os.open('/tmp/source', os.O_CREAT | os.O_RDWR, 0o600)
assert os.write(src, b'x') == 1
r, w = os.pipe()
assert os.write(w, b'x') == 1
os.close(w)
for call, args in [
    (os.write, (fd, b'x')),
    (os.writev, (fd, [b'x', b'y'])),
    (os.sendfile, (fd, src, 0, 1)),
    (os.splice, (r, fd, 1)),
]:
    try:
        call(*args)
    except BrokenPipeError:
        info = signal.sigtimedwait({sig}, 0)
        assert info and info.si_signo == sig, (call, info)
    else:
        raise AssertionError(call)
assert os.read(r, 1) == b'x'

child = os.fork()
if child == 0:
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {sig})
    os.write(fd, b'x')
    os._exit(99)
status = os.waitpid(child, 0)[1]
assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGPIPE, status
os.write(3 - fd, b'continued\n')
"#;
    for fd in ["1", "2"] {
        let mut command = super::runner();
        command
            .arg(&image)
            .args(["--", "python3", "-S", "-c", script, fd]);
        let (reader, writer) = std::io::pipe()?;
        drop(reader);
        if fd == "1" {
            command.stdout(writer);
        } else {
            command.stderr(writer);
        }
        let output = command.output()?;
        assert!(output.status.success(), "fd {fd}: {output:?}");
        let marker = if fd == "1" {
            output.stderr
        } else {
            output.stdout
        };
        assert_eq!(marker, b"continued\n");
    }
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn read_only_host_outputs_do_not_expose_their_contents() -> anyhow::Result<()> {
    use std::io::Write as _;
    let mut source = tempfile::NamedTempFile::new()?;
    source.write_all(b"private")?;
    let script = r#"
import errno, os, sys
fd = int(sys.argv[1])
assert os.read(fd, 100) == b''
try:
    os.write(fd, b'x')
except OSError as e:
    assert e.errno == errno.EBADF, e
else:
    raise AssertionError('unexpected write access')
os.write(3 - fd, b'continued\n')
"#;
    let image = image()?;
    for fd in ["1", "2"] {
        let mut command = super::runner();
        command
            .arg(&image)
            .args(["--", "python3", "-S", "-c", script, fd]);
        let file = std::fs::File::open(source.path())?;
        if fd == "1" {
            command.stdout(file);
        } else {
            command.stderr(file);
        }
        let result = command.output()?;
        assert!(result.status.success(), "{fd}: {result:?}");
        assert_eq!(
            if fd == "1" {
                result.stderr
            } else {
                result.stdout
            },
            b"continued\n"
        );
    }
    assert_eq!(std::fs::read(source.path())?, b"private");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn a_departing_pipe_reader_disconnects_only_its_guest_stream() -> anyhow::Result<()> {
    use std::io::{Read as _, Write as _};
    use std::process::Stdio;

    let image = image()?;
    let script = r#"
import os, select, signal, sys
fd = int(sys.argv[1])
signal.alarm(15)
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGPIPE})
signal.signal(signal.SIGPIPE, signal.SIG_DFL)
os.write(fd, b'ready')
assert os.read(0, 1) == b'x'
p = select.poll()
p.register(fd, 0)
assert p.poll(10000) == [(fd, select.POLLERR)]
try:
    os.write(fd, b'y')
except BrokenPipeError:
    info = signal.sigtimedwait({signal.SIGPIPE}, 0)
    assert info and info.si_signo == signal.SIGPIPE
else:
    raise AssertionError('write to disconnected pipe succeeded')
os.write(3 - fd, b'continued\n')
"#;
    for fd in ["1", "2"] {
        let mut child = super::runner()
            .arg(&image)
            .args(["--", "python3", "-S", "-c", script, fd])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut marker = [0; 5];
        if fd == "1" {
            child.stdout.take().unwrap().read_exact(&mut marker)?;
        } else {
            child.stderr.take().unwrap().read_exact(&mut marker)?;
        }
        assert_eq!(&marker, b"ready");
        child.stdin.take().unwrap().write_all(b"x")?;
        let result = child.wait_with_output()?;
        assert!(result.status.success(), "{fd}: {result:?}");
        assert_eq!(
            if fd == "1" {
                result.stderr
            } else {
                result.stdout
            },
            b"continued\n"
        );
    }
    Ok(())
}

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

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn sleeping_io_survives_reuse_of_its_last_descriptor() -> anyhow::Result<()> {
    let script = r#"
import os, fcntl, select, threading, time

def sleeper(operation):
    entered = threading.Event()
    result = []
    def call():
        entered.set()
        result.append(operation())
    thread = threading.Thread(target=call, daemon=True)
    thread.start()
    assert entered.wait(2)
    # Wait until the reader/writer is asleep before replacing its descriptor.
    for _ in range(100):
        time.sleep(.005)
        with open(f'/proc/self/task/{thread.native_id}/stat') as status:
            if status.read().rsplit(')', 1)[1].split()[0] == 'S':
                break
    else:
        raise AssertionError('I/O did not block')
    def finish(expected):
        thread.join(2)
        assert result == [expected], result
    return finish

def closed_reader(w):
    try:
        os.write(w, b'x')
    except BrokenPipeError:
        return
    raise AssertionError('blocked call leaked a reader')

for vector in (False, True):
    r, w = os.pipe()
    new, source = os.pipe()
    buf = bytearray(1)
    def read():
        if vector:
            assert os.readv(r, [buf]) == 1
            return bytes(buf)
        return os.read(r, 1)
    finish = sleeper(read)
    os.dup2(new, r)
    os.write(source, b'B')
    os.write(w, b'A')
    finish(b'A')
    assert os.read(r, 1) == b'B'
    closed_reader(w)
    for fd in r, w, new, source:
        os.close(fd)

    r, w = os.pipe()
    target, new = os.pipe()
    size = fcntl.fcntl(w, fcntl.F_SETPIPE_SZ, 4096)
    assert os.write(w, b'x' * size) == size
    finish = sleeper(lambda: os.writev(w, [b'A']) if vector else os.write(w, b'A'))
    os.dup2(new, w)
    assert os.read(r, size) == b'x' * size
    finish(1)
    os.set_blocking(r, False)
    assert os.read(r, 2) == b'A' and os.read(r, 1) == b''
    assert not select.select([target], [], [], 0)[0]
    for fd in r, w, new, target:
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
fn blocking_pipe_writes_resume_after_each_drain_and_report_interruptions() -> anyhow::Result<()> {
    let script = r#"
import fcntl, os, signal, threading

payload = bytes(range(251)) * 450
signal.alarm(15)
for vector in (False, True):
    def send():
        if vector:
            return os.writev(w, [payload[:7], b'', payload[7:39597], payload[39597:]])
        return os.write(w, payload)

    r, w = os.pipe()
    size = fcntl.fcntl(w, fcntl.F_SETPIPE_SZ, 4096)
    result = []
    def writer():
        try:
            result.append(send())
        finally:
            os.close(w)
    t = threading.Thread(target=writer)
    t.start()
    data = bytearray()
    while part := os.read(r, 1379):
        data.extend(part)
    t.join()
    assert result == [len(payload)] and data == payload, (result, len(data))
    os.close(r)

    r, w = os.pipe2(os.O_NONBLOCK)
    size = fcntl.fcntl(w, fcntl.F_SETPIPE_SZ, 4096)
    assert send() == size
    try:
        send()
    except BlockingIOError:
        pass
    else:
        raise AssertionError("full nonblocking pipe")
    assert os.read(r, size) == payload[:size]
    os.close(r)
    os.close(w)

    # Interrupt after the first page. SA_RESTART only applies before any
    # progress. The following write must start with a fresh cursor.
    r, w = os.pipe()
    size = fcntl.fcntl(w, fcntl.F_SETPIPE_SZ, 4096)
    received = []
    signal.signal(signal.SIGALRM, lambda *args: received.append(True))
    signal.siginterrupt(signal.SIGALRM, False)
    signal.setitimer(signal.ITIMER_REAL, .1)
    assert send() == size and received == [True]
    assert os.read(r, size) == payload[:size]
    assert os.write(w, b'done') == 4
    assert os.read(r, size) == b'done'
    os.close(r)
    os.close(w)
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
fn fifo_poll_waits_for_the_first_writer_per_open_file_description() -> anyhow::Result<()> {
    let script = r#"
import os, select, tempfile
with tempfile.TemporaryDirectory() as root:
    name = root + '/fifo'
    os.mkfifo(name)
    def reader(path=name):
        return os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    def check(fd, expected):
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        with select.epoll() as ep:
            ep.register(fd, select.EPOLLIN)
            events = [(fd, expected)] if expected else []
            assert poll.poll(0) == events, (fd, expected, poll.poll(0))
            assert ep.poll(0) == events, (fd, expected, ep.poll(0))
    first = reader()
    check(first, 0)
    assert os.read(first, 1) == b''
    check(first, 0)
    duplicate = os.dup(first)
    writer = os.open(name, os.O_WRONLY | os.O_NONBLOCK)
    connected = reader()
    check(first, 0)
    os.write(writer, b'x')
    os.close(writer)
    check(first, select.POLLHUP | select.POLLIN)
    assert os.read(duplicate, 1) == b'x'
    for fd in (first, duplicate, connected):
        check(fd, select.POLLHUP)
    fresh = reader()
    reopened = reader('/proc/self/fd/%d' % first)
    for fd in (fresh, reopened):
        check(fd, 0)
    os.close(os.open(name, os.O_WRONLY | os.O_NONBLOCK))
    for fd in (first, duplicate, connected, fresh, reopened):
        check(fd, select.POLLHUP)
        os.close(fd)
    read, write = os.pipe2(os.O_NONBLOCK)
    os.close(write)
    anonymous = reader('/proc/self/fd/%d' % read)
    check(anonymous, select.POLLHUP)
    os.close(anonymous)
    os.close(read)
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
