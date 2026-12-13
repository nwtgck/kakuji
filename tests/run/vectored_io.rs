use super::{Path, image, run};

fn check(script: &str) -> anyhow::Result<()> {
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn vectored_io_preserves_packet_boundaries() -> anyhow::Result<()> {
    check(
        r#"
import os, socket

def udp():
    a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    b.bind(('127.0.0.1', 0))
    a.connect(b.getsockname())
    return a, b

for a, b in [udp(), socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM),
             socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)]:
    with a, b:
        b.setblocking(False)
        assert os.writev(a.fileno(), [b'ab', b'', b'cdef']) == 6
        assert b.recv(20) == b'abcdef'
        a.send(b'1234567')
        a.send(b'next')
        # Truncate the last byte of only the first packet.
        parts = [bytearray(2), bytearray(), bytearray(4)]
        assert os.readv(b.fileno(), parts) == 6
        assert b''.join(parts) == b'123456'
        assert b.recv(20) == b'next'
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn readv_splits_a_single_event_or_terminal_line() -> anyhow::Result<()> {
    check(
        r#"
import ctypes as c, os, signal, time
libc = c.CDLL(None, use_errno=True)

def read_record(fd, size):
    parts = [bytearray(3), bytearray(size - 3)]
    assert os.readv(fd, parts) == size
    os.close(fd)
    return b''.join(parts)

fd = os.eventfd(11, os.EFD_NONBLOCK)
assert read_record(fd, 8) == (11).to_bytes(8, 'little')
fd = libc.timerfd_create(1, os.O_NONBLOCK)
timer = (c.c_long * 4)(0, 0, 0, 1000000)
assert libc.timerfd_settime(fd, 0, timer, None) == 0
time.sleep(.02)
assert read_record(fd, 8) == (1).to_bytes(8, 'little')

mask = (c.c_ulong * 16)()
sig = signal.SIGUSR1
libc.sigemptyset(mask)
libc.sigaddset(mask, sig)
signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
fd = libc.signalfd(-1, mask, os.O_NONBLOCK)
assert fd >= 0
os.kill(os.getpid(), sig)
assert read_record(fd, 128)[:4] == sig.to_bytes(4, 'little')

master, slave = os.openpty()
os.set_blocking(slave, False)
os.write(master, b'hi\nnext\n')
first, second = bytearray(3), bytearray(10)
assert os.readv(slave, [first, second]) == 3
assert first == b'hi\n' and not any(second)
assert os.read(slave, 10) == b'next\n'
os.close(slave)
os.close(master)
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn socket_copy_faults_preserve_streams_and_discard_unpeeked_packets() -> anyhow::Result<()> {
    check(
        r#"
import ctypes as c, errno, os, socket, struct
libc = c.CDLL(None, use_errno=True)

def pair(kind):
    if kind == 'tcp':
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            tx = socket.socket()
            tx.connect(listener.getsockname())
            return tx, listener.accept()[0]
    if kind == 'udp':
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.bind(('127.0.0.1', 0))
        tx.connect(rx.getsockname())
        return tx, rx
    return socket.socketpair(socket.AF_UNIX, kind)

def writer_held(fd):
    try:
        assert os.read(fd, 1) == b''
        return False
    except BlockingIOError:
        return True

for kind in ['tcp', 'udp', socket.SOCK_STREAM, socket.SOCK_SEQPACKET, socket.SOCK_DGRAM]:
    for flags in [None, 0, socket.MSG_PEEK]:
        for prefix in [0, 2]:
            tx, rx = pair(kind)
            with tx, rx:
                rx.setblocking(False)
                if tx.family == socket.AF_UNIX:
                    read, write = os.pipe()
                    os.set_blocking(read, False)
                    rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack('i', write))]
                    assert tx.sendmsg([b'hello'], rights) == 5
                    os.close(write)
                    assert writer_held(read)
                else:
                    assert tx.send(b'hello') == 5
                assert tx.send(b'world') == 5
                head = c.create_string_buffer(prefix)
                # The header is valid. The second payload vector faults during the copy.
                vectors = (c.c_ulong * 4)(c.addressof(head), prefix, 0, 5 - prefix)
                if flags is None:
                    result = libc.readv(rx.fileno(), vectors, 2)
                else:
                    header = (c.c_ulong * 7)(0, 0, c.addressof(vectors), 2, 0, 0, 0)
                    result = libc.recvmsg(rx.fileno(), header, flags)
                assert result == -1 and c.get_errno() == errno.EFAULT, (kind, flags, prefix, result)
                assert head.raw == b'hello'[:prefix]
                retained = flags == socket.MSG_PEEK or kind in ['tcp', socket.SOCK_STREAM]
                if tx.family == socket.AF_UNIX:
                    assert writer_held(read) == retained, (kind, flags, prefix)
                assert rx.recv(5) == (b'hello' if retained else b'world'), (kind, flags, prefix)
                if tx.family == socket.AF_UNIX:
                    assert not writer_held(read)
                    os.close(read)
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn unix_control_messages_fail_in_order_without_transferring_files() -> anyhow::Result<()> {
    check(
        r#"
import errno, os, socket, struct

def rights(*fds):
    return (socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack('%di' % len(fds), *fds))

unknown = socket.SOL_SOCKET, 0x1234, b''
bad_cred = socket.SOL_SOCKET, socket.SCM_CREDENTIALS, b''
sender, receiver = socket.socketpair()
receiver.setblocking(False)
reader, writer = os.pipe()
for control, expected in [
    ([unknown], errno.EINVAL),
    ([rights(-1), unknown], errno.EBADF),
    ([bad_cred, rights(-1)], errno.EINVAL),
    ([rights(writer), rights(-1), bad_cred], errno.EBADF),
    ([rights(writer), rights(*([reader] * 253))], errno.EINVAL),
]:
    try:
        sender.sendmsg([b'x'], control)
    except OSError as exc:
        assert exc.errno == expected, (exc, expected)
    else:
        raise AssertionError('invalid message accepted')
    try:
        receiver.recv(1)
    except BlockingIOError:
        pass
    else:
        raise AssertionError('rejected message was delivered')

assert sender.sendmsg([b'y'], [rights(writer)]) == 1
data, control, flags, _ = receiver.recvmsg(1, socket.CMSG_SPACE(4))
assert data == b'y' and len(control) == 1 and not flags & socket.MSG_CTRUNC
fd, = struct.unpack('i', control[0][2])
os.write(fd, b'a')
os.write(writer, b'b')
os.close(fd)
os.close(writer)
os.set_blocking(reader, False)
assert os.read(reader, 2) == b'ab'
assert os.read(reader, 1) == b''
os.close(reader)
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn pwritev2_append_and_sync_apply_to_one_operation() -> anyhow::Result<()> {
    check(
        r#"
import errno, fcntl, os

NOAPPEND = 0x20
for append in (False, True):
    fd = os.open('/tmp/vectors', os.O_CREAT | os.O_RDWR | (os.O_APPEND if append else 0), 0o600)
    os.unlink('/tmp/vectors')
    alias = os.dup(fd)
    original = fcntl.fcntl(fd, fcntl.F_GETFL)
    for flags in (0, os.RWF_DSYNC, os.RWF_SYNC, os.RWF_APPEND,
                  os.RWF_APPEND | os.RWF_DSYNC, NOAPPEND, NOAPPEND | os.RWF_SYNC):
        for offset in (1, -1):
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            assert os.write(fd, b'abc') == 3
            os.lseek(fd, 2, os.SEEK_SET)
            assert os.pwritev(fd, [b'x', b'', b'y'], offset, flags) == 2
            at_end = flags & os.RWF_APPEND or (append and not flags & NOAPPEND)
            start = 3 if at_end else 2 if offset == -1 else 1
            assert os.lseek(alias, 0, os.SEEK_CUR) == (start + 2 if offset == -1 else 2)
            assert fcntl.fcntl(alias, fcntl.F_GETFL) == original
            content = bytearray(8)
            n = os.preadv(fd, [content], 0, flags)
            assert content[:n] == b'abc'[:start] + b'xy', (flags, content, start)
    before = os.pread(fd, 8, 0)
    pos = os.lseek(fd, 0, os.SEEK_CUR)
    data = bytearray(8)
    # The guest's tmpfs-backed regular files lack FMODE_NOWAIT. A rejected
    # read must leave the destination and the shared file position intact.
    try:
        os.preadv(fd, [data], 0, os.RWF_NOWAIT)
    except OSError as error:
        assert error.errno == errno.EOPNOTSUPP, error
    else:
        raise AssertionError('unexpected RWF_NOWAIT support on the root mount')
    assert not any(data) and os.lseek(alias, 0, os.SEEK_CUR) == pos
    assert os.preadv(fd, [data], 0) == len(before)
    assert data[:len(before)] == before and os.lseek(alias, 0, os.SEEK_CUR) == pos
    for flags, code in ((os.RWF_APPEND | NOAPPEND, errno.EINVAL), (0x10000, errno.EOPNOTSUPP)):
        assert os.pwritev(fd, [b''], -1, flags) == 0
        try:
            os.pwritev(fd, [b'no'], -1, flags)
        except OSError as error:
            assert error.errno == code, error
        else:
            raise AssertionError(flags)
        assert os.pread(fd, 8, 0) == before and os.lseek(fd, 0, os.SEEK_CUR) == pos
    os.close(alias)
    os.close(fd)
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn pipe_vector_flags_are_per_call_and_survive_a_blocked_write() -> anyhow::Result<()> {
    check(
        r#"
import errno, fcntl, os, signal, threading, time

signal.alarm(12)
signal.signal(signal.SIGPIPE, signal.SIG_DFL)
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGPIPE})
NOSIGNAL = 0x100

def fails(code, operation, *args):
    try:
        operation(*args)
    except OSError as error:
        assert error.errno == code, (error, code)
    else:
        raise AssertionError(operation)

r, w = os.pipe()
fails(errno.EAGAIN, os.preadv, r, [bytearray(1)], -1, os.RWF_NOWAIT)
assert os.write(w, b'abc') == 3
data = [bytearray(1), bytearray(2)]
assert os.preadv(r, data, -1, os.RWF_NOWAIT) == 3
assert b''.join(data) == b'abc'
assert os.get_blocking(r)
capacity = fcntl.fcntl(w, fcntl.F_GETPIPE_SZ)
assert os.pwritev(w, [b'x' * capacity], -1, os.RWF_NOWAIT) == capacity
fails(errno.EAGAIN, os.pwritev, w, [b'y'], -1, os.RWF_NOWAIT)
assert os.get_blocking(w)

def close_later():
    time.sleep(.1)
    os.close(r)

t = threading.Thread(target=close_later)
t.start()
fails(errno.EPIPE, os.pwritev, w, [b'y'], -1, NOSIGNAL)
t.join()
assert signal.SIGPIPE not in signal.sigpending()
fails(errno.EPIPE, os.pwritev, w, [b'z'], -1, NOSIGNAL)
assert signal.SIGPIPE not in signal.sigpending()
fails(errno.EPIPE, os.write, w, b'z')
assert signal.SIGPIPE in signal.sigpending()
os.close(w)
"#,
    )
}
