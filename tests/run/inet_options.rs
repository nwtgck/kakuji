use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn udp_options_control_the_guest_queue_and_received_ttl() -> anyhow::Result<()> {
    let script = r#"
import errno, select, socket, struct

def fails(code, operation, *args):
    try:
        operation(*args)
    except OSError as error:
        assert error.errno == code, (code, error)
    else:
        raise AssertionError((operation, args))

sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
receiver.bind(('0.0.0.0', 0))
port = receiver.getsockname()[1]
receiver.settimeout(2)
receiver.setsockopt(socket.IPPROTO_IP, 12, 1)  # IP_RECVTTL
unicast = ('127.0.0.1', port)
broadcast = ('127.255.255.255', port)
fails(errno.EACCES, sender.sendto, b'x', broadcast)
with sender.dup() as alias:
    alias.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    alias.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 42)
    alias.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
    for invalid in (0, 256, -2):
        fails(errno.EINVAL, alias.setsockopt, socket.IPPROTO_IP, socket.IP_TTL, invalid)
assert sender.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF) == 65536
assert sender.getsockopt(socket.IPPROTO_IP, socket.IP_TTL) == 42
assert sender.sendto(b'hello', broadcast) == 5
sender.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, -1)
assert sender.getsockopt(socket.IPPROTO_IP, socket.IP_TTL) == 64
data, control, _, _ = receiver.recvmsg(16, 24)
assert data == b'hello'
assert control == [(socket.IPPROTO_IP, socket.IP_TTL, struct.pack('i', 42))]
sender.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 0)
fails(errno.EACCES, sender.sendto, b'x', broadcast)
assert sender.sendto(b'part', socket.MSG_MORE, unicast) == 4
assert not select.select([receiver], [], [], 0)[0]
with sender.dup() as alias:
    assert alias.sendto(b'ial', unicast) == 3
data, control, flags, _ = receiver.recvmsg(16, 16)
assert data == b'partial' and flags & socket.MSG_CTRUNC

def burst(size):
    receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
    assert receiver.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) == 2 * size
    for i in range(20):
        assert sender.sendto(bytes([i]) * 1024, unicast) == 1024
    receiver.setblocking(False)
    count = 0
    while True:
        try:
            packet = receiver.recv(1024)
        except BlockingIOError:
            return count
        assert packet == bytes([count]) * 1024
        count += 1

assert 0 < burst(4096) < burst(32768) == 20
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
fn tcp_buffers_and_linger_affect_the_stream() -> anyhow::Result<()> {
    let script = r#"
import errno, socket, struct, time

def pair(size):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 30)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
        listener.listen()
        peer = socket.socket()
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, size)
        peer.connect(listener.getsockname())
        conn, _ = listener.accept()
        assert conn.getsockopt(socket.IPPROTO_IP, socket.IP_TTL) == 30
        assert conn.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) == size * 2
        return conn, peer

def burst(size):
    conn, peer = pair(size)
    with conn, peer:
        peer.setblocking(False)
        count = 0
        for _ in range(120):
            try:
                count += peer.send(b'x' * 9216)
            except BlockingIOError:
                return count
        raise AssertionError('the sender never filled its buffers')

assert 0 < burst(4096) < burst(32768)
for seconds in (0, 1):
    conn, peer = pair(8192)
    with conn, peer:
        peer.settimeout(2)
        value = struct.pack('ii', 1, seconds)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, value)
        with conn.dup() as alias:
            conn.close()
            assert alias.getsockopt(socket.SOL_SOCKET, socket.SO_LINGER, 8) == value
            assert alias.send(b'x') == 1
            assert peer.recv(1) == b'x'
        if not seconds:
            try:
                peer.recv(1)
            except ConnectionResetError as error:
                assert error.errno == errno.ECONNRESET
            else:
                raise AssertionError('abortive close did not reset the peer')
        else:
            time.sleep(1.1)
        assert peer.recv(1) == b''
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
fn tcp_reuseport_preserves_independent_listeners() -> anyhow::Result<()> {
    let script = r#"
import errno, select, socket
from socket import SOL_SOCKET, SO_REUSEPORT, IPPROTO_IP, IP_TTL

def member(address, ttl):
    server = socket.socket()
    assert server.getsockopt(SOL_SOCKET, SO_REUSEPORT) == 0
    with server.dup() as alias:
        alias.setsockopt(SOL_SOCKET, SO_REUSEPORT, 1)
    assert server.getsockopt(SOL_SOCKET, SO_REUSEPORT) == 1
    server.setsockopt(IPPROTO_IP, IP_TTL, ttl)
    server.bind(address)
    server.listen()
    server.settimeout(2)
    return server

def denied(address, reuse):
    with socket.socket() as other:
        other.setsockopt(SOL_SOCKET, SO_REUSEPORT, int(reuse))
        try:
            other.bind(address)
        except OSError as error:
            assert error.errno == errno.EADDRINUSE
        else:
            raise AssertionError('a socket without mutual opt-in shared the port')

def exchange(servers):
    with socket.socket() as client:
        client.settimeout(2)
        client.connect(servers[0].getsockname())
        ready, _, _ = select.select(servers, [], [], 2)
        assert len(ready) == 1, ready
        server = ready[0]
        peer, _ = server.accept()
        with peer:
            assert peer.getsockopt(SOL_SOCKET, SO_REUSEPORT) == 1
            assert peer.getsockopt(IPPROTO_IP, IP_TTL) == server.getsockopt(IPPROTO_IP, IP_TTL)
            peer.sendall(b'x')
            assert client.recv(1) == b'x'
        return server

with socket.socket() as only:
    only.bind(('127.0.0.1', 0))
    only.listen()
    denied(only.getsockname(), True)

with member(('127.0.0.1', 0), 20) as first, member(first.getsockname(), 30) as second:
    denied(first.getsockname(), False)
    first.listen(8)
    seen = {exchange([first, second]) for _ in range(32)}
    assert seen == {first, second}
    first.close()
    denied(second.getsockname(), False)
    assert exchange([second]) == second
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
fn socket_name_lengths_are_validated_before_the_operation() -> anyhow::Result<()> {
    let script = r#"
import ctypes as c, errno, socket, struct
libc = c.CDLL(None, use_errno=True)
loopback = struct.pack('H', socket.AF_INET) + b'\0\0' + socket.inet_aton('127.0.0.1')
for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        source = c.create_string_buffer(loopback, 129)
        for length in (-1, 15, 129):
            assert libc.bind(sock.fileno(), source, length) == -1
            assert c.get_errno() == errno.EINVAL
            assert sock.getsockname() == ('0.0.0.0', 0)
        assert libc.bind(sock.fileno(), source, 128) == 0
        port = sock.getsockname()[1]
        assert port != 0
        for length in (-1, 0, 2, 129):
            size = c.c_int(length)
            target = c.create_string_buffer(b'x' * 129)
            result = libc.getsockname(sock.fileno(), target, c.byref(size))
            if length < 0:
                assert result == -1 and c.get_errno() == errno.EINVAL
                assert size.value == length and target.value == b'x' * 129
            else:
                assert result == 0 and size.value == 16
                expect = loopback[:2] + struct.pack('!H', port) + loopback[4:] + bytes(8)
                copied = min(length, len(expect))
                assert target.raw[:129] == expect[:copied] + b'x' * (129 - copied)
        assert sock.getsockname() == ('127.0.0.1', port)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rx, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
    rx.bind(('127.0.0.1', 0))
    rx.setblocking(False)
    destination = loopback[:2] + struct.pack('!H', rx.getsockname()[1]) + loopback[4:]
    name = c.create_string_buffer(destination, 129)
    assert libc.sendto(tx.fileno(), b'x', 1, 0, name, 129) == -1
    assert c.get_errno() == errno.EINVAL
    # msghdr names are clamped, but an invalid receive length must not consume input.
    payload = c.create_string_buffer(b'y')
    vector = c.create_string_buffer(struct.pack('QQ', c.addressof(payload), 1))
    def header(length, pointer=c.addressof(vector), count=1):
        return struct.pack('Qi4xQQQQQ', c.addressof(name), length, pointer, count, 0, 0, 0)
    assert libc.sendmsg(tx.fileno(), header(129), 0) == 1
    for invalid, code in [(header(-1), errno.EINVAL), (header(128, 0), errno.EFAULT),
                          (header(128, 0, 1025), errno.EMSGSIZE)]:
        assert libc.recvmsg(rx.fileno(), invalid, 0) == -1
        assert c.get_errno() == code, (code, c.get_errno())
    assert rx.recv(1) == b'y'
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
fn tcp_shutdown_preserves_queued_bytes_and_reports_poll_and_reset_errors() -> anyhow::Result<()> {
    let script = r#"
import errno, select, signal, socket

signal.alarm(10)
write = select.POLLOUT | select.POLLWRNORM
read = select.POLLIN | select.POLLRDNORM
eof = read | select.POLLRDHUP
closed = write | eof | select.POLLHUP

def mask(sock):
    p = select.poll()
    p.register(sock, write | eof)
    return dict(p.poll(0)).get(sock.fileno(), 0)

def fails(code, operation, *args):
    try:
        operation(*args)
    except OSError as e:
        assert e.errno == code, e
    else:
        raise AssertionError((operation, args))

with socket.socket() as listener:
    assert mask(listener) == write | select.POLLHUP
    listener.bind(('127.0.0.1', 0))
    assert mask(listener) == write | select.POLLHUP
    listener.listen()
    assert mask(listener) == 0
    with socket.create_connection(listener.getsockname()) as a, listener.accept()[0] as b:
        fails(errno.EINVAL, a.shutdown, 3)
        assert mask(a) == mask(b) == write
        a.sendall(b'hello')
        a.shutdown(socket.SHUT_WR)
        assert mask(a) == write
        fails(errno.EPIPE, a.send, b'!')
        p = select.poll()
        p.register(b, select.POLLRDHUP)
        assert p.poll(1000) == [(b.fileno(), select.POLLRDHUP)]
        assert mask(b) == write | eof
        assert b.recv(5) == b'hello'
        assert b.recv(1) == b''
        b.sendall(b'ok')
        b.shutdown(socket.SHUT_WR)
        assert a.recv(2) == b'ok'
        assert a.recv(1) == b''
        assert mask(a) == mask(b) == closed

    with socket.create_connection(listener.getsockname()) as a, listener.accept()[0] as b:
        a.shutdown(socket.SHUT_RD)
        assert mask(a) == write | eof
        assert a.recv(1) == b''
        a.sendall(b'!')
        assert b.recv(1) == b'!'

    for order in ([socket.SHUT_RDWR], [socket.SHUT_RD, socket.SHUT_WR],
                  [socket.SHUT_WR, socket.SHUT_RD]):
        with socket.create_connection(listener.getsockname()) as a, listener.accept()[0] as b:
            b.sendall(b'old')
            assert a.recv(3, socket.MSG_PEEK) == b'old'
            for how in order:
                a.shutdown(how)
            assert b.recv(1) == b''
            assert mask(a) == closed
            assert b.send(b'new') == 3
            assert a.recv(6) == b'old'
            assert mask(a) == closed | select.POLLERR
            fails(errno.ECONNRESET, a.recv, 1)
            assert mask(a) == closed and a.recv(1) == b''
            assert b.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == errno.EPIPE
            assert b.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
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
fn tcp_linger_waits_only_for_final_close_and_keeps_sending_after_timeout() -> anyhow::Result<()> {
    let script = r#"
import fcntl, os, signal, socket, struct, threading, time

signal.alarm(20)

def saturated(seconds):
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        sender = socket.socket()
        sender.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
        sender.connect(listener.getsockname())
        receiver, _ = listener.accept()
    sender.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, seconds))
    sent = 0
    while sent < (4 << 20):
        try:
            sent += sender.send(b'X' * 8192, socket.MSG_DONTWAIT)
        except BlockingIOError:
            return sender, receiver, sent
    raise AssertionError('failed to saturate sender')

def drain(receiver, sent):
    receiver.settimeout(3)
    data = bytearray()
    while chunk := receiver.recv(65536):
        data.extend(chunk)
    assert data == b'X' * sent, (len(data), sent)

for mode in ('timeout','thread','signal'):
    sender, receiver, sent = saturated(1 if mode == 'timeout' else 5)
    fd = sender.fileno()
    alias = sender.dup()
    start = time.monotonic()
    alias.close()
    assert time.monotonic() - start < 0.8
    events = []
    if mode == 'thread':
        def worker():
            time.sleep(.15)
            # Closing must free the descriptor before waiting for the peer.
            slot = fcntl.fcntl(1, fcntl.F_DUPFD, fd)
            assert slot == fd, (slot, fd)
            drain(receiver, sent)
            events.append(slot)
        t = threading.Thread(target=worker)
        t.start()
    if mode == 'signal':
        signal.signal(signal.SIGALRM, lambda *args: events.append(True))
        signal.setitimer(signal.ITIMER_REAL, .15)
    start = time.monotonic()
    sender.close()
    elapsed = time.monotonic() - start
    if mode == 'timeout':
        assert .85 < elapsed < 3, elapsed
    else:
        assert .08 < elapsed < 4, elapsed
    if mode == 'thread':
        t.join()
        assert events == [fd]
        assert os.fstat(fd).st_ino == os.fstat(1).st_ino
        os.close(fd)
    else:
        if mode == 'signal':
            assert events == [True]
        drain(receiver, sent)
    receiver.close()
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
