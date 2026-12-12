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
