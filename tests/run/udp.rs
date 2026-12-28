use super::{images, run, runner};
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

#[test]
fn outbound_udp_preserves_peers_and_datagram_boundaries() -> anyhow::Result<()> {
    let image = images::registry::python()?;
    let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let blocked = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let a = first.local_addr()?.port();
    let b = second.local_addr()?.port();
    let c = blocked.local_addr()?.port();
    let echo = |socket: UdpSocket| {
        std::thread::spawn(move || -> std::io::Result<()> {
            socket.set_read_timeout(Some(Duration::from_secs(30)))?;
            let mut buffer = [0; 8192];
            for _ in 0..3 {
                let (n, peer) = socket.recv_from(&mut buffer)?;
                socket.send_to(&buffer[..n], peer)?;
                if &buffer[..n] == b"two" {
                    socket.send_to(b"more", peer)?;
                }
            }
            Ok(())
        })
    };
    let servers = [echo(first), echo(second)];
    let script = r#"
import socket, sys
a, b, c = map(int, sys.argv[1:])
ip = socket.getaddrinfo('localhost', None, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    client.settimeout(5)
    # TCP permission for the same name and port must not authorize UDP.
    client.sendto(b'blocked', (ip, c))
    for port, size in [(a, 0), (b, 1), (a, 1201), (b, 1200), (a, 8192)]:
        data = bytes([size % 256]) * size
        assert client.sendto(data, (ip, port)) == size
        assert client.recvfrom(8192) == (data, (ip, port))
    client.connect((ip, b))
    client.send(b'two')
    assert client.recv(64) == b'two'
    assert client.recv(64) == b'more'
"#;
    let output = runner()
        .args(["--allow-udp", &format!("localhost:{a}")])
        .args(["--allow-net", &format!("**:{b}")])
        .args(["--allow-tcp", &format!("localhost:{c}")])
        .arg(image)
        .args(["--", "python3", "-S", "-c", script])
        .args([a, b, c].map(|port| port.to_string()))
        .output()?;
    assert!(output.status.success(), "{output:?}");
    for server in servers {
        server.join().expect("UDP echo server")?;
    }
    blocked.set_nonblocking(true)?;
    assert_eq!(
        blocked.recv_from(&mut [0; 16]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
fn loopback_udp_reports_port_refusals_once_per_datagram() -> anyhow::Result<()> {
    let script = r#"
import errno, select, socket

def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    s.setblocking(False)
    return s

def check_error(code, operation):
    try:
        operation()
    except OSError as error:
        assert error.errno == code, error
    else:
        raise AssertionError('expected errno %d' % code)

with udp() as s, udp() as receiver, s.dup() as duplicate, select.epoll() as ep:
    address = receiver.getsockname()
    s.connect(address)
    ep.register(s, select.EPOLLIN | select.EPOLLET)
    poll = select.poll()
    poll.register(s, select.POLLIN)
    # Overflow at a real receiving socket does not indicate a closed port.
    for _ in range(20):
        assert s.send(b'ok') == 2
    assert s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
    receiver.sendto(b'queued', s.getsockname())
    receiver.close()
    assert s.send(b'new') == 3
    check_error(errno.ECONNREFUSED, lambda: duplicate.recv(16))
    assert s.recv(16) == b'queued'
    for op in ('send', 'peek', 'recvmsg', 'error'):
        assert s.send(b'new') == 3
        assert poll.poll(0) == [(s.fileno(), select.POLLERR)]
        assert ep.poll(0) == [(s.fileno(), select.EPOLLERR)]
        assert ep.poll(0) == []
        if op == 'error':
            assert duplicate.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == errno.ECONNREFUSED
        else:
            calls = dict(send=lambda: duplicate.send(b'x'),
                         peek=lambda: duplicate.recv(2, socket.MSG_PEEK),
                         recvmsg=lambda: duplicate.recvmsg(8))
            check_error(errno.ECONNREFUSED, calls[op])
        assert s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
        assert poll.poll(0) == []
        check_error(errno.EAGAIN, lambda: s.recv(1))
    with udp() as unconnected:
        assert unconnected.sendto(b'new', address) == 3
        check_error(errno.EAGAIN, lambda: unconnected.recv(1))
"#;
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}
