use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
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
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}
