use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn tcp_and_udp_exchange_data_on_ipv6_loopback() -> anyhow::Result<()> {
    let script = r#"
import errno, socket
from socket import AF_INET6, SOCK_STREAM, SOCK_DGRAM, SOL_SOCKET, SO_DOMAIN, IPPROTO_IPV6, IPV6_V6ONLY

for kind in (SOCK_STREAM, SOCK_DGRAM):
    with socket.socket(AF_INET6, kind) as server, socket.socket(AF_INET6, kind) as client:
        assert server.getsockopt(SOL_SOCKET, SO_DOMAIN) == AF_INET6
        assert server.getsockopt(IPPROTO_IPV6, IPV6_V6ONLY) == 0
        assert server.getsockname() == ('::', 0, 0, 0)
        server.bind(('::1', 0))
        address = server.getsockname()
        assert address == ('::1', address[1], 0, 0) and address[1] != 0
        assert server.getsockopt(IPPROTO_IPV6, IPV6_V6ONLY) == 1
        try:
            server.setsockopt(IPPROTO_IPV6, IPV6_V6ONLY, 0)
        except OSError as error:
            assert error.errno == errno.EINVAL
        else:
            raise AssertionError('changed IPV6_V6ONLY after bind')
        if kind == SOCK_STREAM:
            server.listen()
        client.connect(address)
        assert client.getpeername() == address
        assert client.getsockname()[0] == '::1'
        if kind == SOCK_STREAM:
            peer, remote = server.accept()
            with peer:
                assert peer.family == peer.getsockopt(SOL_SOCKET, SO_DOMAIN) == AF_INET6
                assert peer.getsockname() == address
                assert peer.getpeername() == remote == client.getsockname()
                client.sendall(b'hello')
                client.shutdown(socket.SHUT_WR)
                assert peer.recv(100) == b'hello'
                assert peer.recv(100) == b''
                peer.sendall(b'reply')
                assert client.recv(100) == b'reply'
            print('TCP ::1 ok', flush=True)
        else:
            assert client.send(b'one') == 3
            assert server.recvfrom(100) == (b'one', client.getsockname())
            assert server.sendto(b'two', client.getsockname()) == 3
            assert client.recvfrom(100) == (b'two', address)
            assert client.sendmsg([b'thre', b'e']) == 5
            assert server.recvmsg(100) == (b'three', [], 0, client.getsockname())
            print('UDP ::1 ok', flush=True)
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(output.stdout, b"TCP ::1 ok\nUDP ::1 ok\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn ipv6_wildcards_and_separate_family_bindings_route_by_destination() -> anyhow::Result<()> {
    let script = r#"
import errno, socket
from socket import AF_INET, AF_INET6, SOCK_STREAM, SOCK_DGRAM, IPPROTO_IPV6, IPV6_V6ONLY

def expect_errno(number, call, *args):
    try:
        call(*args)
    except OSError as error:
        assert error.errno == number, (error, number)
    else:
        raise AssertionError('expected error')

def round_trip(listener, family, kind):
    ip = '::1' if family == AF_INET6 else '127.0.0.1'
    server_name = ('::1', listener.getsockname()[1], 0, 0) if family == AF_INET6 else (ip, listener.getsockname()[1])
    with socket.socket(family, kind) as client:
        client.connect(server_name)
        client.send(b'check')
        mapped = '::ffff:127.0.0.1' if family == AF_INET and listener.family == AF_INET6 else ip
        source = (mapped, client.getsockname()[1])
        if listener.family == AF_INET6:
            source += (0, 0)
        if kind == SOCK_STREAM:
            peer, remote = listener.accept()
            with peer:
                assert remote == source, (remote, source)
                assert peer.getpeername() == source
                assert peer.getsockname()[0] == mapped
                assert peer.recv(100) == b'check'
                peer.sendall(b'ok')
        else:
            assert listener.recvfrom(100) == (b'check', source)
            assert listener.sendto(b'ok', source) == 2
        assert client.recv(100) == b'ok'
for kind in (SOCK_STREAM, SOCK_DGRAM):
    with socket.socket(AF_INET6, kind) as dual, socket.socket(AF_INET, kind) as v4:
        dual.bind(('::', 0))
        assert dual.getsockopt(IPPROTO_IPV6, IPV6_V6ONLY) == 0
        expect_errno(errno.EADDRINUSE, v4.bind, ('127.0.0.1', dual.getsockname()[1]))
        if kind == SOCK_STREAM:
            dual.listen(8)
        for family in (AF_INET, AF_INET6, AF_INET6, AF_INET):
            round_trip(dual, family, kind)
        print('dual', kind.name, flush=True)
    for bound in ('::1', '::'):
        with socket.socket(AF_INET6, kind) as v6, socket.socket(AF_INET, kind) as v4:
            if bound == '::':
                v6.setsockopt(IPPROTO_IPV6, IPV6_V6ONLY, 1)
            v6.bind((bound, 0))
            v4.bind(('0.0.0.0', v6.getsockname()[1]))
            assert v6.getsockopt(IPPROTO_IPV6, IPV6_V6ONLY) == 1
            if kind == SOCK_STREAM:
                v4.listen(4)
                v6.listen(4)
            round_trip(v4, AF_INET, kind)
            round_trip(v6, AF_INET6, kind)
        print('separate', bound, kind.name, flush=True)
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(output.stdout, b"dual SOCK_STREAM\nseparate ::1 SOCK_STREAM\nseparate :: SOCK_STREAM\ndual SOCK_DGRAM\nseparate ::1 SOCK_DGRAM\nseparate :: SOCK_DGRAM\n");
    Ok(())
}
