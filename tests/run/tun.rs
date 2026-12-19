use super::{images, run};

fn python(script: &str) -> anyhow::Result<()> {
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn tun_and_tap_return_guest_udp_packets_without_host_network_access() -> anyhow::Result<()> {
    python(
        r#"
import errno, fcntl, os, select, socket, struct

def expect(code, op):
    try:
        op()
    except OSError as e:
        assert e.errno == code, e
    else:
        raise AssertionError(code)

io = fcntl.ioctl
a, b = map(socket.inet_aton, ['192.0.2.1', '192.0.2.2'])
for kind in (1, 2):
    fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK)
    assert os.fstat(fd).st_rdev == os.makedev(10, 200)
    expect(errno.EBADFD, lambda: os.read(fd, 64))
    # Some applications still request the legacy IFF_ONE_QUEUE flag.
    features = 0x1000 | (0x2000 if kind == 2 else 0)
    req = struct.pack('16sH22x', b'', kind | features)
    name = io(fd, 0x400454ca, req)[:16]
    label = name.rstrip(b'\0')
    assert struct.unpack_from('H', io(fd, 0x800454d2, req), 16)[0] == kind | features
    assert label == (b'tun0' if kind == 1 else b'tap0')
    expect(errno.EEXIST, lambda: io(fd, 0x400454ca, req))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    def flags():
        return struct.unpack_from('H', io(s, 0x8913, name + bytes(24)), 16)[0]
    assert flags() == (0x1090 if kind == 1 else 0x1002)
    # Keep IPv6 multicast reports out of the IPv4 packet and counter checks.
    with open('/proc/sys/net/ipv6/conf/' + label.decode() + '/disable_ipv6', 'w') as setting:
        setting.write('1')
    for op, ip in [(0x8916, a), (0x891c, bytes([255,255,255,0]))]:
        io(s, op, name + struct.pack('H2x4s16x', 2, ip))
    io(s, 0x8914, name + struct.pack('H22x', 1))
    assert flags() == (0x51 if kind == 1 else 0x43)
    expect(errno.EAGAIN, lambda: os.read(fd, 64))
    poll = select.epoll()
    poll.register(fd, select.EPOLLIN | select.EPOLLET)
    assert not poll.poll(0)
    s.connect(('192.0.2.2', 4242))
    assert s.getsockname()[0] == '192.0.2.1'
    for iteration in range(2):
        assert s.send(b'demo') == 4
        assert poll.poll(0) == [(fd, select.EPOLLIN)]
        if iteration == 0:
            packet = os.read(fd, 1514)
        else:
            first, second = bytearray(7), bytearray(1507)
            n = os.readv(fd, [first, second])
            packet = (first + second)[:n]
        prefix = b''
        if kind == 2:
            mac = io(s, 0x8927, name + bytes(24))[18:24]
            remote = bytes.fromhex('0200000000fe')
            if iteration == 0:
                assert packet == b'\xff'*6 + mac + bytes.fromhex('08060001080006040001') + mac + a + bytes(6) + b
                arp = mac + remote + bytes.fromhex('08060001080006040002') + remote + b + mac + a
                assert os.write(fd, arp) == len(arp)
                assert poll.poll(0) == [(fd, select.EPOLLIN)]
                packet = os.read(fd, 1514)
            assert packet[:14] == remote + mac + b'\x08\x00'
            prefix = mac + remote + b'\x08\x00'
            packet = packet[14:]
        assert packet[12:20] == a + b and packet[28:] == b'demo'
        assert struct.unpack('!HH', packet[20:24]) == (s.getsockname()[1], 4242)
        # Swapping the two endpoints preserves both checksums.
        reply = prefix + packet[:12] + b + a + packet[22:24] + packet[20:22] + packet[24:]
        bad = reply[:-1] + b'X'
        assert os.write(fd, bad) == len(bad)
        assert not select.select([s], [], [], 0)[0]
        assert os.writev(fd, [reply[:7], reply[7:]]) == len(reply)
        assert s.recvfrom(256) == (b'demo', ('192.0.2.2', 4242))
    row = next(r for r in open('/proc/net/dev','rb') if r.strip().startswith(label + b':'))
    assert int(row.split()[10]) == (2 if kind == 1 else 3)
    poll.close()
    dup = os.dup(fd)
    os.close(fd)
    assert flags() & 1
    os.close(dup)
    expect(errno.ENODEV, flags)
    assert label + b':' not in open('/proc/net/dev','rb').read()
    s.close()
"#,
    )
}

#[test]
fn persistent_tun_reopens_in_another_process_and_does_not_grant_host_access() -> anyhow::Result<()>
{
    python(
        r#"
import fcntl, os, socket, struct, errno
def new():
    return os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK)
def expect(code, op):
    try:
        op()
    except OSError as e:
        assert e.errno == code, e
    else:
        raise AssertionError(code)
io = fcntl.ioctl
fd = new()
req = struct.pack('16sH22x', b'local0', 1)
io(fd, 0x400454ca, req)
other = os.open('/proc/self/fd/%d' % fd, os.O_RDWR)
expect(errno.EBADFD, lambda: os.read(other, 64))
expect(errno.EBUSY, lambda: io(other, 0x400454ca, req))
os.close(other)
io(fd, 0x400454cb, 1)
assert struct.unpack_from('H', io(fd, 0x800454d2, bytes(40)), 16)[0] & 0x800
os.close(fd)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setblocking(False)
arg = req[:16] + bytes(24)
assert io(s, 0x8933, arg)
pid = os.fork()
if pid == 0:
    fd = new()
    io(fd, 0x400454ca, req)
    for op, ip in [(0x8916, '192.0.2.1'), (0x8918, '192.0.2.2')]:
        io(s, op, req[:16] + struct.pack('H2x4s16x', 2, socket.inet_aton(ip)))
    io(s, 0x8914, req[:16] + struct.pack('H22x', 1))
    # Only the point-to-point peer has a route. Nothing else should reach the queue.
    expect(errno.ENETUNREACH, lambda: s.sendto(b'x', ('203.0.113.1', 1234)))
    expect(errno.EAGAIN, lambda: os.read(fd, 64))
    # The default UDP policy allows fragmentation on this link.
    IP_MTU_DISCOVER, IP_PMTUDISC_DO = 10, 2
    s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
    expect(errno.EMSGSIZE, lambda: s.sendto(bytes(1473), ('192.0.2.2', 1234)))
    assert s.sendto(b'hello', ('192.0.2.2', 1234)) == 5
    assert os.read(fd, 8) == bytes.fromhex('0100080045000021')
    io(fd, 0x400454cb, 0)
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
expect(errno.ENODEV, lambda: io(s, 0x8933, arg))
s.close()
# Open before dropping credentials to test TUNSETIFF separately from device permissions.
fd = new()
os.setuid(1000)
expect(errno.EACCES, new)
expect(errno.EPERM, lambda: io(fd, 0x400454ca, req))
os.close(fd)
"#,
    )
}

#[test]
fn route_dumps_track_guest_links_and_addresses() -> anyhow::Result<()> {
    python(
        r#"
import errno, fcntl, os, select, socket, struct

# Linux may have registered fallback tunnel devices such as sit0 at boot.
initial = dict(socket.if_nameindex())
loopback = socket.if_nametoindex('lo')
assert initial[loopback] == 'lo' and 'tap0' not in initial.values()
fd = os.open('/dev/net/tun', os.O_RDWR)
fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH22x', b'tap0', 0x1002))
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ctl:
    for command, value in [(0x8916, '192.0.2.1'), (0x891c, '255.255.255.0')]:
        fcntl.ioctl(ctl, command, struct.pack('16sH2x4s16x', b'tap0', 2, socket.inet_aton(value)))
    q = fcntl.ioctl(ctl, 0x8942, struct.pack('16s24x', b'tap0'))
    assert struct.unpack_from('I', q, 16)[0] > 0
tap = socket.if_nametoindex('tap0')
assert tap not in initial
assert dict(socket.if_nameindex()) == {**initial, tap: 'tap0'}
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, 0)
s.bind((0, 0))
port, groups = s.getsockname()
assert port == os.getpid() and groups == 0
with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 0) as other:
    try:
        other.bind((port, 0))
    except OSError as error:
        assert error.errno == errno.EADDRINUSE
    else:
        raise AssertionError('duplicate port')
    other.bind((0, 0))
    assert other.getsockname()[0] not in (0, port)
assert not select.select([s], [], [], 0)[0]
query = struct.pack('IHHII8B', 24, 22, 0x301, 47, 0, 2, 0, 0, 0, 0, 0, 0, 0)
# iproute2 includes unused space for attributes after nlmsg_len.
query += bytes(128)
assert s.sendmsg([query[:8], query[8:]], [], 0, (0,0)) == len(query)
assert select.select([s], [], [], 0)[0]
head, _, flags, sender = s.recvmsg(16, 0, socket.MSG_PEEK)
assert sender == (0, 0) and flags & socket.MSG_TRUNC
data = s.recv(4096)
assert data.startswith(head)
records = {}
while data:
    length, kind, flags, seq, pid, family, bits, _, _, index = struct.unpack_from('IHHIIBBBBI', data)
    assert length >= 24 and (kind, flags, seq, pid, family) == (20, 2, 47, port, 2)
    attrs = data[24:length]
    while attrs:
        size, key = struct.unpack_from('HH', attrs)
        assert 4 <= size <= len(attrs)
        if key == 2:
            records[index] = (socket.inet_ntoa(attrs[4:size]), bits)
        attrs = attrs[(size+3)&~3:]
    data = data[(length+3)&~3:]
assert records == {loopback: ('127.0.0.1',8), tap: ('192.0.2.1',24)}
assert struct.unpack('IHHIIi', s.recv(4096)) == (20,3,2,47,port,0)
assert not select.select([s], [], [], 0)[0]
# A header-only RTM_NEWLINK lacks the family byte and gets no reply.
s.send(struct.pack('IHHII',16,16,1,48,0))
assert not select.select([s], [], [], 0)[0]
unknown = struct.pack('IHHIIB3x', 17, 0xffff, 1, 49, 0, socket.AF_UNSPEC)
assert s.send(unknown) == len(unknown)
err = s.recv(4096)
assert struct.unpack_from('IHHIIi', err) == (len(err), 2, 0, 49, port, -errno.EOPNOTSUPP)
assert err[20:37] == unknown[:17]
s.close()
os.close(fd)
assert dict(socket.if_nameindex()) == initial
"#,
    )
}
