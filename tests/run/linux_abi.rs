use super::{Path, image, run, run_unprivileged_python};

fn python(script: &str) -> anyhow::Result<()> {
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
#[ignore = "requires a linux/arm64 Python image with util-linux and hostname"]
fn guest_namespaces_isolate_mounts_and_hostname() -> anyhow::Result<()> {
    python(
        r#"
import os, socket, subprocess, tempfile
from pathlib import Path

names = ['mnt', 'uts', 'ipc', 'net', 'pid']
paths = ['/proc/self/ns/' + name for name in names]
parent = [os.readlink(path) for path in paths]
hostname = socket.gethostname()
with tempfile.TemporaryDirectory() as directory:
    marker = Path(directory, 'marker')
    marker.write_text('parent')
    child = subprocess.check_output([
        'unshare', '--mount', '--uts', '--ipc', '--net', '--pid', '--fork',
        '--mount-proc', 'sh', '-ec', '''
            test "$$" = 1
            hostname inside
            test "$(hostname)" = inside
            test "$(cat "$1/marker")" = parent
            mount -t tmpfs tmpfs "$1"
            test ! -e "$1/marker"
            echo child > "$1/marker"
            shift
            readlink "$@"
        ''', 'sh', directory, *paths
    ], text=True).splitlines()
    assert len(child) == len(parent)
    for name, before, after in zip(names, parent, child):
        assert before != after, (name, before, after)
    assert socket.gethostname() == hostname
    assert marker.read_text() == 'parent'
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn rseq_is_advertised_to_the_loader_and_validates_flags() -> anyhow::Result<()> {
    python(
        r#"
import ctypes as c, errno, struct
libc = c.CDLL(None, use_errno=True)
with open('/proc/self/auxv', 'rb') as f:
    aux = dict(struct.iter_unpack('<QQ', f.read()))
assert aux[27] >= 20 and aux[28] >= 32  # AT_RSEQ_FEATURE_SIZE, AT_RSEQ_ALIGN
assert libc.syscall(293, None, 0, 1 << 31, 0) == -1
assert c.get_errno() == errno.EINVAL
assert libc.syscall(283, 0, 0, 0) >= 0  # MEMBARRIER_CMD_QUERY
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_ebpf_maps_and_socket_filters() -> anyhow::Result<()> {
    python(
        r#"
import ctypes as c, errno, os, socket, struct
libc = c.CDLL(None, use_errno=True)

def bpf(command, data):
    attr = c.create_string_buffer(data, len(data))
    result = libc.syscall(280, command, attr, len(data))  # arm64 __NR_bpf
    if result < 0:
        raise OSError(c.get_errno(), 'bpf', command)
    return result

# Create a one-entry array and check that the kernel enforces its bounds.
fd = bpf(0, struct.pack('IIII', 2, 4, 4, 1))
try:
    key, value = c.c_uint(0), c.c_uint(42)
    elem = struct.pack('I4xQQ', fd, c.addressof(key), c.addressof(value))
    bpf(2, elem)  # BPF_MAP_UPDATE_ELEM
    value.value = 0
    bpf(1, elem)  # BPF_MAP_LOOKUP_ELEM
    assert value.value == 42
    key.value = 1
    try:
        bpf(1, elem)
    except OSError as e:
        assert e.errno == errno.ENOENT, e
    else:
        raise AssertionError('read past the end of the array')
finally:
    os.close(fd)

# A socket filter returning 3 truncates each datagram to three bytes.
insns = c.create_string_buffer(struct.pack('BBhiBBhi', 0xb7, 0, 0, 3, 0x95, 0, 0, 0))
license = c.create_string_buffer(b'GPL')
program = bpf(5, struct.pack('IIQQ', 1, 2, c.addressof(insns), c.addressof(license)))
sender, receiver = socket.socketpair(type=socket.SOCK_DGRAM)
with sender, receiver:
    try:
        receiver.setsockopt(socket.SOL_SOCKET, 50, program)  # SO_ATTACH_BPF
    finally:
        os.close(program)
    receiver.settimeout(2)
    sender.send(b'abcdef')
    assert receiver.recv(6) == b'abc'
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_seccomp_filter_only_restricts_the_child() -> anyhow::Result<()> {
    run_unprivileged_python(
        r#"
import ctypes as c, errno, os, struct, tempfile
libc = c.CDLL(None, use_errno=True)
with tempfile.TemporaryDirectory() as root:
    path = os.path.join(root, 'new')
    pid = os.fork()
    if pid == 0:
        assert libc.prctl(38, 1, 0, 0, 0) == 0  # PR_SET_NO_NEW_PRIVS
        # Classic BPF over seccomp_data.nr. Deny mkdirat and allow other calls.
        code = c.create_string_buffer(b''.join([
            struct.pack('HBBI', 0x20, 0, 0, 0),   # load syscall number
            struct.pack('HBBI', 0x15, 0, 1, 34),  # arm64 __NR_mkdirat
            struct.pack('HBBI', 0x06, 0, 0, 0x00050000 | errno.EPERM),
            struct.pack('HBBI', 0x06, 0, 0, 0x7fff0000),
        ]))
        program = struct.pack('H6xQ', 4, c.addressof(code))
        assert libc.syscall(277, 1, 0, program) == 0, c.get_errno()  # SECCOMP_SET_MODE_FILTER
        try:
            os.mkdir(path)
        except PermissionError as e:
            assert e.errno == errno.EPERM
        else:
            raise AssertionError('mkdirat passed the filter')
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
    os.mkdir(path)
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_landlock_limits_the_child_to_one_writable_directory() -> anyhow::Result<()> {
    run_unprivileged_python(
        r#"
import ctypes as c, errno, os, struct, tempfile
from pathlib import Path
libc = c.CDLL(None, use_errno=True)
with tempfile.TemporaryDirectory() as root:
    allowed = Path(root, 'allowed')
    allowed.mkdir()
    sibling = Path(root, 'sibling')
    sibling.write_text('before')
    pid = os.fork()
    if pid == 0:
        write = 1 << 1  # LANDLOCK_ACCESS_FS_WRITE_FILE
        ruleset = libc.syscall(444, struct.pack('Q', write), 8, 0)  # landlock_create_ruleset
        assert ruleset >= 0, c.get_errno()
        directory = os.open(allowed, os.O_PATH | os.O_DIRECTORY)
        rule = struct.pack('Qi', write, directory)
        assert libc.syscall(445, ruleset, 1, rule, 0) == 0, c.get_errno()  # PATH_BENEATH
        os.close(directory)
        assert libc.prctl(38, 1, 0, 0, 0) == 0  # PR_SET_NO_NEW_PRIVS
        assert libc.syscall(446, ruleset, 0) == 0, c.get_errno()  # landlock_restrict_self
        os.close(ruleset)
        (allowed / 'file').write_text('child')
        try:
            sibling.write_text('denied')
        except PermissionError as e:
            assert e.errno == errno.EACCES
        else:
            raise AssertionError('wrote outside the allowed directory')
        assert sibling.read_text() == 'before'
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert (allowed / 'file').read_text() == 'child'
    sibling.write_text('parent')
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_perf_counts_task_time_and_page_faults_only_while_enabled() -> anyhow::Result<()> {
    run_unprivileged_python(
        r#"
import ctypes as c, fcntl, mmap, os, struct
libc = c.CDLL(None, use_errno=True)
for event in (1, 2):  # PERF_COUNT_SW_TASK_CLOCK and PERF_COUNT_SW_PAGE_FAULTS
    # PERF_TYPE_SOFTWARE, PERF_ATTR_SIZE_VER0, disabled, user space only.
    attr = struct.pack('IIQ24xQ16x', 1, 64, event, 1 | (1 << 5) | (1 << 6))
    fd = libc.syscall(241, attr, 0, -1, -1, 0)  # perf_event_open for this thread
    assert fd >= 0, (event, c.get_errno())
    try:
        assert os.read(fd, 8) == bytes(8)
        fcntl.ioctl(fd, 0x2400)  # PERF_EVENT_IOC_ENABLE
        with mmap.mmap(-1, 64 * mmap.PAGESIZE, flags=mmap.MAP_PRIVATE) as pages:
            for page in range(32):
                pages[page * mmap.PAGESIZE] = 1
            fcntl.ioctl(fd, 0x2401)  # PERF_EVENT_IOC_DISABLE
            count, = struct.unpack('Q', os.read(fd, 8))
            assert count > 0, event
            for page in range(32, 64):
                pages[page * mmap.PAGESIZE] = 1
            assert os.read(fd, 8) == struct.pack('Q', count)
    finally:
        os.close(fd)
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn io_uring_reports_supported_operations_and_rejects_a_closed_ring() -> anyhow::Result<()> {
    python(
        r#"
import ctypes as c, errno, os, struct
libc = c.CDLL(None, use_errno=True)
params = c.create_string_buffer(120)
fd = libc.syscall(425, 4, params)  # io_uring_setup
assert fd >= 0, c.get_errno()
probe = c.create_string_buffer(16 + 256 * 8)
try:
    assert libc.syscall(427, fd, 8, probe, 256) == 0  # IORING_REGISTER_PROBE
    count = probe.raw[1]
    entries = struct.iter_unpack('<BxH4x', probe.raw[16:16 + count * 8])
    supported = {op for op, flags in entries if flags & 1}
    assert {0, 22, 23} <= supported  # NOP, READ, WRITE
finally:
    os.close(fd)
assert libc.syscall(427, fd, 8, probe, 256) == -1
assert c.get_errno() == errno.EBADF
"#,
    )
}
