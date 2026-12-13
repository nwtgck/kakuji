use super::{Path, image, run};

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
