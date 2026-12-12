use std::fs;
use std::path::Path;

use super::{image, run, runner};

const LOCKS: &str = r#"
import errno, fcntl, os, struct

GET, SET, WAIT = fcntl.F_OFD_GETLK, fcntl.F_OFD_SETLK, fcntl.F_OFD_SETLKW
R, W, U = fcntl.F_RDLCK, fcntl.F_WRLCK, fcntl.F_UNLCK
flock = struct.Struct('@hhqqi4x')
assert flock.size == 32

def lock(fd, cmd, kind, start=0, length=0, whence=os.SEEK_SET, pid=0):
    data = flock.pack(kind, whence, start, length, pid)
    return flock.unpack(fcntl.fcntl(fd, cmd, data))

def rejected(error, *args, **kwargs):
    try:
        lock(*args, **kwargs)
    except OSError as e:
        assert e.errno == error, (args, e)
    else:
        raise AssertionError(args)

"#;

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn ofd_and_posix_locks_share_ranges_but_have_distinct_owners() -> anyhow::Result<()> {
    let script = r#"
path = '/tmp/record'
fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
os.write(fd, b'0123456789')
os.link(path, path + '-alias')
other = os.open(path + '-alias', os.O_RDWR)
same = os.dup(fd)
lock(fd, SET, R, 5, 3)
assert lock(same, GET, U) == (R, 0, 5, 3, -1)
assert lock(same, GET, W)[0] == U
assert lock(other, GET, U)[0] == U
assert lock(other, GET, R)[0] == U
assert lock(other, GET, W) == (R, 0, 5, 3, -1)
assert lock(fd, fcntl.F_GETLK, W) == (R, 0, 5, 3, -1)
rejected(errno.EAGAIN, fd, fcntl.F_SETLK, W)
rejected(errno.EAGAIN, other, SET, W)

lock(same, SET, R, -2, 2, os.SEEK_END)
lock(fd, SET, R, -5, -2, os.SEEK_CUR)
assert lock(other, GET, W) == (R, 0, 3, 7, -1)
lock(same, SET, U, 4, 2)
assert lock(other, GET, W) == (R, 0, 3, 1, -1)
assert lock(other, GET, W, 4, 2)[0] == U
assert lock(other, GET, W, 5) == (R, 0, 6, 4, -1)
lock(fd, SET, W, 3, 5)
assert lock(other, GET, R) == (W, 0, 3, 5, -1)
assert lock(same, GET, U, 8) == (R, 0, 8, 2, -1)
lock(same, SET, U)
lock(fd, fcntl.F_SETLK, W, 2, 1)
assert lock(other, GET, W) == (W, 0, 2, 1, os.getpid())
rejected(errno.EAGAIN, same, SET, R, 2, 1)
os.close(os.dup(other))
assert lock(other, GET, W)[0] == U
lock(fd, SET, W)
os.close(fd)
assert lock(other, GET, W) == (W, 0, 0, 0, -1)
os.close(same)
assert lock(other, GET, W)[0] == U

rejected(errno.EINVAL, other, fcntl.F_GETLK, U)
rejected(errno.EINVAL, other, GET, U, pid=1)
rejected(errno.EINVAL, other, SET, W, pid=-1)
rejected(errno.EINVAL, other, SET, W, 1, -2)
rejected(errno.EOVERFLOW, other, SET, W, 2**63 - 1, 2)
rejected(errno.EOVERFLOW, other, GET, W, 2**63 - 1, -1, os.SEEK_END)
os.close(other)
for path in ('/tmp/record', '/etc/passwd'):
    a = os.open(path, os.O_RDONLY)
    b = os.open(path, os.O_RDONLY)
    lock(a, SET, R)
    assert lock(b, GET, W) == (R, 0, 0, 0, -1)
    rejected(errno.EBADF, b, SET, W)
    os.close(a)
    assert lock(b, GET, W)[0] == U
    os.close(b)
print('ranges-ok')
"#;
    let script = [LOCKS, script].concat();
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", &script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"ranges-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn ofd_locks_follow_descriptions_across_transfer_and_fork() -> anyhow::Result<()> {
    let script = r#"
import array, socket, time

fd = os.open('/tmp/record', os.O_CREAT | os.O_RDWR, 0o600)
other = os.open('/tmp/record', os.O_RDWR)
os.unlink('/tmp/record')
lock(fd, SET, W)
left, right = socket.socketpair()
left.sendmsg([b'x'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))])
os.close(fd)
rejected(errno.EAGAIN, other, SET, W)
data, control, flags, _ = right.recvmsg(1, socket.CMSG_SPACE(4))
assert data == b'x' and len(control) == 1
fd, = struct.unpack('i', control[0][2])
assert lock(fd, GET, U) == (W, 0, 0, 0, -1)
left.close()
right.close()

r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(w)
    assert lock(fd, GET, U) == (W, 0, 0, 0, -1)
    assert os.read(r, 1) == b'x'
    time.sleep(0.02)
    os.close(fd)
    os._exit(0)
os.close(r)
os.close(fd)
rejected(errno.EAGAIN, other, SET, W)
os.write(w, b'x')
os.close(w)
lock(other, WAIT, R)
assert os.waitpid(pid, 0) == (pid, 0)
assert lock(other, GET, U) == (R, 0, 0, 0, -1)
os.close(other)
print('sharing-ok')
"#;
    let script = [LOCKS, script].concat();
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", &script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"sharing-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn separate_opens_of_a_mounted_file_share_guest_locks() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    fs::create_dir(temp.path().join("data"))?;
    fs::write(temp.path().join("data/file"), b"original")?;
    let script = r#"
for path in ('/mounted/file', '/readonly/file'):
    fd = os.open(path, os.O_RDONLY)
    other = os.open(path, os.O_RDONLY)
    lock(fd, SET, R)
    assert lock(other, GET, W) == (R, 0, 0, 0, -1)
    os.close(fd)
    assert lock(other, GET, W)[0] == U
    os.close(other)
fd = os.open('/mounted/file', os.O_RDWR)
lock(fd, SET, W, 3, 2)
os.rename('/mounted/file', '/mounted/renamed')
other = os.open('/mounted/renamed', os.O_RDWR)
assert lock(other, GET, R) == (W, 0, 3, 2, -1)
rejected(errno.EAGAIN, other, fcntl.F_SETLK, R)
os.close(fd)
lock(other, SET, R)
os.close(other)
print('mounts-ok')
"#;
    let script = [LOCKS, script].concat();
    let output = runner()
        .current_dir(temp.path())
        .args([
            "--mount",
            "./data=/readonly",
            "--mount-rw",
            "./data=/mounted",
        ])
        .arg(fs::canonicalize(image()?)?)
        .args(["--", "python3", "-S", "-c", &script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"mounts-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(fs::read(temp.path().join("data/renamed"))?, b"original");
    Ok(())
}
