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
fn sleeping_locks_keep_the_original_range_and_description() -> anyhow::Result<()> {
    let script = r#"
import tempfile, threading

def check(command, whence, reuse):
    with tempfile.TemporaryDirectory() as directory:
        path = directory + '/data'
        owner = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        waiting = os.open(path, os.O_RDWR)
        alias = os.dup(waiting)
        replacement = os.open(directory + '/other', os.O_CREAT | os.O_RDWR, 0o600)
        lock(owner, SET, W, 0, 1)
        started = threading.Event()
        finished = threading.Event()
        result = []
        def wait():
            started.set()
            try:
                lock(waiting, command, W, 0, 1, whence)
                result.append(0)
            except OSError as e:
                result.append(e.errno)
            finally:
                finished.set()
        thread = threading.Thread(target=wait)
        thread.start()
        started.wait()
        assert not finished.wait(0.05)
        if reuse:
            os.dup2(replacement, waiting)
        elif whence == os.SEEK_CUR:
            os.lseek(alias, 128, os.SEEK_SET)
        else:
            os.ftruncate(alias, 128)
        early = finished.wait(0.03)
        lock(owner, SET, U)
        thread.join(2)
        assert not early and not thread.is_alive(), (command, whence, reuse, result)
        if reuse and command == fcntl.F_SETLKW:
            assert result == [errno.EBADF] and lock(owner, GET, W)[0] == U
        else:
            assert result == [0], result
            assert lock(owner, GET, W)[:4] == (W, 0, 0, 1)
        for fd in (owner, waiting, alias, replacement):
            os.close(fd)

for command in (WAIT, fcntl.F_SETLKW):
    check(command, os.SEEK_CUR, False)
    check(command, os.SEEK_END, False)
    check(command, os.SEEK_SET, True)
print('wait-ok')
"#;
    let script = [LOCKS, script].concat();
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", &script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"wait-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn file_mappings_keep_the_open_description_until_the_last_unmap() -> anyhow::Result<()> {
    let script = r#"
import ctypes, mmap, select, tempfile

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
def busy(fd):
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return
    raise AssertionError('flock lost its owner')

def released(other, watch):
    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
    assert lock(other, GET, W)[0] == U
    assert struct.unpack('iIII', os.read(watch, 256))[1] == 8
    assert not select.select([watch], [], [], 0)[0]
    fcntl.flock(other, fcntl.LOCK_UN)

def check(directory, maps_original):
    path = directory + '/file'
    for flags in (mmap.MAP_SHARED, mmap.MAP_PRIVATE):
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        other = os.open(path, os.O_RDWR)
        os.ftruncate(fd, 8192)
        watch = libc.inotify_init1(os.O_NONBLOCK)
        assert watch >= 0 and libc.inotify_add_watch(watch, os.fsencode(path), 8) >= 0
        # Call mmap directly so the Python wrapper cannot hold a duplicate fd.
        ptr = libc.mmap(None, 8192, mmap.PROT_READ, flags, fd, 0)
        assert ptr != ctypes.c_void_p(-1).value
        fcntl.flock(fd, fcntl.LOCK_EX)
        lock(fd, SET, W, 0, 1)
        lock(fd, fcntl.F_SETLK, W, 1, 1)
        alias = os.dup(fd)
        busy(other)
        assert lock(other, GET, W, 0, 1)[0] == W
        assert lock(other, GET, W, 1, 1)[0] == W
        os.close(fd)
        # POSIX locks are released even though the duplicate remains open.
        assert lock(other, GET, W, 1, 1)[0] == U
        busy(other)
        assert lock(other, GET, W, 0, 1)[0] == W
        assert not select.select([watch], [], [], 0)[0]
        os.close(alias)
        if not maps_original:
            released(other, watch)
        for offset in (0, 4096):
            if maps_original:
                busy(other)
                assert lock(other, GET, W, 0, 1)[0] == W
            assert not select.select([watch], [], [], 0)[0]
            assert libc.munmap(ctypes.c_void_p(ptr + offset), 4096) == 0
        if maps_original:
            released(other, watch)
        assert not select.select([watch], [], [], 0)[0]
        os.close(watch)
        os.close(other)
    for name in (directory, '/etc'):
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY)
        other = os.open(name, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        busy(other)
        os.close(fd)
        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.close(other)
    fd = os.open(path, os.O_PATH)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as e:
        assert e.errno == errno.EBADF
    else:
        raise AssertionError('flock accepted O_PATH')
    os.close(fd)

# tmpfs maps the open file itself. OverlayFS maps its backing file,
# so the last descriptor can release the overlay locks before munmap.
with tempfile.TemporaryDirectory(dir='/dev/shm') as directory:
    check(directory, maps_original=True)
with tempfile.TemporaryDirectory(dir='/tmp') as directory:
    check(directory, maps_original=False)
print('mappings-ok')
"#;
    let script = [LOCKS, script].concat();
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", &script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"mappings-ok\n");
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

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn proc_locks_and_fdinfo_track_ranges_owners_and_release() -> anyhow::Result<()> {
    let script = r#"
path = '/tmp/lock-info'
fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
same = os.dup(fd)
other = os.open(path, os.O_RDWR)
st = os.fstat(fd)
# Linux reports the superblock device in /proc/locks. OverlayFS may
# return the backing layer's device instead when statting a file.
with open(f'/proc/self/fdinfo/{fd}') as info:
    mount_id = next(row.split()[1] for row in info if row.startswith('mnt_id:'))
with open('/proc/self/mountinfo') as info:
    mount = next(row for row in map(str.split, info) if row[0] == mount_id)
major, minor = map(int, mount[2].split(':'))
if mount[mount.index('-') + 1] != 'overlay':
    assert (major, minor) == (os.major(st.st_dev), os.minor(st.st_dev))
key = '%02x:%02x:%d' % (major, minor, st.st_ino)
pid = str(os.getpid())
def rows(stream):
    stream.seek(0)
    return sorted(tuple(line.split()[-7:]) for line in stream if key in line)
def by_fd(n):
    with open('/proc/self/fdinfo/%d' % n) as f:
        return rows(f)
with open('/proc/locks') as table:
    assert rows(table) == []
    lock(fd, fcntl.F_SETLK, W, 2, 3)
    lock(other, SET, R, 9, 0)
    fcntl.flock(fd, fcntl.LOCK_SH)
    posix = ('POSIX', 'ADVISORY', 'WRITE', pid, key, '2', '4')
    ofd = ('OFDLCK', 'ADVISORY', 'READ', '-1', key, '9', 'EOF')
    shared = ('FLOCK', 'ADVISORY', 'READ', pid, key, '0', 'EOF')
    assert rows(table) == [shared, ofd, posix], rows(table)
    assert by_fd(fd) == by_fd(same) == [shared, posix], by_fd(fd)
    assert by_fd(other) == [ofd], by_fd(other)
    os.close(same)
    assert rows(table) == [shared, ofd] and by_fd(fd) == [shared]
    fcntl.flock(fd, fcntl.LOCK_UN)
    assert rows(table) == [ofd]
    os.close(other)
    assert rows(table) == []
os.close(fd)
os.unlink(path)
"#;
    let script = [LOCKS, script].concat();
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", &script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}
