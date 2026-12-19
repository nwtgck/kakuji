use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn file_copies_preserve_offsets_and_enforce_linux_limits() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes, errno, os, resource, signal

def fails(error, call, *args):
    try:
        call(*args)
    except OSError as e:
        assert e.errno == error, (e, error, call)
    else:
        raise AssertionError((error, call, args))

def tell(fd):
    return os.lseek(fd, 0, os.SEEK_CUR)

src = os.open('/tmp/src', os.O_CREAT | os.O_RDWR)
dst = os.open('/tmp/dst', os.O_CREAT | os.O_RDWR)
data = bytes(range(251)) * 199
assert os.write(src, data) == len(data)
copy = os.copy_file_range
assert copy(src, dst, 50000, 7, 3) == len(data)-7
assert os.pread(dst, 50000, 0) == bytes(3) + data[7:]
assert (tell(src), tell(dst)) == (len(data), 0)
assert copy(src, dst, 1) == 0
assert copy(src, dst, 1, 0, 0) == 1

# Separate open file descriptions can still refer to the same inode.
another = os.open('/tmp/src', os.O_RDWR)
fails(errno.EINVAL, copy, src, another, 10, 0, 2)
assert copy(src, another, 5, 0, 5) == 5
assert os.pread(another, 10, 0) == data[:5]*2
append = os.open('/tmp/dst', os.O_WRONLY | os.O_APPEND)
fails(errno.EBADF, copy, src, append, 5, 0, 0)
fails(errno.EINVAL, os.sendfile, append, src, 0, 2)
fails(errno.EBADF, copy, -1, dst, 3)
fails(errno.EBADF, os.sendfile, dst, -1, 0, 3)
fails(errno.EINVAL, os.sendfile, dst, src, -1, 3)
os.lseek(src, 500, os.SEEK_SET)
assert copy(src, dst, 18000) == 18000
assert (tell(src), tell(dst)) == (18500, 18000)
assert os.pread(dst, 18000, 0) == data[500:18500]
assert os.sendfile(dst, src, 600, 8) == 8
assert os.pread(dst, 8, 18000) == data[600:608]
assert (tell(src), tell(dst)) == (18500, 18008)

# The parent must observe both positions advanced by its child.
pid = os.fork()
if pid == 0:
    os._exit(0 if os.sendfile(dst, src, None, 4) == 4 and copy(src, dst, 3) == 3 else 1)
assert os.waitpid(pid, 0)[1] == 0
assert (tell(src), tell(dst)) == (18507, 18015), (tell(src), tell(dst))
assert os.pread(dst, 7, 18008) == data[18500:18507]

libc = ctypes.CDLL(None, use_errno=True)
assert libc.copy_file_range(src, 0, dst, 0, 4, 1) == -1 and ctypes.get_errno() == errno.EINVAL
assert libc.copy_file_range(src, 1, dst, 0, 4, 0) == -1 and ctypes.get_errno() == errno.EFAULT
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_FSIZE, (32, 32))
assert copy(src, dst, 7, 0, 30) == 2
fails(errno.EFBIG, copy, src, dst, 8, 0, 32)
fails(errno.EFBIG, os.sendfile, dst, src, 0, 6)
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn sendfile_and_splice_preserve_bytes_across_pipes_and_sockets() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import errno, os, socket

def fails(error, call, *args):
    try:
        call(*args)
    except OSError as e:
        assert e.errno == error, (e, error, call)
    else:
        raise AssertionError((error, call, args))

src = os.open('/tmp/src', os.O_CREAT | os.O_RDWR)
dst = os.open('/tmp/dst', os.O_CREAT | os.O_RDWR)
data = bytes(range(251)) * 1024
assert os.write(src, data) == len(data)
os.lseek(src, 0, os.SEEK_SET)
a, b = socket.socketpair()
assert os.sendfile(a.fileno(), src, 4, 5) == 5
assert b.recv(10) == data[4:9]

# The pipe fills partway through the transfer.
r, w = os.pipe2(os.O_NONBLOCK)
n = os.sendfile(w, src, None, len(data))
assert 0 < n < len(data)
fails(errno.EAGAIN, os.sendfile, w, src, None, 4096)
assert os.lseek(src, 0, os.SEEK_CUR) == n
assert os.read(r, n) == data[:n]

splice = os.splice
fails(errno.EINVAL, splice, src, dst, 5)
fails(errno.ESPIPE, splice, src, w, 3, None, 0)
fails(errno.ESPIPE, splice, r, dst, 3, 0)
fails(errno.EINVAL, splice, r, w, 3)
fails(errno.EAGAIN, splice, r, dst, 5)
assert splice(src, w, 10, 42) == 10
assert os.lseek(src, 0, os.SEEK_CUR) == n
assert splice(r, dst, 4, None, 10) == 4
assert os.lseek(dst, 0, os.SEEK_CUR) == 0
assert os.pread(dst, 4, 10) == data[42:46]
r2, w2 = os.pipe()
assert splice(r, w2, 2) == 2
assert os.read(r2, 2) == data[46:48]
assert splice(r, a.fileno(), 4) == 4
assert b.recv(10) == data[48:52]
a.sendall(b'hello')
assert splice(b.fileno(), w, 5) == 5
assert splice(r, dst, 9) == 5
assert os.pread(dst, 5, 0) == b'hello'
os.close(w)
assert splice(r, dst, 1) == 0
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn file_advice_checks_ranges_and_descriptor_types() -> anyhow::Result<()> {
    let script = r#"
import errno, os
def fail(code, fd, offset, length, hint):
    try:
        os.posix_fadvise(fd, offset, length, hint)
    except OSError as e:
        assert e.errno == code, (code, e)
    else:
        raise AssertionError((fd, offset, length, hint))
fd = os.open('/tmp/a', os.O_CREAT | os.O_RDWR)
os.write(fd, b'abc')
for hint in (os.POSIX_FADV_NORMAL, os.POSIX_FADV_RANDOM, os.POSIX_FADV_SEQUENTIAL,
             os.POSIX_FADV_WILLNEED, os.POSIX_FADV_DONTNEED, os.POSIX_FADV_NOREUSE):
    os.posix_fadvise(fd, 0, 0, hint)
assert os.lseek(fd, 0, os.SEEK_CUR) == 3
assert os.pread(fd, 3, 0) == b'abc'
fail(errno.EBADF, -1, 0, 0, 0)
fail(errno.ESPIPE, os.pipe()[0], 0, 0, 0)
fail(errno.EINVAL, fd, 0, 0, 6)
fail(errno.EINVAL, fd, 0, -1, 0)
fail(errno.EINVAL, fd, -1, 0, 0)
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
