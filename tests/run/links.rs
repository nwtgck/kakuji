use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn path_descriptors_hold_links_without_opening_their_targets() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, fcntl, os, stat
libc = ctypes.CDLL(None, use_errno=True)

def fails(code, fn, *args):
    try:
        fn(*args)
    except OSError as exc:
        assert exc.errno == code, (fn, args, exc)
    else:
        raise AssertionError((fn, args))

os.chdir('/tmp')
os.symlink('missing', 'link')
fails(errno.ELOOP, os.open, 'link', os.O_RDONLY | os.O_NOFOLLOW)
flags = os.O_PATH | os.O_NOFOLLOW
fails(errno.ENOTDIR, os.open, 'link', flags | os.O_DIRECTORY)
fd = os.open('link', flags)
assert stat.S_ISLNK(os.fstat(fd).st_mode)
assert fcntl.fcntl(fd, fcntl.F_GETFL) == flags
os.unlink('link')
os.symlink('replacement', 'link')
assert os.readlink('', dir_fd=fd) == 'missing'
assert os.readlink('link') == 'replacement'
# AArch64 fchmodat2 with AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW.
assert libc.syscall(452, fd, b'', 0o600, 0x1100) == -1
assert ctypes.get_errno() == errno.EOPNOTSUPP
with open('regular', 'w') as f:
    f.write('data')
for handle in (fd, os.open('regular', os.O_PATH), os.open('/etc/passwd', os.O_PATH)):
    fails(errno.EBADF, os.read, handle, 1)
    fails(errno.EBADF, os.write, handle, b'x')
    fails(errno.EBADF, os.lseek, handle, 0, 0)
    fails(errno.EBADF, os.fchmod, handle, 0o600)
    fails(errno.EBADF, os.fsync, handle)
    fails(errno.EBADF, fcntl.fcntl, handle, fcntl.F_SETFL, 0)
    os.close(handle)
os.mkfifo('fifo')
os.close(os.open('fifo', os.O_PATH))
assert open('regular').read() == 'data'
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
fn hard_links_share_metadata_and_contents_but_keep_distinct_names() -> anyhow::Result<()> {
    let script = r#"
import os, errno, stat

def expect(code, *args, **kwargs):
    try:
        os.link(*args, **kwargs)
    except OSError as e:
        assert e.errno == code, (code, e)
    else:
        raise AssertionError(args)

def path(fd):
    return os.readlink(f"/proc/self/fd/{fd}")

os.mkdir('/tmp/src')
os.mkdir('/tmp/dst')
src = os.open('/tmp/src', os.O_DIRECTORY)
dst = os.open('/tmp/dst', os.O_DIRECTORY)
a = os.open('a', os.O_CREAT | os.O_RDWR, 0o600, dir_fd=src)
os.write(a, b'abc')
os.link('a', 'b', src_dir_fd=src, dst_dir_fd=dst)
b = os.open('b', os.O_RDWR, dir_fd=dst)
assert os.fstat(a).st_ino == os.fstat(b).st_ino
assert os.fstat(a).st_nlink == os.fstat(b).st_nlink == 2
os.rename('a', 'b', src_dir_fd=src, dst_dir_fd=dst)
assert os.stat('a', dir_fd=src).st_nlink == 2
os.pwrite(b, b'X', 1)
assert os.pread(a, 3, 0) == b'aXc'
os.fchmod(b, 0o640)
assert stat.S_IMODE(os.fstat(a).st_mode) == 0o640
os.setxattr('/tmp/src/a', 'user.x', b'v')
assert os.getxattr('/tmp/dst/b', 'user.x') == b'v'
os.symlink('a', 's', dir_fd=src)
os.link('s', 'sx', src_dir_fd=src, dst_dir_fd=dst, follow_symlinks=False)
assert os.readlink('/tmp/dst/sx') == 'a'
assert os.lstat('/tmp/src/s').st_nlink == 2
os.link('s', 'x', src_dir_fd=src, dst_dir_fd=dst, follow_symlinks=True)
assert os.lstat('/tmp/dst/x').st_ino == os.fstat(a).st_ino
assert os.fstat(b).st_nlink == 3
expect(errno.EEXIST, '/tmp/src/a', '/tmp/dst/b')
expect(errno.EPERM, '/tmp/src', '/tmp/subdir')
expect(errno.EXDEV, '/tmp/src/a', '/dev/shm/cross')
expect(errno.ENOENT, '/tmp/missing', '/tmp/dst/missing')
expect(errno.EBADF, 'a', '/tmp/bad', src_dir_fd=4000)
os.rename('/tmp/src', '/tmp/moved')
assert path(a) == '/tmp/moved/a', path(a)
os.unlink('a', dir_fd=src)
assert path(a) == '/tmp/moved/a (deleted)', path(a)
assert path(b) == '/tmp/dst/b', path(b)
os.unlink('/tmp/dst/x')
assert os.fstat(a).st_nlink == 1
os.unlink('/tmp/dst/b')
assert os.fstat(b).st_nlink == 0
assert os.pread(a, 3, 0) == b'aXc'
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
fn inotify_reports_the_link_used_for_each_write() -> anyhow::Result<()> {
    let script = r#"
import ctypes, os, struct
libc = ctypes.CDLL(None)
fd = libc.inotify_init1(os.O_NONBLOCK)
modify, create, delete, excl_unlink = 2, 256, 512, 0x04000000
wd = libc.inotify_add_watch(fd, b'/tmp', modify | create | delete | excl_unlink)
assert wd > 0
a = os.open('/tmp/a', os.O_CREAT | os.O_WRONLY)
os.link('/tmp/a', '/tmp/b')
b = os.open('/tmp/b', os.O_WRONLY)
os.write(a, b'a')
os.write(b, b'b')
os.unlink('/tmp/a')
os.write(a, b'c')
os.write(b, b'd')
events = []
data = os.read(fd, 4096)
while data:
    watch, mask, _, size = struct.unpack_from('iIII', data)
    assert watch == wd
    events.append((mask, data[16:16+size].rstrip(b'\0')))
    data = data[16+size:]
assert events == [(create, b'a'), (create, b'b'), (modify, b'a'), (modify, b'b'),
                  (delete, b'a'), (modify, b'b')], events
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
fn unnamed_files_can_be_published_unless_exclusive_or_unlinked() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os
libc = ctypes.CDLL(None, use_errno=True)
def publish(fd, name, error=0):
    result = libc.linkat(fd, b'', -100, name, 0x1000)
    if error:
        assert result == -1 and ctypes.get_errno() == error, (result, ctypes.get_errno())
    else:
        assert result == 0, ctypes.get_errno()
fd = os.open('/tmp', os.O_TMPFILE | os.O_RDWR, 0o600)
assert os.fstat(fd).st_nlink == 0
assert os.readlink(f'/proc/self/fd/{fd}').endswith(' (deleted)')
os.write(fd, b'work')
publish(fd, b'/tmp/published')
publish(fd, b'/tmp/published', errno.EEXIST)
assert os.fstat(fd).st_nlink == 1
assert open('/tmp/published', 'rb').read() == b'work'
assert libc.linkat(-100, f'/proc/self/fd/{fd}'.encode(), -100, b'/tmp/alias', 0x400) == 0
os.unlink('/tmp/published')
assert os.fstat(fd).st_nlink == 1
os.unlink('/tmp/alias')
assert os.fstat(fd).st_nlink == 0
publish(fd, b'/tmp/again', errno.ENOENT)
exclusive = os.open('/tmp', os.O_TMPFILE | os.O_RDWR | os.O_EXCL, 0o600)
publish(exclusive, b'/tmp/exclusive', errno.ENOENT)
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
fn short_relative_paths_work_below_path_max() -> anyhow::Result<()> {
    let script = r#"
import errno, os
os.mkdir('/tmp/tree')
os.chdir('/tmp/tree')
part = 'x' * 211
for _ in range(21):
    os.mkdir(part)
    os.chdir(part)
p = '/tmp/tree' + ('/' + part) * 21
assert os.getcwd() == p
directory = os.open('.', os.O_DIRECTORY)
os.chdir('..')
fd = os.open('a', os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=directory)
os.write(fd, b'a')
os.rename('/tmp/tree', '/tmp/new')
os.fchdir(directory)
assert os.getcwd() == p.replace('/tree', '/new')
assert open('a', 'rb').read() == b'a'
try:
    os.stat(os.getcwd() + '/a')
except OSError as e:
    assert e.errno == errno.ENAMETOOLONG, e
else:
    raise AssertionError('guest-supplied pathname longer than PATH_MAX')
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
fn direct_file_attribute_calls_reject_at_fdcwd() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, stat
libc = ctypes.CDLL(None, use_errno=True)
os.mkdir('/tmp/attributes', 0o700)
os.chdir('/tmp/attributes')
for call, args in [(libc.fchmod, (0o750,)), (libc.fchown, (-1, -1))]:
    assert call(-100, *args) == -1
    assert ctypes.get_errno() == errno.EBADF
    assert stat.S_IMODE(os.stat('.').st_mode) == 0o700
# AT_FDCWD still selects the working directory with AT_EMPTY_PATH.
assert libc.syscall(452, -100, b'', 0o750, 0x1000) == 0
assert stat.S_IMODE(os.stat('.').st_mode) == 0o750
assert libc.fchownat(-100, b'', -1, -1, 0x1000) == 0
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
fn inotify_distinguishes_fifo_io_from_directory_events() -> anyhow::Result<()> {
    let script = r#"
import ctypes, os, struct
libc = ctypes.CDLL(None)
os.chdir('/tmp')
os.mkfifo('src')
os.mkfifo('dst')
watch = libc.inotify_init1(os.O_NONBLOCK)
access, modify, close_write, close_read, opened, directory = 1, 2, 8, 16, 32, 0x40000000
src, dst, parent = (libc.inotify_add_watch(watch, name, 0x3b)
                    for name in (b'src', b'dst', b'.'))
assert min(src, dst, parent) > 0

def expect(*expected):
    try:
        data = os.read(watch, 4096)
    except BlockingIOError:
        data = b''
    events = []
    while data:
        wd, mask, _, n = struct.unpack_from('iIII', data)
        events.append((wd, mask, data[16:16+n].rstrip(b'\0')))
        data = data[16+n:]
    assert events == list(expected), events

a = os.open('src', os.O_RDWR | os.O_NONBLOCK)
b = os.open('dst', os.O_RDWR | os.O_NONBLOCK)
expect((parent, opened, b'src'), (src, opened, b''),
       (parent, opened, b'dst'), (dst, opened, b''))
alias = os.dup(a)
os.close(alias)
assert os.write(a, b'') == 0
expect()
assert os.write(a, b'ab') == 2
expect((src, modify, b''))
assert libc.tee(a, b, 1, 0) == 1
expect((src, access, b''), (dst, modify, b''))
assert os.splice(a, b, 1) == 1
expect((dst, modify, b''), (src, access, b''))
assert os.read(a, 1) == b'b' and os.read(b, 2) == b'aa'
expect((src, access, b''), (dst, access, b''))
os.close(a)
os.close(b)
expect((parent, close_write, b'src'), (src, close_write, b''),
       (parent, close_write, b'dst'), (dst, close_write, b''))
os.listdir('.')
expect((parent, directory | opened, b''), (parent, directory | access, b''),
       (parent, directory | close_read, b''))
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
