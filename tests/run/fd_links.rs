use std::io::{Seek as _, SeekFrom, Write as _};
use std::path::Path;

use super::{image, run, runner};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn fd_links_reopen_the_same_inode_with_an_independent_offset() -> anyhow::Result<()> {
    let script = r#"
import errno, os, stat
def rejected(name, flags, code):
    try:
        os.open(name, flags)
    except OSError as e:
        assert e.errno == code, (name, flags, e)
    else:
        raise AssertionError((name, flags))

assert os.readlink('/dev/fd') == '/proc/self/fd'
for i, name in enumerate(['stdin', 'stdout', 'stderr']):
    assert os.readlink('/dev/' + name) == '/proc/self/fd/' + str(i)
assert {'fd', 'stdin', 'stdout', 'stderr'} <= set(os.listdir('/dev'))

fd = os.open('/tmp/file', os.O_CREAT | os.O_RDWR, 0o600)
os.write(fd, b'original')
assert str(fd) in os.listdir('/dev/fd')
name = '/dev/fd/' + str(fd)
assert stat.S_ISLNK(os.lstat(name).st_mode)
assert os.readlink(name) == '/tmp/file'
assert os.path.samestat(os.stat(name), os.fstat(fd))
rejected(name, os.O_RDONLY | os.O_NOFOLLOW, errno.ELOOP)
rejected(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, errno.EEXIST)
rejected(name, os.O_RDONLY | os.O_DIRECTORY, errno.ENOTDIR)
link = os.open(name, os.O_PATH | os.O_NOFOLLOW)
assert stat.S_ISLNK(os.fstat(link).st_mode)
assert os.readlink('', dir_fd=link) == '/tmp/file'
os.close(link)
os.unlink('/tmp/file')
with open('/tmp/file', 'wb') as f:
    f.write(b'replacement')
other = os.open('/proc/self/fd/' + str(fd), os.O_RDONLY)
assert os.read(other, 8) == b'original'
assert os.lseek(fd, 0, os.SEEK_CUR) == 8
os.close(other)
other = os.open(name, os.O_WRONLY | os.O_TRUNC)
assert os.fstat(fd).st_size == 0
os.write(other, b'changed')
assert os.pread(fd, 7, 0) == b'changed'
assert open('/tmp/file', 'rb').read() == b'replacement'
os.close(other)
os.close(fd)
rejected(name, os.O_RDONLY, errno.ENOENT)

fd = os.open('/etc/passwd', os.O_PATH)
path = '/proc/%s/fd/%s' % (os.getpid(), fd)
with open(path, 'rb') as f:
    assert f.read() == open('/etc/passwd', 'rb').read() != b''
os.close(fd)
fd = os.memfd_create('anonymous')
os.write(fd, b'memfd')
with open('/proc/self/fd/' + str(fd), 'rb') as f:
    assert f.read() == b'memfd'
os.close(fd)
print('files-ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"files-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn fd_links_reopen_pipe_ends_with_independent_flags_and_permissions() -> anyhow::Result<()> {
    let script = r#"
import errno, os, stat
def path(fd):
    return '/proc/self/fd/' + str(fd)
r, w = os.pipe()
r2 = os.open(path(r), os.O_NONBLOCK | os.O_RDONLY)
assert os.get_blocking(r) and not os.get_blocking(r2)
assert os.path.samestat(os.fstat(r), os.fstat(r2))
os.set_blocking(r2, True)
os.write(w, b'data')
os.close(w)
r3 = os.open('/dev/fd/' + str(r), os.O_RDONLY)
os.close(r)
assert os.read(r2, 2) == b'da'
assert os.read(r3, 2) == b'ta'
assert os.read(r3, 1) == b''
os.close(r2)
os.close(r3)

r, w = os.pipe()
w2 = os.open(path(r), os.O_WRONLY)
os.close(w)
os.write(w2, b'x')
os.close(w2)
assert os.read(r, 2) == b'x'
assert os.read(r, 1) == b''
os.close(r)
r, w = os.pipe()
os.setuid(65534)
try:
    os.open(path(r), os.O_RDONLY)
except PermissionError as e:
    assert e.errno == errno.EACCES
else:
    raise AssertionError('unexpected access to root-owned pipe')
os.close(r)
os.close(w)
r, w = os.pipe()
assert os.fstat(r).st_uid == os.geteuid()
r2 = os.open(path(r), os.O_RDONLY)
os.close(r)
os.write(w, b'ok')
os.close(w)
assert os.read(r2, 2) == b'ok'
os.close(r2)
print('pipes-ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"pipes-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar with bash"]
fn bash_process_substitution_and_stdio_links() -> anyhow::Result<()> {
    let script = r#"
set -eu
cat <(printf "left\n") <(printf "right\n")
printf "stdin\n" | cat /dev/stdin
printf "stdout\n" >/dev/stdout
printf "stderr\n" >/dev/stderr
# Create the process substitution in this shell. In a pipeline the reader
# is a child of the pipeline stage, so the shell cannot wait for it.
exec {sink}> >(cat)
reader=$!
printf "tee\n" | tee "/dev/fd/$sink" >/dev/null
exec {sink}>&-
wait "$reader"
"#;
    let output = run(Path::new(&image()?), &["--", "bash", "-c", script], b"")?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"left\nright\nstdin\nstdout\ntee\n");
    assert_eq!(output.stderr, b"stderr\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn guest_streams_can_be_reopened_and_outlive_the_primary_command() -> anyhow::Result<()> {
    let script = r#"
import os, stat, time
for fd in (0, 1, 2):
    assert stat.S_ISFIFO(os.fstat(fd).st_mode)
with open('/dev/stdin', 'rb') as source:
    data = source.read()
assert data == b'payload'
if not os.fork():
    time.sleep(30)
    os.write(1, b'unexpected')
    os._exit(0)
for path in ('/dev/stdout', '/dev/stderr'):
    with open(path, 'wb') as out:
        out.write(data * 8192)
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"payload",
    )?;
    assert!(output.status.success(), "{}", output.status);
    let expected = b"payload".repeat(8192);
    assert!(
        output.stdout == expected,
        "stdout: {} bytes",
        output.stdout.len()
    );
    assert!(
        output.stderr == expected,
        "stderr: {} bytes",
        output.stderr.len()
    );
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn reopening_stdin_redirected_inside_linux_has_an_independent_offset() -> anyhow::Result<()> {
    let script = r#"
import os
assert os.fstat(0).st_size == 6
assert os.read(0, 1) == b'a'
with open('/dev/stdin', 'rb', buffering=0) as copy:
    assert copy.read(3) == b'abc'
assert os.read(0, 1) == b'b'
"#;
    let output = run(
        Path::new(&image()?),
        &[
            "--",
            "sh",
            "-ec",
            r#"printf abcdef >/tmp/input; exec python3 -S -c "$1" </tmp/input"#,
            "sh",
            script,
        ],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn reopened_stdin_keeps_the_original_redirected_file_position() -> anyhow::Result<()> {
    let mut input = tempfile::tempfile()?;
    input.write_all(b"abcdef")?;
    input.seek(SeekFrom::Start(2))?;
    let script = r#"
import os
assert os.fstat(0).st_size == 6
assert os.readlink('/proc/self/fd/0') == '/dev/stdin'
assert os.read(0, 1) == b'c'
fd = os.open('/dev/stdin', os.O_RDONLY)
assert os.readlink(f'/proc/self/fd/{fd}') == '/dev/stdin'
assert os.fstat(fd).st_size == 6
assert os.read(fd, 1) == b'a'
pid = os.fork()
if pid == 0:
    os._exit(0 if os.read(fd, 1) == b'b' else 1)
assert os.waitpid(pid, 0) == (pid, 0)
assert os.lseek(fd, 0, os.SEEK_CUR) == 2
assert os.lseek(0, 0, os.SEEK_CUR) == 3
os.close(fd)
"#;
    let output = runner()
        .arg(image()?)
        .args(["--", "python3", "-S", "-c", script])
        .stdin(input.try_clone()?)
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(input.stream_position()?, 3);
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn stream_inodes_survive_dup_fork_and_descriptor_reuse() -> anyhow::Result<()> {
    let script = r#"
import os, socket
def identity(fd, kind):
    st = os.fstat(fd)
    assert (st.st_uid, st.st_gid) == (1234, 5678)
    assert os.readlink(f'/proc/self/fd/{fd}') == f'{kind}:[{st.st_ino}]'
    return st.st_dev, st.st_ino

os.setgid(5678)
os.setuid(1234)
read, write = os.pipe()
original = identity(read, 'pipe')
assert identity(write, 'pipe') == original
os.close(read)
new_read, new_write = os.pipe()
assert new_read == read
assert identity(new_write, 'pipe') == identity(read, 'pipe') != original
assert identity(write, 'pipe') == original

first, other = socket.socketpair()
fd = first.fileno()
old = identity(fd, 'socket')
copy = first.dup()
first.close()
replacement, peer = socket.socketpair()
assert replacement.fileno() == fd
assert identity(copy.fileno(), 'socket') == old
assert len({old, identity(fd, 'socket'), identity(peer.fileno(), 'socket')}) == 3

pid = os.fork()
if not pid:
    assert identity(copy.fileno(), 'socket') == old
    assert identity(write, 'pipe') == original
    r, w = os.pipe()
    os.write(new_write, str(identity(r, 'pipe')).encode())
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
r, w = os.pipe()
assert str(identity(r, 'pipe')).encode() != os.read(new_read, 256)
print('streams-ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"streams-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}
