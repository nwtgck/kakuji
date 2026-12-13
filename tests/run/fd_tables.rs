use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn threads_unshare_descriptors_but_keep_open_file_descriptions() -> anyhow::Result<()> {
    let script = r#"
import ctypes as c, errno, fcntl, os, threading
libc = c.CDLL(None, use_errno=True)
UNSHARE, CLOEXEC, CLONE_FILES = 2, 4, 0x400
def call(number, *args):
    rc = libc.syscall(number, *args)
    return -c.get_errno() if rc < 0 else rc
def worker(action):
    done = []
    def run():
        action()
        done.append(True)
    t = threading.Thread(target=run)
    t.start()
    t.join()
    assert done
def closed(fd):
    try:
        os.fstat(fd)
    except OSError as e:
        assert e.errno == errno.EBADF
    else:
        raise AssertionError(fd)
def cloexec(task, fd):
    with open('/proc/%s/fdinfo/%d' % (task, fd)) as f:
        flags = next(int(s.split()[1], 8) for s in f if s.startswith('flags:'))
        return bool(flags & os.O_CLOEXEC)
fd = os.open('/tmp/table', os.O_CREAT | os.O_RDWR, 0o600)
os.set_inheritable(fd, True)
os.write(fd, b'abcdef')
os.lseek(fd, 0, 0)
peer = fcntl.fcntl(fd, fcntl.F_DUPFD, 100)
fcntl.lockf(fd, fcntl.LOCK_EX, 1)
def separate():
    assert call(436, peer, fd, UNSHARE) == -errno.EINVAL
    assert call(436, peer, peer, 0x40000000 | UNSHARE) == -errno.EINVAL
    assert call(436, peer, peer, UNSHARE | CLOEXEC) == 0
    assert not os.get_inheritable(peer)
    assert not cloexec('self', peer) and cloexec('thread-self', peer)
    os.close(fd)
    # Closing an alias in a different table cannot release the leader's lock.
    try:
        fcntl.lockf(peer, fcntl.LOCK_EX | fcntl.LOCK_NB, 1)
    except OSError as e:
        assert e.errno in (errno.EAGAIN, errno.EACCES)
    else:
        raise AssertionError('lost lock')
    assert os.read(peer, 2) == b'ab'
    os.set_blocking(peer, False)
    def nested():
        assert not os.get_inheritable(peer)
        os.set_inheritable(peer, True)
        assert call(436, peer, peer, UNSHARE) == 0
        closed(peer)
        assert str(peer) not in os.listdir('/proc/thread-self/fd')
        assert str(peer) in os.listdir('/proc/self/fd')
        assert os.readlink('/proc/self/fd/%d' % peer) == '/tmp/table'
    worker(nested)
    assert os.get_inheritable(peer)
    assert call(97, CLONE_FILES) == 0
    os.close(peer)
    os.dup2(os.open('/dev/null', os.O_RDONLY), peer)
    for task in ['thread-self', str(threading.get_native_id()), 'self/task/%d' % threading.get_native_id()]:
        assert os.readlink('/proc/%s/fd/%d' % (task, peer)) == '/dev/null'
    assert os.readlink('/proc/self/fd/%d' % peer) == '/tmp/table'
worker(separate)
assert os.get_inheritable(peer)
assert os.read(fd, 2) == b'cd' and not os.get_blocking(peer)
assert os.read(peer, 2) == b'ef'
def detach():
    assert call(97, CLONE_FILES) == 0
    assert call(436, peer, peer, 0) == 0
    closed(peer)
worker(detach)
assert os.get_inheritable(peer)
worker(lambda: os.close(peer))
closed(peer)
os.close(fd)
print('tables-ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"tables-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn clone_files_shares_descriptors_until_unshare_or_exec() -> anyhow::Result<()> {
    let script = r#"
import ctypes as c, errno, fcntl, os, signal
libc = c.CDLL(None, use_errno=True)
CLONE_FILES = 0x400
def clone():
    pid = libc.syscall(220, CLONE_FILES | signal.SIGCHLD, 0, 0, 0, 0)
    assert pid >= 0, c.get_errno()
    return pid
def closed(fd):
    try:
        os.fstat(fd)
    except OSError as e:
        assert e.errno == errno.EBADF
    else:
        raise AssertionError(fd)
fd = os.open('/tmp/test', os.O_RDWR | os.O_CREAT, 0o600)
os.write(fd, b'hello')
os.lseek(fd, 0, 0)
os.dup2(fd, 100)
assert fcntl.fcntl(fd, 1028) == fcntl.fcntl(100, 1028) == 1
other = os.open('/tmp/test', os.O_RDONLY)
assert fcntl.fcntl(other, 1028) == 0
assert fcntl.fcntl(fd, 1027, other) == 0
assert fcntl.fcntl(os.open('/tmp/test', os.O_PATH), 1028) == 0
os.close(other)
try:
    fcntl.fcntl(fd, 1027, other)
except OSError as e:
    assert e.errno == errno.EBADF
else:
    raise AssertionError('closed descriptor')
os.set_inheritable(fd, True)
pid = clone()
if not pid:
    assert os.read(100, 2) == b'he'
    os.dup2(fd, 101)
    os.set_inheritable(fd, False)
    os.close(100)
    r, w = os.pipe()
    os.dup2(r, 102)
    os.close(r)
    os.write(w, b'p')
    os.close(w)
    assert libc.syscall(436, 101, 101, 2) == 0
    closed(101)
    os.close(fd)
    os.close(102)
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
closed(100)
assert not os.get_inheritable(fd)
assert fcntl.fcntl(fd, 1027, 101) == 1
assert fcntl.fcntl(fd, 1027, 102) == 0
assert os.read(101, 3) == b'llo'
os.set_blocking(102, False)
assert os.read(102, 1) == b'p' and os.read(102, 1) == b''
pid = clone()
if not pid:
    os.execl('/bin/sh', 'sh', '-c', 'test ! -e /proc/self/fd/%d && test -e /proc/self/fd/101' % fd)
assert os.waitpid(pid, 0) == (pid, 0)
assert os.path.samestat(os.fstat(fd), os.fstat(101))
print('peer-ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"peer-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn a_private_file_table_outlives_its_creator_until_the_last_thread_exits() -> anyhow::Result<()> {
    let script = r#"
import ctypes as c, os, threading

libc = c.CDLL(None, use_errno=True)
created = threading.Event()
go = threading.Event()
reader, writer = os.pipe()
os.set_blocking(reader, False)
result = []

def survivor():
    created.set()
    assert go.wait(10)
    os.write(writer, b'alive')
    result.append(True)

other = threading.Thread(target=survivor)

def creator():
    assert libc.syscall(97, 0x400) == 0
    other.start()
    assert created.wait(10)

first = threading.Thread(target=creator)
first.start()
first.join()
os.close(writer)
try:
    os.read(reader, 1)
except BlockingIOError:
    pass
else:
    raise AssertionError('last writer dropped too early')
go.set()
other.join()
assert result == [True]
assert os.read(reader, 5) == b'alive' and os.read(reader, 1) == b''
print('handoff-ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"handoff-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}
