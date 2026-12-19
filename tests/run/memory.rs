use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn arm64_writable_pages_allow_reads_before_and_after_faults() -> anyhow::Result<()> {
    let script = r#"
import ctypes as c, errno, mmap, os
libc = c.CDLL(None, use_errno=True)
libc.mmap.restype = c.c_void_p
page = mmap.PAGESIZE
fd = os.memfd_create('access')
assert os.write(fd, b'x' * (2 * page)) == 2 * page
r, w = os.pipe()
for source in (-1, fd):
    flags = mmap.MAP_PRIVATE | (mmap.MAP_ANONYMOUS if source < 0 else 0)
    address = libc.mmap(None, 2 * page, mmap.PROT_WRITE, flags, source, 0)
    assert address != c.c_void_p(-1).value
    ptr = c.c_void_p(address)
    first = c.c_ubyte.from_address(address)
    expected = 0 if source < 0 else ord('x')
    assert first.value == expected
    assert libc.write(w, c.c_void_p(address + page), 1) == 1
    assert os.read(r, 1) == bytes([expected])
    assert libc.mprotect(ptr, page, 0) == 0
    assert libc.write(w, ptr, 1) == -1 and c.get_errno() == errno.EFAULT
    assert libc.mprotect(ptr, page, mmap.PROT_WRITE) == 0
    assert first.value == expected
    first.value = 42
    assert first.value == 42 and os.pread(fd, 1, 0) == b'x'
    assert libc.munmap(ptr, 2 * page) == 0
for f in (r, w, fd):
    os.close(f)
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
fn guest_mremap_moves_private_pages_and_preserves_shared_offsets() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes as c, errno, mmap, os
libc = c.CDLL(None, use_errno=True)
page = mmap.PAGESIZE
failed = c.c_void_p(-1).value
libc.mmap.restype = libc.mremap.restype = c.c_void_p
libc.mmap.argtypes = [c.c_void_p, c.c_size_t, c.c_int, c.c_int, c.c_int, c.c_long]
libc.mremap.argtypes = [c.c_void_p, c.c_size_t, c.c_size_t, c.c_ulong, c.c_void_p]
libc.munmap.argtypes = [c.c_void_p, c.c_size_t]
libc.mprotect.argtypes = [c.c_void_p, c.c_size_t, c.c_int]
MAYMOVE, FIXED, DONTUNMAP = 1, 2, 4

def allocate(count, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, fd=-1, offset=0):
    ptr = libc.mmap(None, count * page, 3, flags, fd, offset)
    assert ptr not in (None, failed), c.get_errno()
    return ptr

def remap(ptr, old, new, flags, target=0, error=None):
    result = libc.mremap(ptr, old, new, flags, target)
    if error is not None:
        assert result == failed and c.get_errno() == error, (result, c.get_errno())
    else:
        assert result not in (None, failed), c.get_errno()
    return result

def byte(ptr, i=0):
    return c.c_ubyte.from_address(ptr + i * page)

a = allocate(4)
byte(a).value, byte(a, 1).value, byte(a, 3).value = 123, 42, 12
remap(a + 1, page, page, 0, error=errno.EINVAL)
remap(a, 0, page, MAYMOVE, error=errno.EINVAL)
remap(a, page, 2 * page, 0, error=errno.ENOMEM)
remap(a, page, page, MAYMOVE | FIXED, a, errno.EINVAL)
assert remap(a, 4 * page, page + 1, 0) == a
assert remap(a, 2 * page, 4 * page, 0) == a
assert [byte(a, i).value for i in range(4)] == [123, 42, 0, 0]
b = remap(a, 4 * page, 4 * page, MAYMOVE | DONTUNMAP)
assert byte(b).value == 123 and byte(a).value == 0

# Moving across a hole leaves the corresponding target page alone.
byte(a, 1).value = 22
byte(b, 2).value = 33
assert libc.munmap(b + page, page) == 0
assert libc.mprotect(b + 2 * page, page, mmap.PROT_READ) == 0
pid = os.fork()
if pid == 0:
    assert remap(b, 4 * page, 4 * page, MAYMOVE | FIXED, a) == a
    assert [byte(a, i).value for i in range(4)] == [123, 22, 33, 0]
    byte(a).value = 19
    os._exit(0)
assert os.waitpid(pid, 0)[1] == 0
assert byte(b).value == 123 and byte(a).value == 0

# A zero old length aliases a shared mapping at its actual file offset.
fd = os.memfd_create('remap')
os.ftruncate(fd, 5 * page)
shared = allocate(2, mmap.MAP_SHARED, fd, page)
alias = remap(shared + page, 0, 2 * page, MAYMOVE)
byte(alias).value = 88
assert byte(shared, 1).value == 88 and os.pread(fd, 1, 2 * page) == b'X'
private = allocate(2, mmap.MAP_PRIVATE, fd, page)
byte(private, 1).value = 99
byte(alias, 1).value = 70
assert remap(private + page, page, 2 * page, MAYMOVE | FIXED, a) == a
assert byte(a).value == 99 and byte(a, 1).value == 70 and byte(alias).value == 88
with mmap.mmap(fd, 5 * page) as m:
    m[0] = 97
    m.resize(19 * page)
    assert len(m) == 19 * page and m[0] == 97 and m[2 * page] == 88 and m[18 * page] == 0
    m.resize(123)
    assert m[0] == 97 and os.fstat(fd).st_size == 123
os.close(fd)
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
fn guest_proc_memory_tracks_mappings_and_resident_pages() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes, mmap, os, resource, threading
page = mmap.PAGESIZE

def read(name):
    with open('/proc/' + name, 'rb') as f:
        return f.read()

def stat(directory):
    record = read(directory + '/stat')
    pid, tail = record.split(b' (', 1)
    name, tail = tail.rsplit(b') ', 1)
    state, *fields = tail.split()
    # /proc/self/stat describes the thread group leader, which may be
    # sleeping in join() while a worker reads it.
    other_thread = directory == 'self' and threading.get_native_id() != os.getpid()
    assert len(fields) == 49, record
    assert state == b'R' or (other_thread and state == b'S'), record
    return [None, int(pid), name, state, *map(int, fields)]

def statm():
    values = list(map(int, read('self/statm').split()))
    assert len(values) == 7
    total, rss, shared, text, _, data, _ = values
    assert total >= rss >= shared > 0 and total >= data > 0 and text > 0, values
    return total, rss

def status():
    values = dict(line.split(b':', 1) for line in read('self/status').splitlines())
    assert int(values[b'Pid']) == int(values[b'Tgid']) == os.getpid()
    assert int(values[b'PPid']) == os.getppid()
    assert int(values[b'Threads']) == 1
    return {k: int(values[k].split()[0]) for k in (b'VmRSS', b'VmHWM', b'VmSize')}

name = b'proc ) \xff'
assert ctypes.CDLL(None).prctl(15, name, 0, 0, 0) == 0
resource.setrlimit(resource.RLIMIT_RSS, (12345678, resource.RLIM_INFINITY))
s = stat('self')
assert s[1:3] == [os.getpid(), name] and s[4:7] == [os.getppid(), os.getpgrp(), os.getsid(0)], s
assert s[20] == 1 and s[25] == 12345678, s
assert s[27] > s[26] > 0 and s[28] > 0 and s[49] > s[48] > 0, s
assert s[51] >= s[50] >= s[49], s
assert stat('thread-self')[1] == os.getpid()
seen = []
def worker():
    ss = stat('thread-self')
    seen.append((ss[1] == threading.get_native_id(), ss[20], stat('self')[2]))

t = threading.Thread(target=worker)
t.start()
t.join()
assert seen == [(True, 2, name)], seen
status()
statm()
total, rss = statm()
n = 1024
with mmap.mmap(-1, page * n, flags=mmap.MAP_PRIVATE) as m:
    reserved, untouched = statm()
    assert reserved >= total + n and untouched < rss + n // 4, (total, rss, reserved, untouched)
    for i in range(n):
        m[i * page] = 1
    active, used = statm()
    assert used >= rss + n, (used, rss)
    s = stat('self')
    v = status()
    assert abs(s[23] - active * page) < 64 * page and abs(s[24] - used) < 64, s
    assert abs(v[b'VmRSS'] * 1024 - used * page) < 64 * page, v
    assert v[b'VmHWM'] >= v[b'VmRSS'] and v[b'VmSize'] >= v[b'VmRSS']
after, freed = statm()
assert after < active and freed < used - n // 2, (after, freed, active, used)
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
fn guest_proc_memory_lists_only_live_guest_processes() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes, fcntl, os, signal

def read(path):
    with open(path, 'rb') as f:
        return f.read()

def children():
    return {int(x) for x in os.listdir('/proc') if x.isdecimal()}

def child(name):
    r, w = os.pipe()
    pid = os.fork()
    if not pid:
        os.close(r)
        assert ctypes.CDLL(None).prctl(15, name, 0, 0, 0) == 0
        # The parent must have its own name and its own descriptor table.
        assert read(f'/proc/{os.getppid()}/comm') == b'python3\n'
        child_fd = fcntl.fcntl(w, fcntl.F_DUPFD, 100)
        assert not os.path.exists(f'/proc/{os.getppid()}/fd/{child_fd}')
        assert os.path.exists(f'/proc/{os.getppid()}/fd/{r}')
        assert not os.path.exists(f'/proc/self/fd/{r}')
        os.write(w, b'!')
        os.close(w)
        os.kill(os.getpid(), signal.SIGSTOP)
        os._exit(0)
    os.close(w)
    assert os.read(r, 1) == b'!'
    os.close(r)
    stopped, status = os.waitpid(pid, os.WUNTRACED)
    assert stopped == pid and os.WIFSTOPPED(status)
    return pid

original = children()
assert os.getpid() in original and os.getppid() in original
previous = None
for name in [b'first ) worker', b'second']:
    pid = child(name)
    base = f'/proc/{pid}'
    if previous:
        assert not os.path.exists(previous + '/stat')
    assert children() == original | {pid}
    assert read(base + '/comm') == name + b'\n'
    entries = set(os.listdir(base))
    assert {'comm', 'stat', 'statm', 'status'} <= entries
    assert {'fd', 'fdinfo', 'task'} <= entries
    assert os.listdir(base + '/task') == [str(pid)]
    assert read(f'{base}/task/{pid}/comm') == name + b'\n'
    s = read(base + '/stat')
    assert s.startswith(str(pid).encode() + b' (' + name + b') T '), s
    fields = [None, None, None, *s.rsplit(b') ', 1)[1].split()]
    assert len(fields) == 53 and int(fields[4]) == os.getpid(), fields
    assert int(fields[23]) > 0 and int(fields[24]) > 0
    # The parent may read its dumpable child's address ranges. Linux
    # masks these fields only when the reader lacks permission.
    code, end_code, stack = map(int, fields[26:29])
    data, end_data, brk, args, end_args, env, end_env = map(int, fields[45:52])
    assert 0 < code < end_code and stack > 0
    assert 0 < data <= end_data <= brk
    assert 0 < args < end_args <= env <= end_env
    assert len(read(base + '/statm').split()) == 7
    info = dict(line.split(b':', 1) for line in read(base + '/status').splitlines())
    assert int(info[b'Pid']) == pid and int(info[b'PPid']) == os.getpid()
    assert info[b'State'].strip().startswith(b'T')
    assert '100' in os.listdir(base + '/fd') and '100' in os.listdir(base + '/fdinfo')
    assert os.readlink(base + '/fd/100').startswith('pipe:[')
    assert not os.path.lexists('/proc/self/fd/100')
    assert not os.path.exists(base + '/task/' + str(os.getpid()) + '/comm')
    os.kill(pid, signal.SIGCONT)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert children() == original and not os.path.exists(base)
    previous = base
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
#[ignore = "requires a linux/arm64 Python image tar with Python 3.13 or later"]
fn guest_msync_checks_the_full_range_and_preserves_mapping_semantics() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes as c, errno, mmap, os
libc = c.CDLL(None, use_errno=True)
libc.msync.argtypes = [c.c_void_p, c.c_size_t, c.c_int]
libc.munmap.argtypes = [c.c_void_p, c.c_size_t]
libc.mprotect.argtypes = [c.c_void_p, c.c_size_t, c.c_int]
page = mmap.PAGESIZE
ASYNC, INVALIDATE, SYNC = 1, 2, 4

def address(m):
    return c.addressof(c.c_char.from_buffer(m))

def sync(start, size, flags, expected=0):
    c.set_errno(0)
    result = libc.msync(start, size, flags)
    if expected:
        assert result == -1 and c.get_errno() == expected, (flags, result, c.get_errno())
    else:
        assert result == 0, (flags, result, c.get_errno())

path = '/tmp/sync'
fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
os.ftruncate(fd, 5 * page)
with mmap.mmap(fd, 4 * page, offset=page, trackfd=False) as m:
    os.close(fd)
    m[0:3] = b'abc'
    m[page:page + 3] = b'xyz'
    m.flush(page, 3)
    p = address(m)
    sync(p, 0, SYNC)
    sync(p + 1, 0, SYNC, errno.EINVAL)
    sync(p, 1, ASYNC | SYNC, errno.EINVAL)
    sync(p, 1, 8, errno.EINVAL)
    sync(p, c.c_size_t(-page).value, SYNC, errno.ENOMEM)
    # Linux rounds SIZE_MAX to zero before checking start + length.
    sync(p, c.c_size_t(-1).value, SYNC)
    assert libc.mprotect(p + page, page, mmap.PROT_READ) == 0
    for flags in (0, ASYNC, SYNC, INVALIDATE, ASYNC | INVALIDATE, SYNC | INVALIDATE):
        sync(p, 3 * page + 1, flags)
    assert libc.munmap(p + 2 * page, page) == 0
    for flags in (0, ASYNC, SYNC, SYNC | INVALIDATE):
        sync(p, 4 * page, flags, errno.ENOMEM)
    sync(p + 3 * page, 1, SYNC)
fd = os.open(path, os.O_RDWR)
assert os.pread(fd, 3, page) == b'abc' and os.pread(fd, 3, 2 * page) == b'xyz'
with mmap.mmap(fd, page, flags=mmap.MAP_PRIVATE, offset=page) as m:
    m[0] = 1
    m.flush()
    assert m[0] == 1 and os.pread(fd, 3, page) == b'abc'
os.close(fd)
os.unlink(path)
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
fn file_pages_follow_writes_until_private_and_fault_after_truncate() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import errno, mmap, os, signal
page = mmap.PAGESIZE
fd = os.open('/tmp/mapped-file', os.O_RDWR | os.O_CREAT, 0o600)
os.unlink('/tmp/mapped-file')
assert os.write(fd, b'A' * (3 * page)) == 3 * page
private = mmap.mmap(fd, 2 * page, flags=mmap.MAP_PRIVATE, offset=page)
shared = mmap.mmap(fd, 2 * page, flags=mmap.MAP_SHARED, offset=page)
assert private[0] == shared[0] == 65
os.pwrite(fd, b'B', page)
assert private[0] == shared[0] == 66
shared[0] = 67
assert private[0] == 67
private[0] = 68
assert shared[0] == 67
shared[0] = 69
assert private[0] == 68 and shared[0] == 69
assert private[page] == shared[page] == 65
assert os.preadv(fd, [memoryview(private)[page:page+1]], page) == 1
assert private[page] == 69 and shared[page] == 65

child = os.fork()
if not child:
    os.ftruncate(fd, 2 * page)
    os.ftruncate(fd, 3 * page)
    os._exit(0 if private[page] == shared[page] == 0 else 92)
assert os.waitpid(child, 0) == (child, 0)
assert private[0] == 68 and shared[0] == 69
assert private[page] == shared[page] == 0

clean = mmap.mmap(fd, page, flags=mmap.MAP_PRIVATE, offset=page)
assert clean[5] == 65
os.ftruncate(fd, page + 1)
assert private[5] == 65 and shared[5] == clean[5] == 0
for view in (private, shared):
    child = os.fork()
    if not child:
        view[page]
        os._exit(93)
    _, status = os.waitpid(child, 0)
    assert os.waitstatus_to_exitcode(status) == -signal.SIGBUS, status

r,w = os.pipe()
try:
    os.write(w, memoryview(private)[page:page+1])
except OSError as exc:
    assert exc.errno == errno.EFAULT, exc
else:
    raise AssertionError('copy beyond EOF succeeded')
os.close(r)
os.close(w)
for view in (private, shared, clean):
    view.close()
os.close(fd)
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
#[ignore = "requires a linux/arm64 Python image tar with glibc"]
fn readahead_advice_checks_mappings_without_discarding_data() -> anyhow::Result<()> {
    let image = image()?;
    let script = r#"
import ctypes as c, errno, mmap
libc = c.CDLL(None, use_errno=True)
page = mmap.PAGESIZE
m = mmap.mmap(-1, 3 * page, flags=mmap.MAP_PRIVATE)
base = c.addressof(c.c_char.from_buffer(m))
libc.madvise.argtypes = [c.c_void_p, c.c_size_t, c.c_int]
assert libc.munmap(c.c_void_p(base + page), page) == 0
m[0], m[2 * page] = 17, 42
for advice in (mmap.MADV_NORMAL, mmap.MADV_RANDOM, mmap.MADV_SEQUENTIAL, mmap.MADV_WILLNEED):
    assert libc.madvise(base, 1, advice) == 0
    assert libc.madvise(base + page, 0, advice) == 0
    assert libc.madvise(base + 1, 0, advice) == -1 and c.get_errno() == errno.EINVAL
    assert libc.madvise(base + 1, 1, advice) == -1 and c.get_errno() == errno.EINVAL
    assert libc.madvise(base, -1, advice) == -1 and c.get_errno() == errno.EINVAL
    assert libc.madvise(-page, page, advice) == -1 and c.get_errno() == errno.EINVAL
    assert libc.madvise(1 << 48, page, advice) == -1 and c.get_errno() == errno.ENOMEM
    assert libc.madvise(base, 2*page+1, advice) == -1 and c.get_errno() == errno.ENOMEM
    assert (m[0], m[2 * page]) == (17, 42)
m.close()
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
fn first_shared_file_store_updates_mtime_and_ctime() -> anyhow::Result<()> {
    let script = r#"
import mmap, os, sys, time

path = sys.argv[1]
fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
os.unlink(path)
os.ftruncate(fd, mmap.PAGESIZE)
def stamps():
    st = os.fstat(fd)
    return st.st_mtime_ns, st.st_ctime_ns

# On tmpfs a prior load can install a writable PTE. On ext4 the first
# write still triggers page_mkwrite and updates both timestamps.
for index, (prefault, readv) in enumerate(((False, False), (False, True),
                                          (True, False), (True, True))):
    previous = os.pread(fd, 1, 0)
    new = bytes([65 + index])
    os.utime(fd, (1000000000, 1000000000))
    before = stamps()
    time.sleep(.03)
    with mmap.mmap(fd, mmap.PAGESIZE, flags=mmap.MAP_PRIVATE) as private:
        private[0] = 88
    assert stamps() == before and os.pread(fd, 1, 0) == previous
    with mmap.mmap(fd, mmap.PAGESIZE, flags=mmap.MAP_SHARED) as shared:
        if prefault:
            assert shared[:1] == previous
        assert stamps() == before
        if readv:
            r, w = os.pipe()
            assert os.write(w, new) == 1 and os.readv(r, [shared]) == 1
            os.close(r)
            os.close(w)
        else:
            shared[0] = new[0]
        shared.flush()
        assert os.pread(fd, 1, 0) == new
        if prefault and path.startswith('/dev/shm/'):
            assert stamps() == before
        else:
            modified, changed = stamps()
            assert modified > before[0] and changed > before[1], (readv, stamps(), before)
os.close(fd)
"#;
    let image = image()?;
    for path in ["/tmp/mapped", "/dev/shm/mapped"] {
        let output = run(
            Path::new(&image),
            &["--", "python3", "-S", "-c", script, path],
            b"",
        )?;
        assert!(output.status.success(), "{path} {output:?}");
        assert!(output.stderr.is_empty(), "{path} {output:?}");
    }
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn fallocate_reserves_and_punches_pages_shared_with_mappings() -> anyhow::Result<()> {
    let script = r#"
import ctypes as c, errno, fcntl, mmap, os
libc = c.CDLL(None, use_errno=True)
libc.fallocate.argtypes = [c.c_int, c.c_int, c.c_longlong, c.c_longlong]
page = mmap.PAGESIZE
keep, punch = 1, 3

def allocate(mode, start, count, error=0):
    rc = libc.fallocate(fd, mode, start, count)
    assert (rc, c.get_errno() if rc else 0) == (-int(bool(error)), error)

for kind in ['memfd', 'temporary']:
    if kind == 'memfd':
        fd = os.memfd_create('reserve', os.MFD_ALLOW_SEALING)
    else:
        fd = os.open('/tmp/reserve', os.O_CREAT | os.O_RDWR)
    allocate(keep, page, 2*page)
    assert os.fstat(fd).st_size == 0
    assert os.fstat(fd).st_blocks == 2*page//512
    os.ftruncate(fd, 3*page)
    try:
        os.lseek(fd, 0, os.SEEK_DATA)
    except OSError as e:
        assert e.errno == errno.ENXIO
    else:
        raise AssertionError('unwritten reservation reported as data')
    assert os.pwrite(fd, b'abc', page) == 3
    assert os.lseek(fd, 0, os.SEEK_DATA) == page
    assert os.lseek(fd, page, os.SEEK_HOLE) == 2*page
    allocate(punch, page+1, 1)
    assert os.pread(fd, 3, page) == b'a\0c'
    with mmap.mmap(fd, 3*page) as shared:
        assert shared[page] == ord('a')
        allocate(punch, page, page)
        assert os.fstat(fd).st_blocks == page//512
        assert shared[page:page+3] == bytes(3)
        shared[page] = 12
        assert os.pread(fd, 1, page) == bytes([12])
    assert os.fstat(fd).st_size == 3*page
    if kind == 'memfd':
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW)
        allocate(keep, 4*page, page, errno.EPERM)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE)
        allocate(punch, 0, page, errno.EPERM)
    os.close(fd)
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
