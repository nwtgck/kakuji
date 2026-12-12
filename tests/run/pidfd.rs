use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn pidfds_follow_exit_and_reap_across_duplicate_descriptors() -> anyhow::Result<()> {
    let script = r#"
import errno,fcntl,os,select,signal,subprocess,sys
def err(error, fn, *args):
    try:
        fn(*args)
    except OSError as e:
        assert e.errno == error, (fn, e, error)
    else:
        raise AssertionError((fn,args))
err(errno.EINVAL, os.pidfd_open, 0)
err(errno.EINVAL, os.pidfd_open, os.getpid(), 1)
err(errno.ESRCH, os.pidfd_open, 2000000000)
err(errno.EBADF, os.waitid, os.P_PIDFD, 1, os.WEXITED | os.WNOHANG)
err(errno.EBADF, signal.pidfd_send_signal, 1, 0)
own = os.pidfd_open(os.getpid())
signal.pidfd_send_signal(own, 0)
err(errno.ECHILD, os.waitid, os.P_PIDFD, own, os.WEXITED)
os.close(own)
read,write = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(write)
    os.read(read,1)
    os._exit(39)
os.close(read)
fd = os.pidfd_open(pid, os.O_NONBLOCK)
assert not os.get_inheritable(fd)
assert fcntl.fcntl(fd,fcntl.F_GETFL) & os.O_NONBLOCK
assert os.readlink('/proc/self/fd/'+str(fd)) == 'anon_inode:[pidfd]'
err(errno.EAGAIN, os.waitid, os.P_PIDFD, fd, os.WEXITED)
assert os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG) is None
err(errno.EINVAL, os.waitid, os.P_PIDFD, fd, os.WNOHANG)
dup = os.dup(fd)
os.set_blocking(dup, True)
assert os.get_blocking(fd)
os.close(fd)
q = select.poll()
q.register(dup,select.POLLIN)
ep = select.epoll()
ep.register(dup,select.EPOLLIN)
assert not q.poll(0)
assert not ep.poll(0)
os.close(write)
assert ep.poll(3) == [(dup,select.EPOLLIN)]
assert q.poll(0) == [(dup,select.POLLIN)]
first = os.waitid(os.P_PIDFD, dup, os.WEXITED | os.WNOWAIT)
assert (first.si_pid,first.si_signo,first.si_status,first.si_code)==(pid,signal.SIGCHLD,39,os.CLD_EXITED)
err(errno.ECHILD, os.waitid, os.P_PIDFD, dup, os.WSTOPPED | os.WNOHANG)
assert first == os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
assert first == os.waitid(os.P_PIDFD, dup, os.WEXITED)
assert q.poll(0) == [(dup,select.POLLIN | select.POLLHUP)]
assert ep.poll(0) == [(dup,select.EPOLLIN | select.EPOLLHUP)]
err(errno.ESRCH,signal.pidfd_send_signal,dup,0)
err(errno.ECHILD,os.waitpid,pid,0)
err(errno.ECHILD,os.waitid,os.P_PIDFD,dup,os.WEXITED)
os.close(dup)
ep.close()
child = os.fork()
if child == 0:
    signal.pause()
    os._exit(76)
fd = os.pidfd_open(child)
signal.pidfd_send_signal(fd, signal.SIGTERM)
result = os.waitid(os.P_PIDFD,fd,os.WEXITED | os.WNOWAIT)
assert result.si_pid == child and result.si_status == signal.SIGTERM and result.si_code == os.CLD_KILLED
assert os.waitpid(child,0) == (child,signal.SIGTERM)
os.close(fd)
print('pidfd ok')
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
fn clone_pidfd_writes_only_to_parent_and_obeys_wait_selection() -> anyhow::Result<()> {
    let script = r#"
import ctypes,errno,fcntl,os,signal
libc = ctypes.CDLL(None, use_errno=True)
# The guest and the native comparison image use Linux arm64.
CLONE_PIDFD = 0x1000
CLONE_PARENT_SETTID = 0x100000
WCLONE = 0x80000000
def clone(flags, target):
    return libc.syscall(220, flags, 0, target, 0, 0)
assert clone(CLONE_PIDFD | CLONE_PARENT_SETTID | signal.SIGCHLD, 0) == -1
assert ctypes.get_errno() == errno.EINVAL
assert clone(CLONE_PIDFD | signal.SIGCHLD, 0) == -1
assert ctypes.get_errno() == errno.EFAULT
for notification in (signal.SIGCHLD, 0):
    fd = ctypes.c_int(-1)
    child = clone(CLONE_PIDFD | notification, ctypes.byref(fd))
    if child == 0:
        os._exit(31 if fd.value == -1 else 86)
    assert child > 0 and fd.value >= 0, (child,fd.value,ctypes.get_errno())
    assert fcntl.fcntl(fd.value,fcntl.F_GETFD) & fcntl.FD_CLOEXEC
    if not notification:
        try:
            os.waitid(os.P_PIDFD,fd.value,os.WEXITED)
            raise AssertionError('clone matched ordinary wait')
        except ChildProcessError:
            pass
    data = (ctypes.c_ubyte * 128)()
    usage = (ctypes.c_long * 18)()
    flags = os.WEXITED | (0 if notification else WCLONE)
    assert libc.syscall(95, os.P_PIDFD, fd.value, data, flags, usage) == 0, ctypes.get_errno()
    assert int.from_bytes(data[0:4], 'little') == signal.SIGCHLD
    assert int.from_bytes(data[8:12], 'little') == os.CLD_EXITED
    assert int.from_bytes(data[16:20], 'little') == child
    assert int.from_bytes(data[24:28], 'little') == 31
    assert usage[4] > 0
    os.close(fd.value)
print('clone ok')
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
fn pidfd_waitid_reports_stop_continue_and_exit() -> anyhow::Result<()> {
    let script = r#"
import os, signal
r,w = os.pipe()
child = os.fork()
if child == 0:
    os.close(w)
    os.read(r,1)
    os._exit(33)
os.close(r)
fd = os.pidfd_open(child)
signal.pidfd_send_signal(fd,signal.SIGSTOP)
stop = os.waitid(os.P_PIDFD,fd,os.WSTOPPED | os.WNOWAIT)
assert stop.si_code == os.CLD_STOPPED and stop.si_status == signal.SIGSTOP
assert os.waitid(os.P_PID,child,os.WSTOPPED) == stop
signal.pidfd_send_signal(fd,signal.SIGCONT)
cont = os.waitid(os.P_PGID,0,os.WCONTINUED)
assert cont.si_code == os.CLD_CONTINUED and cont.si_status == signal.SIGCONT
os.close(w)
done = os.waitid(os.P_ALL,0,os.WEXITED)
assert done.si_code == os.CLD_EXITED and done.si_status == 33
os.close(fd)
print('changes ok')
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
fn waitid_leaves_siginfo_untouched_while_suspended() -> anyhow::Result<()> {
    let script = r#"
import ctypes,errno,os,signal,threading,time
libc = ctypes.CDLL(None, use_errno=True)
def waitid(which, ident, data, flags):
    ctypes.set_errno(0)
    result = libc.syscall(95, which, ident, data, flags, 0)
    return ctypes.get_errno() if result == -1 else result
buf = (ctypes.c_ubyte * 128)(*[173]*128)
ready = threading.Event()
r,w=os.pipe()
pid = os.fork()
if not pid:
    os.close(w)
    os.read(r,1)
    os._exit(29)
os.close(r)
assert waitid(4, 0, buf, os.WEXITED) == errno.EINVAL
assert waitid(os.P_PID, 0, buf, os.WEXITED) == errno.EINVAL
assert waitid(os.P_PIDFD, -1, buf, os.WEXITED) == errno.EINVAL
assert waitid(os.P_PGID, 0, buf, os.WNOHANG) == errno.EINVAL
assert waitid(os.P_PGID, 0, buf, os.WEXITED | os.WNOHANG) == 0
assert bytes(buf[:12]) == bytes(12)
assert bytes(buf[12:16]) == bytes([173]*4)
assert bytes(buf[16:28]) == bytes(12)
assert bytes(buf[28:]) == bytes([173]*100)
buf[:] = [173]*128
written = []
def release():
    ready.wait(2)
    time.sleep(.1)
    written.append(bytes(buf[:28]))
    os.close(w)
t=threading.Thread(target=release)
t.start()
ready.set()
assert waitid(os.P_PGID, 0, buf, os.WEXITED | os.WNOWAIT) == 0
t.join()
assert int.from_bytes(buf[16:20], 'little')==pid and int.from_bytes(buf[24:28], 'little')==29
assert waitid(os.P_PID,pid,None,os.WEXITED)==0
assert written == [bytes([173])*28], written
print('waitid abi ok')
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
fn process_descriptor_info_tracks_the_guest_job_after_reaping() -> anyhow::Result<()> {
    let script = r#"
import errno,fcntl,os,struct,tempfile
def fdinfo(fd):
    with open(f'/proc/self/fdinfo/{fd}') as f:
        return dict(line.strip().split(':',1) for line in f)
def ioctl(fd, size=88, mask=0):
    buf = bytearray([163]*size)
    struct.pack_into('<Q', buf, 0, mask)
    assert fcntl.ioctl(fd, 0xc000ff0b | (size<<16), buf) == 0
    return buf
def expect(error, fn, *args):
    try:
        fn(*args)
    except OSError as e:
        assert e.errno == error, (fn, error, e)
    else:
        raise AssertionError((fn, args))
def check(fd,pid,ppid):
    assert str(fd) in os.listdir('/proc/self/fdinfo')
    fields = fdinfo(fd)
    assert int(fields['Pid'])==pid
    assert int(fields['NSpid'])==pid
    flags=fcntl.fcntl(fd, fcntl.F_GETFL)
    if not os.get_inheritable(fd):
        flags |= os.O_CLOEXEC
    assert int(fields['flags'], 8) == flags, (fields, flags)
    assert int(fields['ino'])==os.fstat(fd).st_ino
    for size in (64,72,80,88,96):
        buf=ioctl(fd,size,0x20)
        m=struct.unpack_from('<Q',buf,0)[0]
        assert m&3 ==3
        assert tuple(struct.unpack_from('<11I',buf,16)) == (pid,pid,ppid,os.getuid(),os.getgid(),os.geteuid(),os.getegid(),os.geteuid(),os.getegid(),os.geteuid(),os.getegid()), buf
        if size >= 88 and m&32:
            # Linux added the coredump code before the supported mask.
            assert any(struct.unpack_from('<Q',buf,offset)[0]&3 == 3 for offset in (72,80))
        assert buf[88:] == bytes(max(size-88,0))
fd=os.pidfd_open(os.getpid())
check(fd,os.getpid(),os.getppid())
expect(errno.ENOTTY, ioctl, fd, 56)
expect(errno.EINVAL, fcntl.ioctl,fd,0xc040ff0b,0)
expect(errno.EFAULT, fcntl.ioctl,fd,0xc040ff0b,1)
os.close(fd)
r,w=os.pipe()
pid=os.fork()
if pid==0:
    os.close(w)
    os.read(r,1)
    os._exit(37)
os.close(r)
fd=os.pidfd_open(pid)
check(fd,pid,os.getpid())
os.close(w)
assert os.waitid(os.P_PIDFD,fd,os.WEXITED|os.WNOWAIT).si_status==37
assert int(fdinfo(fd)['Pid'])==pid
assert os.waitpid(pid,0)==(pid,37<<8)
assert int(fdinfo(fd)['Pid']) == -1
expect(errno.ESRCH,ioctl,fd)
buf=ioctl(fd,88,8)
assert struct.unpack_from('<Q',buf,0)[0]&8
assert struct.unpack_from('<I',buf,60)[0] == 37<<8
os.close(fd)
with tempfile.NamedTemporaryFile() as f:
    f.write(b'hello')
    f.flush()
    assert int(fdinfo(f.fileno())['pos']) == 5
    assert int(fdinfo(f.fileno())['ino']) == os.fstat(f.fileno()).st_ino
print('fdinfo ok')
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"fdinfo ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}
