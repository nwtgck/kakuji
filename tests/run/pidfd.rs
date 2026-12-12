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
