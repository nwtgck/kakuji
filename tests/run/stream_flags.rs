use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn stream_flags_handle_split_writes_nonblocking_reads_and_eof() -> anyhow::Result<()> {
    let script = r#"
import errno, os, select, signal, socket, time

signal.alarm(15)
WAIT = socket.MSG_WAITALL

def tcp():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        writer = socket.create_connection(listener.getsockname())
        reader, _ = listener.accept()
        return writer, reader

for pair in (tcp, socket.socketpair):
    writer, reader = pair()
    with writer, reader:
        assert writer.send(b'he', socket.MSG_MORE) == 2
        assert writer.sendmsg([b'll', b'o'], [], socket.MSG_MORE | socket.MSG_NOSIGNAL) == 3
        writer.sendall(b'!')
        assert reader.recv(6, WAIT | socket.MSG_PEEK) == b'hello!'
        assert reader.recvfrom(6, WAIT) == (b'hello!', None)

        for nonblocking in (True, False):
            reader.setblocking(not nonblocking)
            flags = WAIT if nonblocking else WAIT | socket.MSG_DONTWAIT
            try:
                reader.recv(4, flags)
            except BlockingIOError as e:
                assert e.errno == errno.EAGAIN
            else:
                raise AssertionError('empty nonblocking receive succeeded')
            writer.sendall(b'ab')
            assert select.select([reader], [], [], 4)[0]
            assert reader.recv(4, flags) == b'ab'

        writer.sendall(b'abc')
        assert select.select([reader], [], [], 4)[0]
        if pair is socket.socketpair:
            assert reader.recv(5, WAIT | socket.MSG_PEEK) == b'abc'
        pid = os.fork()
        if pid == 0:
            time.sleep(0.05)
            writer.sendall(b'defg')
            writer.shutdown(socket.SHUT_WR)
            os._exit(0)
        if pair is tcp:
            assert reader.recv(5, WAIT | socket.MSG_PEEK) == b'abcde'
        assert reader.recv(5, WAIT) == b'abcde'
        assert reader.recv(7, WAIT) == b'fg'
        if pair is tcp:
            assert reader.recv(1, WAIT | socket.MSG_PEEK) == b''
            assert reader.recv(1, socket.MSG_PEEK) == b''
        assert reader.recv(1, WAIT) == b''
        assert os.waitpid(pid, 0) == (pid, 0)

    # A single receive must make progress even when the sender fills its queue.
    writer, reader = pair()
    with writer, reader:
        data = bytes(range(251)) * 677
        writer.sendall(data[:3])
        pid = os.fork()
        if pid == 0:
            time.sleep(0.05)
            writer.sendall(data[3:])
            writer.shutdown(socket.SHUT_WR)
            os._exit(0)
        buffers = [bytearray(1), bytearray(), bytearray(8), bytearray(len(data)-9)]
        n, anc, flags, _ = reader.recvmsg_into(buffers, 0, WAIT)
        assert (n, anc, flags) == (len(data), [], 0)
        assert b''.join(buffers) == data
        assert os.waitpid(pid, 0) == (pid, 0)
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
fn waitall_returns_partial_data_on_signals_and_file_transfers() -> anyhow::Result<()> {
    let script = r#"
import array, os, signal, socket, time

signal.alarm(15)
a, b = socket.socketpair()
with a, b:
    for restart in (False, True):
        marks = []
        signal.signal(signal.SIGUSR1, lambda *_: marks.append(1))
        signal.siginterrupt(signal.SIGUSR1, not restart)
        a.sendall(b'abc')
        pid = os.fork()
        if pid == 0:
            time.sleep(0.05)
            os.kill(os.getppid(), signal.SIGUSR1)
            os._exit(0)
        data, anc, flags, _ = b.recvmsg(5, socket.CMSG_SPACE(4), socket.MSG_WAITALL)
        assert (data, anc, flags) == (b'abc', [], 0)
        assert marks == [1]
        assert os.waitpid(pid, 0) == (pid, 0)

    read, write = os.pipe()
    os.write(write, b'x')
    os.close(write)
    a.sendall(b'abc')
    rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [read]))]
    assert a.sendmsg([b'd'], rights) == 1
    os.close(read)
    a.sendall(b'e')
    data, anc, flags, _ = b.recvmsg(5, socket.CMSG_SPACE(4), socket.MSG_WAITALL)
    assert data == b'abcd' and len(anc) == 1 and not flags
    assert anc[0][:2] == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
    fd, = array.array('i', anc[0][2])
    assert os.read(fd, 2) == b'x'
    os.close(fd)
    assert b.recv(1) == b'e'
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
