pub(crate) use crate::framed::FramedChannel;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

// The control socket is fd 0 in the worker. Use unbuffered I/O so that
// recvmsg can collect the next file descriptor without losing its marker.
pub(super) struct Control;
impl io::Read for Control {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        Ok(rustix::io::read(io::stdin(), out)?)
    }
}

impl io::Write for Control {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(rustix::io::write(io::stdin(), bytes)?)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<const CAPACITY: usize> FramedChannel<CAPACITY> {
    pub(crate) fn pair() -> io::Result<(Self, Self)> {
        let (launcher, worker) = UnixStream::pair()?;
        for stream in [&launcher, &worker] {
            stream.set_nonblocking(true)?;
            #[cfg(target_os = "macos")]
            rustix::net::sockopt::set_socket_nosigpipe(stream, true)?;
        }
        Ok((
            File::from(OwnedFd::from(launcher)).into(),
            File::from(OwnedFd::from(worker)).into(),
        ))
    }
}

#[test]
fn waits_for_a_complete_frame() -> io::Result<()> {
    let (mut sender, mut receiver) = FramedChannel::<5>::pair()?;
    let mut buffer = [0; 5];
    assert_eq!(rustix::io::write(&sender, &[5])?, 1);
    assert_eq!(receiver.try_receive(&mut buffer)?, None);
    assert_eq!(rustix::io::write(&sender, &[0, b'a', b'b'])?, 3);
    assert_eq!(receiver.try_receive(&mut buffer)?, None);
    assert_eq!(rustix::io::write(&sender, b"cde")?, 3);
    assert_eq!(
        receiver.try_receive(&mut buffer)?,
        Some(b"abcde".as_slice())
    );
    assert!(sender.try_send([b"a", b"bc", b"de"])?);
    assert_eq!(
        receiver.try_receive(&mut buffer)?,
        Some(b"abcde".as_slice())
    );
    Ok(())
}
