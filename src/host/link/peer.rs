//! Established transports have identical setup and payload records. An
//! inherited socket may have other references, so never change O_NONBLOCK.
use rustix::net::{RecvFlags, SendFlags};
use std::fs::File;
use std::io::{self, Read, Write};

pub(super) enum Peer {
    Stream(File),
    Packet(File),
    Pair { input: File, output: File },
}

impl Peer {
    pub(super) fn input(&self) -> &File {
        match self {
            Self::Stream(file) | Self::Packet(file) => file,
            Self::Pair { input, .. } => input,
        }
    }
    pub(super) fn output(&self) -> &File {
        match self {
            Self::Stream(file) | Self::Packet(file) => file,
            Self::Pair { output, .. } => output,
        }
    }
    pub(super) fn packet(&self) -> bool {
        matches!(self, Self::Packet(_))
    }
    pub(super) fn split(&self) -> bool {
        matches!(self, Self::Pair { .. })
    }
}

impl Read for Peer {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Self::Pair { input, .. } = self {
            return input.read(bytes);
        }
        #[cfg(target_os = "linux")]
        let flags = if self.packet() {
            RecvFlags::DONTWAIT | RecvFlags::TRUNC
        } else {
            RecvFlags::DONTWAIT
        };
        #[cfg(not(target_os = "linux"))]
        let flags = RecvFlags::DONTWAIT;
        let (copied, size) = rustix::net::recv(self.input(), bytes, flags)?;
        if copied != size {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(copied)
    }
}

impl Write for Peer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Self::Pair { output, .. } = self {
            // A caller-supplied pipe can block. The relay polls it first,
            // writes at most PIPE_BUF once, then polls for space again.
            #[cfg(target_os = "linux")]
            const LIMIT: usize = 4096;
            #[cfg(not(target_os = "linux"))]
            const LIMIT: usize = 512;
            return output.write(&bytes[..bytes.len().min(LIMIT)]);
        }
        let flags = SendFlags::DONTWAIT;
        #[cfg(target_os = "linux")]
        let flags = flags | SendFlags::NOSIGNAL;
        let n = rustix::net::send(self.output(), bytes, flags)?;
        if self.packet() && n != bytes.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
