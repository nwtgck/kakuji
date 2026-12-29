//! Host-only plaintext input for VNC authentication.
use super::VncPassword;
use crate::host::{HostError, HostResult, files, policy::FileReadHostPolicy};
use crate::secret::Secret;
use std::io::{self, Read};
use zeroize::Zeroizing;

pub(super) fn read(host_policy: FileReadHostPolicy) -> HostResult<VncPassword> {
    // A shell's /dev/fd/N can be a pipe. Open once and read sequentially.
    let file = files::open(&host_policy)
        .map_err(|e| HostError::Io(e).context("Opening --vnc-password-file"))?;
    read_line(file).map_err(|e| HostError::Io(e).context("Reading --vnc-password-file"))
}

fn read_line(mut reader: impl Read) -> io::Result<VncPassword> {
    // One extra byte beyond an eight-byte password plus CRLF detects
    // overflow without waiting for EOF on an already invalid stream.
    let mut input = Secret::new(Zeroizing::new([0u8; VncPassword::MAX_LEN + 2 + 1]));
    let mut len = 0;
    let bytes = input.expose_secret_mut();
    while len < bytes.len() {
        match reader.read(&mut bytes[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let line = &bytes[..len];
    let password = line
        .strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line);
    VncPassword::new(password)
}

#[cfg(test)]
mod tests {
    use super::read_line;
    use std::io::{self, Read};

    #[test]
    fn one_optional_line_ending_and_no_other_trimming() {
        for valid in [
            b"x".as_slice(),
            b"12345678",
            b"12345678\n",
            b"12345678\r\n",
            b" \t ",
            b"\xfe\xff",
        ] {
            assert!(read_line(valid).is_ok());
        }
        for invalid in [
            b"".as_slice(),
            b"\n",
            b"\r\n",
            b"x\r",
            b"x\0",
            b"x\ny",
            b"x\ry",
            b"x\n\n",
            b"x\r\n\r\n",
            b"123456789",
            b"12345678 \n",
            b"123456789\r\n",
        ] {
            assert!(read_line(invalid).is_err());
        }
    }

    #[test]
    fn handles_short_reads_and_requires_the_end_of_the_stream() {
        let pieces = b"123"
            .as_slice()
            .chain(b"45678\r".as_slice())
            .chain(b"\n".as_slice());
        assert!(read_line(pieces).is_ok());
        let mut endless = io::repeat(b'x').take(1000);
        assert!(read_line(&mut endless).is_err());
        assert_eq!(endless.limit(), 1000 - 11);
    }
}
