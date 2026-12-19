//! Retain one Linux file description in one guest child until the
//! connection closes. The private pipe carries one bounded request at a time.
use super::{CHUNK, File, Read, Write, errno, invalid, io};
use std::io::{Seek, SeekFrom};

fn reply(out: &mut impl Write, errno: u8, data: &[u8]) -> io::Result<()> {
    out.write_all(&[errno])?;
    out.write_all(&(data.len() as u32).to_le_bytes())?;
    out.write_all(data)?;
    out.flush()
}

pub(super) fn serve(mut file: File) -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut buffer = vec![0; CHUNK];
    reply(&mut output, 0, &[])?;
    let mut tag = [0];
    while input.read(&mut tag)? != 0 {
        let mut arg = [0; 8];
        input.read_exact(&mut arg)?;
        let n = u64::from_le_bytes(arg);
        let result = match tag[0] {
            b'r' if n <= CHUNK as u64 => file.read(&mut buffer[..n as usize]),
            b'w' if n <= CHUNK as u64 => {
                input.read_exact(&mut buffer[..n as usize])?;
                file.write(&buffer[..n as usize]).map(|written| {
                    buffer[..4].copy_from_slice(&(written as u32).to_le_bytes());
                    4
                })
            }
            b's' | b'c' | b'e' => {
                let offset = match tag[0] {
                    b's' => SeekFrom::Start(n),
                    b'c' => SeekFrom::Current(n as i64),
                    _ => SeekFrom::End(n as i64),
                };
                file.seek(offset).map(|position| {
                    buffer[..8].copy_from_slice(&position.to_le_bytes());
                    8
                })
            }
            b'f' => file.sync_all().map(|()| 0),
            _ => return Err(invalid()),
        };
        match result {
            Ok(length) => reply(&mut output, 0, &buffer[..length])?,
            Err(error) => reply(&mut output, errno(&error), &[])?,
        }
    }
    Ok(())
}
