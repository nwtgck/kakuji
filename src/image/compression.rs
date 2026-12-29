//! Only the outer Docker archive is decoded here. Its manifest may follow all
//! the layers, so the existing loader needs a seekable copy before it can start.
//! Keep both the compressed stream and the resulting file bounded, including
//! concatenated gzip members and Zstandard frames.
use crate::host::FileExt as _;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};

use super::archive::MAX_ARCHIVE_BYTES;

#[cfg(test)]
mod test;

#[cfg(windows)]
pub(crate) fn unpack_if_needed(file: File) -> io::Result<File> {
    if !compressed(&file)? {
        return Ok(file);
    }
    let archive = tempfile::tempfile()?;
    unpack(file, archive.try_clone()?)?;
    Ok(archive)
}

const BUFFER: usize = 128 << 10;
const MAX_WINDOW_LOG: u32 = 27; // 128 MiB, independent of the file size.

enum Format {
    Plain,
    Gzip,
    Zstd,
}

fn format(prefix: [u8; 4]) -> Format {
    match prefix {
        [0x1f, 0x8b, ..] => Format::Gzip,
        // A stream can begin with a skippable frame.
        [0x28, 0xb5, 0x2f, 0xfd] | [0x50..=0x5f, 0x2a, 0x4d, 0x18] => Format::Zstd,
        _ => Format::Plain,
    }
}

// A hint for local files only. Never consume input from a pipe to probe it.
pub(crate) fn compressed(file: &File) -> io::Result<bool> {
    let mut prefix = [0; 4];
    if !file.metadata()?.is_file() {
        return Ok(false);
    }
    match file.read_exact_at(&mut prefix, 0) {
        Ok(()) => Ok(!matches!(format(prefix), Format::Plain)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

pub(crate) fn unpack(input: File, mut output: File) -> io::Result<()> {
    copy(input, &mut output, MAX_ARCHIVE_BYTES)?;
    // Do not reinterpret a compressed disk or prepared image as another
    // run source. Only tar archives can be wrapped in this transport.
    super::archive::check_signature(&output)
}

fn copy(input: impl Read, output: &mut impl Write, limit: u64) -> io::Result<()> {
    let mut input = input.take(limit + 1);
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix)?;
    let mut stream = prefix.as_slice().chain(&mut input);
    match format(prefix) {
        Format::Plain => {
            io::copy(&mut stream, output)?;
        }
        Format::Gzip => {
            let decoder =
                flate2::bufread::MultiGzDecoder::new(BufReader::with_capacity(BUFFER, stream));
            decode(decoder, output, limit)?;
        }
        Format::Zstd => {
            let mut decoder = zstd::stream::read::Decoder::new(stream)?;
            decoder.window_log_max(MAX_WINDOW_LOG)?;
            decode(decoder, output, limit)?;
        }
    }
    if input.limit() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Image input exceeds its size limit",
        ));
    }
    Ok(())
}

fn decode(mut reader: impl Read, output: &mut impl Write, mut remaining: u64) -> io::Result<()> {
    let mut buffer = vec![0; BUFFER];
    loop {
        let n = match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n as u64 > remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Decoded image tar exceeds its size limit",
            ));
        }
        output.write_all(&buffer[..n])?;
        remaining -= n as u64;
    }
}
