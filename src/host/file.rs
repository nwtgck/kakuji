//! Windows positional I/O for the single-owner image and disk files.
//! Unlike Unix pread/pwrite, these calls move the file cursor. Restore it
//! before returning to a sequential archive reader.
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

pub(crate) trait FileExt {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
    fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()>;
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;
}

fn at<T>(
    mut file: &File,
    offset: u64,
    op: impl FnOnce(&mut &File) -> io::Result<T>,
) -> io::Result<T> {
    let position = file.stream_position()?;
    file.seek(SeekFrom::Start(offset))?;
    let result = op(&mut file);
    file.seek(SeekFrom::Start(position))?;
    result
}

impl FileExt for File {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        at(self, offset, |f| f.read_exact(buf))
    }
    fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        at(self, offset, |f| f.write_all(buf))
    }
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        at(self, offset, |f| f.read(buf))
    }
}

#[test]
fn positional_io_keeps_the_archive_cursor_even_at_eof() -> io::Result<()> {
    let mut file = tempfile::tempfile()?;
    file.write_all(b"012345")?;
    file.seek(SeekFrom::Start(2))?;
    file.write_all_at(b"a", 0)?;
    let mut bytes = [0; 2];
    file.read_exact_at(&mut bytes, 0)?;
    assert_eq!(&bytes, b"a1");
    let err = file.read_exact_at(&mut bytes, 5).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    file.read_exact(&mut bytes)?;
    assert_eq!(&bytes, b"23");
    Ok(())
}
